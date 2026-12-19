@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.Parameters
import io.ktor.http.encodeURLParameter
import io.ktor.server.request.ApplicationRequest
import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.SignatureVerificationException
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.secureZero
import org.multipaz.device.AndroidKeystoreSecurityLevel
import org.multipaz.provisioning.CredentialFormat
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.util.fromBase64Url
import org.multipaz.util.parseToJsonElementBounded
import org.multipaz.util.toBase64Url
import org.multipaz.util.validateAndroidKeyAttestation
import org.multipaz.webtoken.ChallengeInvalidException
import org.multipaz.webtoken.WebTokenCheck
import org.multipaz.webtoken.validateJwt
import java.net.URI
import java.security.MessageDigest
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

/**
 * Structured OAuth / OpenID4VCI error carrying HTTP status and RFC error code.
 */
class OpenId4VciProtocolException(
    val status: HttpStatusCode,
    val error: String,
    val description: String,
) : RuntimeException(description)

/**
 * HTTP response descriptor returned by [OpenId4VciService] handlers.
 */
data class ProtocolHttpResponse(
    val status: HttpStatusCode,
    val contentType: ContentType = ContentType.Application.Json,
    val body: String,
    val headers: Map<String, String> = emptyMap(),
)

/**
 * Public catalog entry DTO exposed by `GET /api/issuer/info`.
 */
@Serializable
data class CredentialConfigSummaryDto(
    val configurationId: String,
    val scope: String,
    val name: String,
    val format: String,
    val docTypeOrVct: String,
    val logoUrl: String,
    val keyless: Boolean,
    val requireKeyAttestation: Boolean,
    val acceptAndroidKeyAttestation: Boolean,
    val proofTypes: List<String>,
    val proofSigningAlgorithms: List<String>,
    val cryptographicBindingMethods: List<String>,
)

/**
 * Public issuer overview DTO returned by `GET /api/issuer/info`.
 */
@Serializable
data class IssuerInfoDto(
    val issuerUrl: String,
    val credentialIssuerMetadataUrl: String,
    val oauthAuthorizationServerMetadataUrl: String,
    val iacaPemUrl: String,
    val iacaDerUrl: String,
    val iaca: IssuerCertSummaryDto,
    val ds: IssuerCertSummaryDto,
    val wallets: List<TrustedWalletDto>,
    val walletOnboardingIssueUrl: String,
    val credentials: List<CredentialConfigSummaryDto>,
)

/**
 * Request body for `POST /api/issuer/preauthorized-offer`.
 */
@Serializable
data class PreauthorizedOfferRequestDto(
    val configurationId: String,
    val identityId: String,
    val instanceId: String? = null,
    val txKind: String = "none", // none, n4, a4, n6, a6
    val txPrompt: String? = null,
    val urlScheme: String = "openid-credential-offer",
    val draft: CredentialClaimsDraft? = null,
)

/**
 * Response body for `POST /api/issuer/preauthorized-offer`.
 */
@Serializable
data class PreauthorizedOfferResponseDto(
    val configurationId: String,
    val offerUri: String,
    val offerJson: String,
    val txCode: String? = null,
    val txPrompt: String? = null,
    val expiresAtEpochSeconds: Long,
)

/**
 * Authorization session details returned by `GET /api/issuer/authorize-session`.
 */
@Serializable
data class AuthorizeSessionInfoDto(
    val requestUri: String,
    val configurationId: String,
    val credentialName: String,
    val format: String,
    val docTypeOrVct: String,
    val scope: String,
    val clientId: String,
    val walletName: String,
    val redirectHost: String,
    val expiresAtEpochSeconds: Long,
)

/**
 * Request body for `POST /api/issuer/authorize-decision`.
 */
@Serializable
data class AuthorizeDecisionRequestDto(
    val requestUri: String,
    val approved: Boolean,
    val identityId: String? = null,
    val instanceId: String? = null,
    val draft: CredentialClaimsDraft? = null,
)

/**
 * Response body for `POST /api/issuer/authorize-decision`.
 */
@Serializable
data class AuthorizeDecisionResponseDto(
    val redirectUrl: String,
)

/**
 * Core OpenID4VCI 1.0 issuer service supporting Authorization Code Flow (PAR + browser auth) and
 * Pre-authorized Offer Flow, backed by [IssuerKeyService], [TrustedWalletStore],
 * [SystemOfRecordStore], [IssuanceSessionStore], and [IssuerNonceStore].
 */
class OpenId4VciService(
    val issuerBaseUrl: String,
    val keyService: IssuerKeyService,
    val walletStore: TrustedWalletStore,
    val systemOfRecordStore: SystemOfRecordStore,
    val sessionStore: IssuanceSessionStore,
    val nonceStore: IssuerNonceStore,
    val registry: ToolsCredentialFactoryRegistry = ToolsCredentialFactoryRegistry(),
    private val clock: Clock = Clock.System,
    private val random: Random = Crypto.secureRandom,
) {
    private val normalizedBaseUrl = issuerBaseUrl.trimEnd('/')

    private val wellKnownIssuerMetadataUrl: String
    private val wellKnownOauthMetadataUrl: String

    init {
        val uri = URI(normalizedBaseUrl)
        val origin = buildString {
            append(uri.scheme)
            append("://")
            append(uri.authority)
        }
        val path = uri.rawPath.orEmpty().trimEnd('/')
        wellKnownIssuerMetadataUrl = "$origin/.well-known/openid-credential-issuer$path"
        wellKnownOauthMetadataUrl = "$origin/.well-known/oauth-authorization-server$path"
    }

    /**
     * Builds public overview info for `/issuer`.
     */
    suspend fun getIssuerInfo(): IssuerInfoDto {
        val dsSummary = keyService.getDsCertSummary()
        val wallets = walletStore.listWallets()
        val creds = registry.factories.map { f ->
            val proofTypes = buildList {
                if (!f.isKeyless) {
                    if (!f.requireKeyAttestation) add("jwt")
                    add("attestation")
                    if (f.acceptAndroidKeyAttestation) add("android_keystore_attestation")
                }
            }
            CredentialConfigSummaryDto(
                configurationId = f.configurationId,
                scope = f.scope,
                name = f.name,
                format = f.format.formatId,
                docTypeOrVct = f.docTypeOrVct,
                logoUrl = "$normalizedBaseUrl/assets/${f.logoAsset}",
                keyless = f.isKeyless,
                requireKeyAttestation = f.requireKeyAttestation,
                acceptAndroidKeyAttestation = f.acceptAndroidKeyAttestation,
                proofTypes = proofTypes,
                proofSigningAlgorithms = f.proofSigningAlgorithms,
                cryptographicBindingMethods = f.cryptographicBindingMethods,
            )
        }
        return IssuerInfoDto(
            issuerUrl = normalizedBaseUrl,
            credentialIssuerMetadataUrl = wellKnownIssuerMetadataUrl,
            oauthAuthorizationServerMetadataUrl = wellKnownOauthMetadataUrl,
            iacaPemUrl = "$normalizedBaseUrl/iaca.pem",
            iacaDerUrl = "$normalizedBaseUrl/iaca.der",
            iaca = keyService.iacaSummary,
            ds = dsSummary,
            wallets = wallets,
            walletOnboardingIssueUrl = WALLET_ONBOARDING_ISSUE_URL,
            credentials = creds,
        )
    }

    /**
     * Builds `/.well-known/openid-credential-issuer/issuer`.
     */
    suspend fun buildCredentialIssuerMetadata(): JsonObject {
        val dsKey = keyService.getDsSigningKey()
        val dsAlg = (dsKey.publicKey as? EcPublicKey)?.curve?.defaultSigningAlgorithmFullySpecified
            ?: dsKey.algorithm.curve?.defaultSigningAlgorithmFullySpecified
            ?: dsKey.algorithm
        val coseAlg = requireNotNull(dsAlg.coseAlgorithmIdentifier) {
            "Document signer algorithm $dsAlg has no COSE algorithm identifier"
        }
        val joseAlg = requireNotNull(dsAlg.joseAlgorithmIdentifier) {
            "Document signer algorithm $dsAlg has no JOSE algorithm identifier"
        }
        return buildJsonObject {
            put("credential_issuer", normalizedBaseUrl)
            put("credential_endpoint", "$normalizedBaseUrl/credential")
            put("nonce_endpoint", "$normalizedBaseUrl/nonce")
            putJsonArray("authorization_servers") {
                add(normalizedBaseUrl)
            }
            putJsonArray("display") {
                addJsonObject {
                    put("name", "Multipaz Tools OpenID4VCI Issuer")
                    put("locale", "en-US")
                    putJsonObject("logo") {
                        put("uri", "$normalizedBaseUrl/assets/logo.png")
                    }
                }
            }
            putJsonObject("batch_credential_issuance") {
                put("batch_size", BATCH_SIZE)
            }
            putJsonObject("credential_configurations_supported") {
                for (factory in registry.factories) {
                    putJsonObject(factory.configurationId) {
                        put("scope", factory.scope)
                        put("format", factory.format.formatId)
                        when (val fmt = factory.format) {
                            is CredentialFormat.Mdoc -> put("doctype", fmt.docType)
                            is CredentialFormat.SdJwt -> put("vct", fmt.vct)
                        }
                        if (factory.proofSigningAlgorithms.isNotEmpty()) {
                            putJsonObject("proof_types_supported") {
                                if (!factory.requireKeyAttestation) {
                                    putJsonObject("jwt") {
                                        putJsonArray("proof_signing_alg_values_supported") {
                                            factory.proofSigningAlgorithms.forEach { add(it) }
                                        }
                                    }
                                }
                                putJsonObject("attestation") {
                                    putJsonArray("proof_signing_alg_values_supported") {
                                        factory.proofSigningAlgorithms.forEach { add(it) }
                                    }
                                }
                                if (factory.acceptAndroidKeyAttestation) {
                                    val level = when (factory.keyMintSecurityLevel) {
                                        AndroidKeystoreSecurityLevel.SOFTWARE -> "Software"
                                        AndroidKeystoreSecurityLevel.TRUSTED_ENVIRONMENT -> "TrustedEnvironment"
                                        AndroidKeystoreSecurityLevel.STRONG_BOX -> "StrongBox"
                                    }
                                    putJsonObject("android_keystore_attestation") {
                                        putJsonObject("key_attestations_required") {
                                            put("key_mint_security_level", level)
                                        }
                                        putJsonArray("proof_signing_alg_values_supported") {
                                            factory.proofSigningAlgorithms.forEach { add(it) }
                                        }
                                    }
                                }
                            }
                        }
                        if (factory.cryptographicBindingMethods.isNotEmpty()) {
                            putJsonArray("cryptographic_binding_methods_supported") {
                                factory.cryptographicBindingMethods.forEach { add(it) }
                            }
                        }
                        putJsonArray("credential_signing_alg_values_supported") {
                            if (factory.format is CredentialFormat.Mdoc) {
                                add(coseAlg)
                            } else {
                                add(joseAlg)
                            }
                        }
                        putJsonObject("credential_metadata") {
                            putJsonArray("display") {
                                addJsonObject {
                                    put("name", factory.name)
                                    put("locale", "en-US")
                                    putJsonObject("logo") {
                                        put("uri", "$normalizedBaseUrl/assets/${factory.logoAsset}")
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /**
     * Builds `/.well-known/oauth-authorization-server/issuer`.
     */
    fun buildOauthAuthorizationServerMetadata(): JsonObject = buildJsonObject {
        put("issuer", normalizedBaseUrl)
        put("challenge_endpoint", "$normalizedBaseUrl/challenge")
        put("authorization_endpoint", "$normalizedBaseUrl/authorize")
        put("token_endpoint", "$normalizedBaseUrl/token")
        put("pushed_authorization_request_endpoint", "$normalizedBaseUrl/par")
        put("require_pushed_authorization_requests", true)
        put("authorization_response_iss_parameter_supported", true)
        putJsonArray("token_endpoint_auth_methods_supported") {
            add("attest_jwt_client_auth")
        }
        putJsonArray("response_types_supported") {
            add("code")
        }
        putJsonArray("code_challenge_methods_supported") {
            add("S256")
        }
        putJsonArray("dpop_signing_alg_values_supported") {
            ToolsCredentialFactory.DEFAULT_PROOF_SIGNING_ALGORITHMS.forEach { add(it) }
        }
        putJsonArray("client_attestation_signing_alg_values_supported") {
            ToolsCredentialFactory.DEFAULT_PROOF_SIGNING_ALGORITHMS.forEach { add(it) }
        }
        putJsonArray("client_attestation_pop_signing_alg_values_supported") {
            ToolsCredentialFactory.DEFAULT_PROOF_SIGNING_ALGORITHMS.forEach { add(it) }
        }
    }

    /**
     * Handles `POST /issuer/challenge`.
     */
    suspend fun handleChallenge(): ProtocolHttpResponse {
        val attestationChallenge = nonceStore.issueAttestationChallenge()
        val dpopNonce = nonceStore.issueAsDPoPNonce()
        return ProtocolHttpResponse(
            status = HttpStatusCode.OK,
            body = buildJsonObject {
                put("attestation_challenge", attestationChallenge)
            }.toString(),
            headers = mapOf("DPoP-Nonce" to dpopNonce),
        )
    }

    /**
     * Handles `POST /issuer/nonce`.
     */
    suspend fun handleNonce(): ProtocolHttpResponse {
        val cNonce = nonceStore.issueCredentialNonce()
        val dpopNonce = nonceStore.issueRsDPoPNonce()
        return ProtocolHttpResponse(
            status = HttpStatusCode.OK,
            body = buildJsonObject {
                put("c_nonce", cNonce)
            }.toString(),
            headers = mapOf("DPoP-Nonce" to dpopNonce),
        )
    }

    /**
     * Handles `POST /issuer/par` (Pushed Authorization Request).
     */
    suspend fun handlePar(request: ApplicationRequest, parameters: Parameters): ProtocolHttpResponse {
        val clientId = parameters["client_id"]?.trim()?.takeIf { it.isNotEmpty() }
            ?: throw invalidRequest("Missing parameter 'client_id'")
        val (scope, configurationId) = resolveScopeAndConfigurationId(parameters)
        if (parameters["response_type"] != "code") {
            throw invalidRequest("Invalid parameter 'response_type' (expected 'code')")
        }
        if (parameters["code_challenge_method"] != "S256") {
            throw invalidRequest("Invalid parameter 'code_challenge_method' (expected 'S256')")
        }
        val codeChallengeStr = parameters["code_challenge"]?.trim()?.takeIf { it.isNotEmpty() }
            ?: throw invalidRequest("Missing parameter 'code_challenge'")
        val codeChallengeBytes = try {
            codeChallengeStr.fromBase64Url()
        } catch (e: IllegalArgumentException) {
            throw invalidRequest("Invalid parameter 'code_challenge'")
        }
        if (codeChallengeBytes.size != 32) {
            throw invalidRequest("Invalid parameter 'code_challenge' (expected SHA-256 digest)")
        }
        val redirectUri = validateRedirectUri(
            parameters["redirect_uri"] ?: throw invalidRequest("Missing parameter 'redirect_uri'")
        )
        val clientState = parameters["state"]

        // Authenticate wallet using registered wallet_attestation_cert + PoP.
        val (wallet, attestationKey) = validateWalletAttestation(request, clientId)
        try {
            validateWalletAttestationPoP(request, clientId, attestationKey)
        } catch (_: ChallengeInvalidException) {
            return respondNewAttestationChallenge()
        }

        // Validate initial DPoP proof (if provided; otherwise established at /token).
        val dpopKey = extractInitialDPoPKey(request)
        if (dpopKey != null) {
            validateDPoP(
                request = request,
                publicKey = dpopKey,
                clientId = clientId,
                expectedHtu = "$normalizedBaseUrl/par",
                accessToken = null,
                isResourceServer = false,
                initial = true,
            )
        }

        val now = clock.now()
        val expiresAt = now + PAR_TIMEOUT
        val attestationJwkStr = attestationKey.toJwk().toString()
        val dpopJwkStr = dpopKey?.toJwk()?.toString()
        val session = sessionStore.createSession { id ->
            IssuanceSession(
                id = id,
                flowType = IssuanceSession.FLOW_AUTH_CODE,
                configurationId = configurationId,
                scope = scope,
                clientId = clientId,
                walletName = wallet.displayName,
                clientAttestationJwk = attestationJwkStr,
                dpopJwk = dpopJwkStr,
                redirectUri = redirectUri,
                codeChallengeBase64Url = codeChallengeStr,
                clientState = clientState,
                expiresAtEpochSeconds = expiresAt.epochSeconds,
            )
        }
        val parCode = keyService.encryptOpaque(OpaqueCodeType.PAR_CODE, session.id, PAR_TIMEOUT)
        val dpopNonce = nonceStore.issueAsDPoPNonce()
        val nextChallenge = nonceStore.issueAttestationChallenge()
        return ProtocolHttpResponse(
            status = HttpStatusCode.Created,
            body = buildJsonObject {
                put("request_uri", "$OAUTH_REQUEST_URI_PREFIX$parCode")
                put("expires_in", PAR_TIMEOUT.inWholeSeconds)
            }.toString(),
            headers = mapOf(
                "DPoP-Nonce" to dpopNonce,
                "OAuth-Client-Attestation-Challenge" to nextChallenge,
            ),
        )
    }

    /**
     * Resolves an active Authorization Code session for `/issuer/authorize`.
     */
    suspend fun getAuthorizeSessionInfo(requestUri: String): AuthorizeSessionInfoDto {
        val session = resolveParSession(requestUri)
        val factory = registry.byId[session.configurationId]
            ?: throw invalidRequest("Unknown credential configuration '${session.configurationId}'")
        val redirectHost = try {
            val u = URI(session.redirectUri.orEmpty())
            u.host ?: u.scheme ?: "app"
        } catch (_: IllegalArgumentException) {
            "app"
        }
        return AuthorizeSessionInfoDto(
            requestUri = requestUri,
            configurationId = session.configurationId,
            credentialName = factory.name,
            format = factory.format.formatId,
            docTypeOrVct = factory.docTypeOrVct,
            scope = session.scope,
            clientId = session.clientId.orEmpty(),
            walletName = session.walletName.orEmpty(),
            redirectHost = redirectHost,
            expiresAtEpochSeconds = session.expiresAtEpochSeconds,
        )
    }

    /**
     * Records user approval (with optional customized draft) or denial on `/issuer/authorize`
     * and returns the OAuth `redirect_uri` with RFC 9207 `iss` parameter.
     */
    suspend fun submitAuthorizeDecision(req: AuthorizeDecisionRequestDto): AuthorizeDecisionResponseDto {
        val session = resolveParSession(req.requestUri)
        val redirectUri = session.redirectUri
            ?: throw invalidRequest("Authorization session has no redirect_uri")
        if (session.authorizedAtEpochSeconds != null) {
            throw invalidRequest("Authorization session has already been completed")
        }
        if (!req.approved) {
            // Invalidate session on denial.
            sessionStore.updateSession(session.id) {
                it.copy(expiresAtEpochSeconds = clock.now().epochSeconds)
            }
            return AuthorizeDecisionResponseDto(
                redirectUrl = buildRedirectUrl(
                    redirectUri = redirectUri,
                    params = buildMap {
                        put("error", "access_denied")
                        put("error_description", "User declined authorization")
                        put("iss", normalizedBaseUrl)
                        session.clientState?.let { put("state", it) }
                    },
                )
            )
        }
        val identityId = req.identityId?.trim()?.takeIf { it.isNotEmpty() }
            ?: throw invalidRequest("identityId is required when approving authorization")
        val identity = systemOfRecordStore.getIdentity(identityId)
            ?: throw invalidRequest("Unknown identity '$identityId'")
        val factory = registry.byId[session.configurationId]
            ?: throw invalidRequest("Unknown credential configuration '${session.configurationId}'")
        val now = clock.now()
        val baseDraft = factory.buildDraft(identity, req.instanceId, systemOfRecordStore, now)
        val resolvedDraft = validateAndResolveDraft(
            baseDraft = baseDraft,
            submittedDraft = req.draft,
            systemOfRecordStore = systemOfRecordStore,
            now = now,
            recomputeDerivedAge = factory::recomputeDerivedAge,
        )
        // Re-check expiration & single-use atomically via updateSession.
        val codeTtl = 2.minutes
        val updated = sessionStore.updateSession(session.id) { current ->
            if (current.authorizedAtEpochSeconds != null) {
                throw invalidRequest("Authorization session already completed")
            }
            current.copy(
                identityId = identity.id,
                instanceId = resolvedDraft.base.instanceId,
                customDraft = sanitizeDraftForStorage(resolvedDraft, identity.id),
                authorizedAtEpochSeconds = now.epochSeconds,
                expiresAtEpochSeconds = maxOf(current.expiresAtEpochSeconds, (now + codeTtl).epochSeconds),
            )
        } ?: throw invalidRequest("Authorization session expired")

        val authCode = keyService.encryptOpaque(OpaqueCodeType.AUTHORIZATION_CODE, updated.id, codeTtl)
        return AuthorizeDecisionResponseDto(
            redirectUrl = buildRedirectUrl(
                redirectUri = redirectUri,
                params = buildMap {
                    put("code", authCode)
                    put("iss", normalizedBaseUrl)
                    updated.clientState?.let { put("state", it) }
                },
            )
        )
    }

    /**
     * Generates a pre-authorized credential offer inline for `/issuer`.
     */
    suspend fun createPreauthorizedOffer(req: PreauthorizedOfferRequestDto): PreauthorizedOfferResponseDto {
        val factory = registry.byId[req.configurationId]
            ?: throw invalidRequest("Unknown credential configuration '${req.configurationId}'")
        val identity = systemOfRecordStore.getIdentity(req.identityId)
            ?: throw invalidRequest("Unknown identity '${req.identityId}'")
        val scheme = validateOfferScheme(req.urlScheme)
        val txSpec = parseTxKind(req.txKind, req.txPrompt)
        val txCode = txSpec?.let { generateTxCode(it.first, it.second, random) }
        val txCodeHash = txCode?.let {
            val txBytes = it.encodeToByteArray()
            try {
                Crypto.digest(Algorithm.SHA256, ByteString(txBytes)).toBase64Url()
            } finally {
                txBytes.secureZero()
            }
        }

        val now = clock.now()
        val baseDraft = factory.buildDraft(identity, req.instanceId, systemOfRecordStore, now)
        val resolvedDraft = validateAndResolveDraft(
            baseDraft = baseDraft,
            submittedDraft = req.draft,
            systemOfRecordStore = systemOfRecordStore,
            now = now,
            recomputeDerivedAge = factory::recomputeDerivedAge,
        )

        val expiresIn = PREAUTH_OFFER_TTL
        val expiresAt = now + expiresIn
        val session = sessionStore.createSession { id ->
            IssuanceSession(
                id = id,
                flowType = IssuanceSession.FLOW_PRE_AUTHORIZED,
                configurationId = factory.configurationId,
                scope = factory.scope,
                identityId = identity.id,
                instanceId = resolvedDraft.base.instanceId,
                authorizedAtEpochSeconds = now.epochSeconds,
                txCodeNumeric = txSpec?.first,
                txCodeLength = txSpec?.second,
                txCodeDescription = txSpec?.third,
                txCodeHashBase64Url = txCodeHash,
                customDraft = sanitizeDraftForStorage(resolvedDraft, identity.id),
                expiresAtEpochSeconds = expiresAt.epochSeconds,
            )
        }
        val preAuthCode = keyService.encryptOpaque(OpaqueCodeType.PRE_AUTHORIZED_CODE, session.id, expiresIn)
        val offerObj = buildJsonObject {
            put("credential_issuer", normalizedBaseUrl)
            putJsonArray("credential_configuration_ids") {
                add(factory.configurationId)
            }
            putJsonObject("grants") {
                putJsonObject(PRE_AUTHORIZED_GRANT_TYPE) {
                    put("pre-authorized_code", preAuthCode)
                    if (txSpec != null) {
                        putJsonObject("tx_code") {
                            put("input_mode", if (txSpec.first) "numeric" else "text")
                            put("length", txSpec.second)
                            put("description", txSpec.third)
                        }
                    }
                }
            }
        }
        val offerJsonStr = offerObj.toString()
        val offerUri = "$scheme://?credential_offer=${offerJsonStr.encodeURLParameter()}"
        return PreauthorizedOfferResponseDto(
            configurationId = factory.configurationId,
            offerUri = offerUri,
            offerJson = offerJsonStr,
            txCode = txCode,
            txPrompt = txSpec?.third,
            expiresAtEpochSeconds = expiresAt.epochSeconds,
        )
    }

    /**
     * Handles `POST /issuer/token` for `authorization_code`, `pre-authorized_code`, and `refresh_token`.
     */
    suspend fun handleToken(request: ApplicationRequest, parameters: Parameters): ProtocolHttpResponse {
        val grantType = parameters["grant_type"]
            ?: throw invalidRequest("Missing parameter 'grant_type'")
        val now = clock.now()

        val (sessionId, pkceVerifier, txCodeParam) = when (grantType) {
            "authorization_code" -> {
                val code = parameters["code"] ?: throw invalidRequest("Missing parameter 'code'")
                val verifier = parameters["code_verifier"]
                    ?: throw OpenId4VciProtocolException(
                        HttpStatusCode.BadRequest,
                        "invalid_grant",
                        "Missing parameter 'code_verifier'",
                    )
                val id = try {
                    keyService.decryptOpaque(OpaqueCodeType.AUTHORIZATION_CODE, code)
                } catch (e: IllegalArgumentException) {
                    throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_grant", e.message ?: "Invalid code")
                }
                Triple(id, verifier, null)
            }
            PRE_AUTHORIZED_GRANT_TYPE -> {
                val code = parameters["pre-authorized_code"]
                    ?: throw invalidRequest("Missing parameter 'pre-authorized_code'")
                val id = try {
                    keyService.decryptOpaque(OpaqueCodeType.PRE_AUTHORIZED_CODE, code)
                } catch (e: IllegalArgumentException) {
                    throw OpenId4VciProtocolException(
                        HttpStatusCode.BadRequest,
                        "invalid_grant",
                        e.message ?: "Invalid pre-authorized_code",
                    )
                }
                Triple(id, null, parameters["tx_code"])
            }
            "refresh_token" -> {
                val refreshToken = parameters["refresh_token"]
                    ?: throw invalidRequest("Missing parameter 'refresh_token'")
                val id = try {
                    keyService.decryptOpaque(OpaqueCodeType.REFRESH_TOKEN, refreshToken)
                } catch (e: IllegalArgumentException) {
                    throw OpenId4VciProtocolException(
                        HttpStatusCode.BadRequest,
                        "invalid_grant",
                        e.message ?: "Invalid refresh_token",
                    )
                }
                Triple(id, null, null)
            }
            else -> throw invalidRequest("Unsupported grant_type '$grantType'")
        }

        val state = sessionStore.getSession(sessionId)
            ?: throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_grant", "Unknown or expired session")

        val isInitialPreAuth = grantType == PRE_AUTHORIZED_GRANT_TYPE && state.clientId == null
        val explicitClientId = parameters["client_id"]?.trim()?.takeIf { it.isNotEmpty() }
        val clientId = if (isInitialPreAuth) {
            explicitClientId
                ?: extractClientIdFromAttestationHeader(request)
                ?: throw invalidRequest("Missing parameter 'client_id'")
        } else {
            val boundClientId = state.clientId
                ?: throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_grant", "Session missing client_id")
            if (explicitClientId != null && explicitClientId != boundClientId) {
                throw OpenId4VciProtocolException(
                    HttpStatusCode.BadRequest,
                    "invalid_grant",
                    "Parameter 'client_id' does not match session client",
                )
            }
            boundClientId
        }

        // Authenticate wallet first so unauthenticated callers cannot probe/lock out tx_code or burn codes.
        val (wallet, attestationKey) = validateWalletAttestation(request, clientId)
        if (!isInitialPreAuth) {
            if (state.walletName != wallet.displayName) {
                throw OpenId4VciProtocolException(
                    HttpStatusCode.BadRequest,
                    "invalid_client_attestation",
                    "Wallet attestation does not match session wallet",
                )
            }
            val expectedAttJwk = state.clientAttestationJwk
                ?: throw invalidRequest("Session missing client attestation key")
            if (attestationKey.toJwk().toString() != expectedAttJwk) {
                throw invalidRequest("Inconsistent client attestation key")
            }
        }
        try {
            validateWalletAttestationPoP(request, clientId, attestationKey)
        } catch (_: ChallengeInvalidException) {
            return respondNewAttestationChallenge()
        }

        // Validate DPoP header before consuming single-use codes.
        val existingDpopKey = state.dpopJwk?.let {
            PublicKey.fromJwk(Json.parseToJsonElementBounded(it).jsonObject)
        }
        if (grantType == "refresh_token" && existingDpopKey == null) {
            throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "invalid_grant",
                "Refresh session missing bound DPoP key",
            )
        }
        val dpopKey = if (existingDpopKey != null) {
            try {
                validateDPoP(
                    request = request,
                    publicKey = existingDpopKey,
                    clientId = clientId,
                    expectedHtu = "$normalizedBaseUrl/token",
                    accessToken = null,
                    isResourceServer = false,
                    initial = false,
                )
            } catch (_: ChallengeInvalidException) {
                return respondNewDPoPNonce(isResourceServer = false)
            }
            existingDpopKey
        } else {
            val initialKey = extractInitialDPoPKey(request)
                ?: throw invalidRequest("DPoP header is required")
            validateDPoP(
                request = request,
                publicKey = initialKey,
                clientId = clientId,
                expectedHtu = "$normalizedBaseUrl/token",
                accessToken = null,
                isResourceServer = false,
                initial = true,
            )
            initialKey
        }

        // Pre-compute digests and JWKs outside the non-suspend updateSession mutex lambda.
        val attestationJwkStr = attestationKey.toJwk().toString()
        val dpopJwkStr = dpopKey.toJwk().toString()
        val redirectUriParam = parameters["redirect_uri"]
        val pkceActualDigest: ByteArray? = if (grantType == "authorization_code") {
            val verifierBytes = pkceVerifier!!.encodeToByteArray()
            try {
                Crypto.digest(Algorithm.SHA256, ByteString(verifierBytes)).toByteArray()
            } finally {
                verifierBytes.secureZero()
            }
        } else {
            null
        }
        val txCodeActualHash: ByteArray? = if (grantType == PRE_AUTHORIZED_GRANT_TYPE && txCodeParam != null) {
            val txBytes = txCodeParam.encodeToByteArray()
            try {
                Crypto.digest(Algorithm.SHA256, ByteString(txBytes)).toByteArray()
            } finally {
                txBytes.secureZero()
            }
        } else {
            null
        }

        // Validate grant-specific single-use code, PKCE, and tx_code atomically.
        val accessTokenTtl = 60.minutes
        val refreshExpiration = now + 7.days
        var tokenError: OpenId4VciProtocolException? = null
        val updated = try {
            sessionStore.updateSession(sessionId) { cur ->
                when (grantType) {
                    "authorization_code" -> {
                        if (cur.flowType != IssuanceSession.FLOW_AUTH_CODE || cur.authorizedAtEpochSeconds == null) {
                            tokenError = OpenId4VciProtocolException(
                                HttpStatusCode.BadRequest,
                                "invalid_grant",
                                "Session not authorized",
                            )
                            return@updateSession cur
                        }
                        if (cur.authorizationCodeUsed) {
                            tokenError = OpenId4VciProtocolException(
                                HttpStatusCode.BadRequest,
                                "invalid_grant",
                                "Authorization code already used",
                            )
                            return@updateSession cur
                        }
                        if (cur.redirectUri != null) {
                            if (redirectUriParam == null || redirectUriParam != cur.redirectUri) {
                                tokenError = OpenId4VciProtocolException(
                                    HttpStatusCode.BadRequest,
                                    "invalid_grant",
                                    "Missing or mismatched 'redirect_uri'",
                                )
                                return@updateSession cur
                            }
                        }
                        val expectedChallenge = cur.codeChallengeBase64Url
                        if (expectedChallenge == null) {
                            tokenError = OpenId4VciProtocolException(
                                HttpStatusCode.BadRequest,
                                "invalid_grant",
                                "Missing code_challenge",
                            )
                            return@updateSession cur
                        }
                        val expectedBytes = try {
                            expectedChallenge.fromBase64Url().toByteArray()
                        } catch (_: IllegalArgumentException) {
                            null
                        }
                        if (expectedBytes == null || !MessageDigest.isEqual(pkceActualDigest, expectedBytes)) {
                            tokenError = OpenId4VciProtocolException(
                                HttpStatusCode.BadRequest,
                                "invalid_grant",
                                "Invalid code_verifier",
                            )
                            return@updateSession cur
                        }
                        cur.copy(
                            authorizationCodeUsed = true,
                            dpopJwk = cur.dpopJwk ?: dpopJwkStr,
                            codeChallengeBase64Url = null,
                            redirectUri = null,
                            clientState = null,
                            expiresAtEpochSeconds = refreshExpiration.epochSeconds,
                        )
                    }
                    PRE_AUTHORIZED_GRANT_TYPE -> {
                        if (cur.flowType != IssuanceSession.FLOW_PRE_AUTHORIZED) {
                            tokenError = OpenId4VciProtocolException(
                                HttpStatusCode.BadRequest,
                                "invalid_grant",
                                "Invalid flow for pre-authorized_code",
                            )
                            return@updateSession cur
                        }
                        if (cur.preAuthorizedCodeUsed) {
                            tokenError = OpenId4VciProtocolException(
                                HttpStatusCode.BadRequest,
                                "invalid_grant",
                                "Pre-authorized code already used",
                            )
                            return@updateSession cur
                        }
                        val expectedHash = cur.txCodeHashBase64Url
                        if (expectedHash != null) {
                            if (cur.txCodeFailedAttempts >= IssuanceSession.MAX_TX_CODE_ATTEMPTS) {
                                tokenError = OpenId4VciProtocolException(
                                    HttpStatusCode.BadRequest,
                                    "invalid_grant",
                                    "Pre-authorized code locked after too many failed tx_code attempts",
                                )
                                return@updateSession cur
                            }
                            if (txCodeActualHash == null) {
                                tokenError = invalidRequest("Missing parameter 'tx_code'")
                                return@updateSession cur
                            }
                            val expectedBytes = try {
                                expectedHash.fromBase64Url().toByteArray()
                            } catch (_: IllegalArgumentException) {
                                null
                            }
                            if (expectedBytes == null || !MessageDigest.isEqual(txCodeActualHash, expectedBytes)) {
                                tokenError = OpenId4VciProtocolException(
                                    HttpStatusCode.BadRequest,
                                    "invalid_grant",
                                    "Incorrect 'tx_code' parameter value",
                                )
                                // Return incremented attempt count so updateSession persists it atomically.
                                return@updateSession cur.copy(txCodeFailedAttempts = cur.txCodeFailedAttempts + 1)
                            }
                        } else if (txCodeParam != null) {
                            tokenError = invalidRequest("'tx_code' parameter must not be supplied")
                            return@updateSession cur
                        }
                        cur.copy(
                            preAuthorizedCodeUsed = true,
                            clientId = clientId,
                            walletName = wallet.displayName,
                            clientAttestationJwk = attestationJwkStr,
                            dpopJwk = dpopJwkStr,
                            expiresAtEpochSeconds = refreshExpiration.epochSeconds,
                        )
                    }
                    else -> cur.copy(expiresAtEpochSeconds = refreshExpiration.epochSeconds)
                }
            }
        } finally {
            pkceActualDigest?.secureZero()
            txCodeActualHash?.secureZero()
        }
        tokenError?.let { throw it }
        if (updated == null) {
            throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_grant", "Session expired")
        }

        val accessToken = keyService.encryptOpaque(OpaqueCodeType.ACCESS_TOKEN, updated.id, accessTokenTtl)
        val refreshToken = keyService.encryptOpaque(OpaqueCodeType.REFRESH_TOKEN, updated.id, 7.days)
        val nextDpopNonce = nonceStore.issueAsDPoPNonce()
        val nextChallenge = nonceStore.issueAttestationChallenge()
        return ProtocolHttpResponse(
            status = HttpStatusCode.OK,
            body = buildJsonObject {
                put("access_token", accessToken)
                put("refresh_token", refreshToken)
                put("expires_in", accessTokenTtl.inWholeSeconds.toInt())
                put("token_type", "DPoP")
            }.toString(),
            headers = mapOf(
                "DPoP-Nonce" to nextDpopNonce,
                "OAuth-Client-Attestation-Challenge" to nextChallenge,
            ),
        )
    }

    /**
     * Handles `POST /issuer/credential`.
     */
    suspend fun handleCredential(request: ApplicationRequest, bodyText: String): ProtocolHttpResponse {
        val accessToken = extractDPoPAccessToken(request)
        val sessionId = try {
            keyService.decryptOpaque(OpaqueCodeType.ACCESS_TOKEN, accessToken)
        } catch (e: IllegalArgumentException) {
            throw OpenId4VciProtocolException(HttpStatusCode.Unauthorized, "invalid_token", e.message ?: "Invalid access token")
        }
        val state = sessionStore.getSession(sessionId)
            ?: throw OpenId4VciProtocolException(HttpStatusCode.Unauthorized, "invalid_token", "Session not found or expired")
        val dpopKey = state.dpopJwk?.let { PublicKey.fromJwk(Json.parseToJsonElementBounded(it).jsonObject) }
            ?: throw OpenId4VciProtocolException(HttpStatusCode.Unauthorized, "invalid_token", "Session missing DPoP key")
        val clientId = state.clientId
            ?: throw OpenId4VciProtocolException(HttpStatusCode.Unauthorized, "invalid_token", "Session missing client_id")
        val sessionWalletName = state.walletName
            ?: throw OpenId4VciProtocolException(HttpStatusCode.Unauthorized, "invalid_token", "Session missing wallet binding")
        if (walletStore.getWallet(sessionWalletName) == null) {
            throw OpenId4VciProtocolException(
                HttpStatusCode.Unauthorized,
                "invalid_token",
                "Wallet is no longer registered",
            )
        }

        try {
            validateDPoP(
                request = request,
                publicKey = dpopKey,
                clientId = clientId,
                expectedHtu = "$normalizedBaseUrl/credential",
                accessToken = accessToken,
                isResourceServer = true,
                initial = false,
            )
        } catch (_: ChallengeInvalidException) {
            return respondNewDPoPNonce(isResourceServer = true)
        }

        val json = try {
            Json.parseToJsonElementBounded(bodyText) as? JsonObject
                ?: throw invalidRequest("Credential request body must be a JSON object")
        } catch (e: CancellationException) {
            throw e
        } catch (e: OpenId4VciProtocolException) {
            throw e
        } catch (e: Exception) {
            throw invalidRequest("Malformed JSON in credential request: ${e.message}")
        }

        val requestedConfigId = (json["credential_configuration_id"] as? JsonPrimitive)?.content
        val requestedCredIdentifier = (json["credential_identifier"] as? JsonPrimitive)?.content
        if (requestedConfigId != null && requestedCredIdentifier != null) {
            throw invalidRequest("Specify only one of 'credential_configuration_id' or 'credential_identifier'")
        }
        val configId = requestedConfigId ?: requestedCredIdentifier ?: state.configurationId
        if (configId != state.configurationId) {
            throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "invalid_credential_request",
                "Requested credential '$configId' does not match authorized configuration '${state.configurationId}'",
            )
        }
        val factory = registry.byId[configId]
            ?: throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "unsupported_credential_type",
                "Unsupported credential configuration '$configId'",
            )
        val now = clock.now()
        val authKeys: List<PublicKey?> = if (factory.isKeyless) {
            if (json.containsKey("proofs") || json.containsKey("proof")) {
                throw invalidRequest("Keyless credential '$configId' must not include proofs")
            }
            listOf(null)
        } else {
            val keys = extractAndVerifyProofKeys(json, factory, sessionWalletName, now)
            if (keys.size > BATCH_SIZE) {
                throw invalidRequest("Batch size ${keys.size} exceeds maximum of $BATCH_SIZE")
            }
            keys
        }

        val identityId = state.identityId
            ?: throw invalidRequest("Session has no authorized identity")
        val identity = systemOfRecordStore.getIdentity(identityId)
            ?: throw invalidRequest("Authorized identity '$identityId' no longer exists")
        val baseDraft = factory.buildDraft(identity, state.instanceId, systemOfRecordStore, now)
        val resolvedDraft = validateAndResolveDraft(
            baseDraft = baseDraft,
            submittedDraft = state.customDraft,
            systemOfRecordStore = systemOfRecordStore,
            now = now,
            recomputeDerivedAge = factory::recomputeDerivedAge,
        )
        val signingKey = keyService.getDsSigningKey()
        val mintedList = authKeys.map { key ->
            factory.mint(resolvedDraft, signingKey, normalizedBaseUrl, key, now)
        }
        val nextDpopNonce = nonceStore.issueRsDPoPNonce()
        val body = buildJsonObject {
            putJsonArray("credentials") {
                for (minted in mintedList) {
                    addJsonObject {
                        put("credential", minted.credential)
                    }
                }
            }
        }.toString()
        return ProtocolHttpResponse(
            status = HttpStatusCode.OK,
            body = body,
            headers = mapOf("DPoP-Nonce" to nextDpopNonce),
        )
    }

    private suspend fun extractAndVerifyProofKeys(
        json: JsonObject,
        factory: ToolsCredentialFactory,
        sessionWalletName: String,
        now: Instant,
    ): List<PublicKey> {
        val proofsObj = json["proofs"] as? JsonObject
            ?: throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Missing 'proofs' object")
        val proofType = when {
            proofsObj.containsKey("attestation") -> "attestation"
            proofsObj.containsKey("android_keystore_attestation") -> "android_keystore_attestation"
            proofsObj.containsKey("jwt") -> "jwt"
            else -> throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Unsupported proof type")
        }
        if (proofsObj.size != 1) {
            throw invalidRequest("Only a single proof type may be provided per credential request")
        }
        val proofs = proofsObj[proofType] as? JsonArray
            ?: throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "'proofs.$proofType' must be an array")
        if (proofs.isEmpty()) {
            throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "'proofs.$proofType' is empty")
        }
        if (proofs.size > BATCH_SIZE) {
            throw invalidRequest("Batch size ${proofs.size} exceeds maximum of $BATCH_SIZE")
        }
        return when (proofType) {
            "attestation" -> {
                val keys = mutableListOf<PublicKey>()
                var expectedNonce: String? = null
                for (entry in proofs) {
                    val jwtStr = (entry as? JsonPrimitive)?.content
                        ?: throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Invalid attestation proof")
                    val body = try {
                        validateJwt(
                            jwt = jwtStr,
                            jwtName = "Key attestation",
                            publicKey = null,
                            maxValidity = 10.minutes,
                            checks = mapOf(WebTokenCheck.TYP to "key-attestation+jwt"),
                            certificateChainValidator = { chain, atTime ->
                                // Enforce same-wallet binding: key attestation cert MUST belong to sessionWalletName!
                                val matched = walletStore.verifyKeyAttestationChain(chain, sessionWalletName, atTime)
                                    ?: throw InvalidRequestException(
                                        "Key attestation certificate does not match wallet '$sessionWalletName'"
                                    )
                                matched.displayName == sessionWalletName
                            },
                            atTime = now,
                        )
                    } catch (e: InvalidRequestException) {
                        throw OpenId4VciProtocolException(
                            HttpStatusCode.BadRequest,
                            "invalid_proof",
                            e.message ?: "Invalid key attestation",
                        )
                    } catch (e: IllegalArgumentException) {
                        throw OpenId4VciProtocolException(
                            HttpStatusCode.BadRequest,
                            "invalid_proof",
                            e.message ?: "Invalid key attestation",
                        )
                    }
                    val nonce = body["nonce"]?.jsonPrimitive?.content
                        ?: throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Key attestation missing 'nonce'")
                    if (expectedNonce == null) {
                        expectedNonce = nonce
                        try {
                            nonceStore.consumeCredentialNonce(nonce)
                        } catch (_: ChallengeInvalidException) {
                            throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_nonce", "Invalid or expired c_nonce")
                        }
                    } else if (nonce != expectedNonce) {
                        throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Inconsistent c_nonce across batch")
                    }
                    val attestedKeys = body["attested_keys"] as? JsonArray
                        ?: throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Missing 'attested_keys'")
                    if (attestedKeys.isEmpty()) {
                        throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "'attested_keys' is empty")
                    }
                    if (keys.size + attestedKeys.size > BATCH_SIZE) {
                        throw invalidRequest("Batch size ${keys.size + attestedKeys.size} exceeds maximum of $BATCH_SIZE")
                    }
                    for (k in attestedKeys) {
                        keys.add(PublicKey.fromJwk(k.jsonObject))
                    }
                }
                keys
            }
            "android_keystore_attestation" -> {
                if (!factory.acceptAndroidKeyAttestation) {
                    throw OpenId4VciProtocolException(
                        HttpStatusCode.BadRequest,
                        "invalid_proof",
                        "android_keystore_attestation is not accepted for '${factory.configurationId}'",
                    )
                }
                var expectedNonce: ByteString? = null
                proofs.map { proof ->
                    val chain = X509CertChain.fromX5c(proof)
                    val nonce = try {
                        validateAndroidKeyAttestation(
                            chain = chain,
                            challenge = null,
                            requireGmsAttestation = true,
                            requireVerifiedBootGreen = true,
                            requireKeyMintSecurityLevel = factory.keyMintSecurityLevel,
                            requireAppSignatureCertificateDigests = emptySet(),
                            requireAppPackages = emptySet(),
                            validateAt = now,
                        )
                    } catch (e: IllegalStateException) {
                        throw OpenId4VciProtocolException(
                            HttpStatusCode.BadRequest,
                            "invalid_proof",
                            e.message ?: "Invalid Android Key Attestation",
                        )
                    }
                    if (expectedNonce == null) {
                        expectedNonce = nonce
                        try {
                            nonceStore.consumeCredentialNonce(nonce.toByteArray().decodeToString())
                        } catch (_: ChallengeInvalidException) {
                            throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_nonce", "Invalid or expired c_nonce")
                        }
                    } else if (nonce != expectedNonce) {
                        throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Inconsistent c_nonce across batch")
                    }
                    chain.certificates.first().publicKey
                }
            }
            "jwt" -> {
                if (factory.requireKeyAttestation) {
                    throw OpenId4VciProtocolException(
                        HttpStatusCode.BadRequest,
                        "invalid_proof",
                        "Key attestation is required for '${factory.configurationId}'",
                    )
                }
                var expectedNonce: String? = null
                proofs.map { proof ->
                    val jwt = (proof as? JsonPrimitive)?.content
                        ?: throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Invalid jwt proof")
                    val head = parseAndValidatePinnedJwtHeader(
                        jwt = jwt,
                        jwtName = "jwt proof",
                        rejectKid = true,
                        errorCode = "invalid_proof",
                    )
                    val jwk = head["jwk"] as? JsonObject
                        ?: throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Missing 'jwk' in proof header")
                    val pubKey = PublicKey.fromJwk(jwk)
                    val body = try {
                        validateJwt(
                            jwt = jwt,
                            jwtName = "Proof of Possession",
                            publicKey = pubKey,
                            maxValidity = 10.minutes,
                            checks = mapOf(
                                WebTokenCheck.TYP to "openid4vci-proof+jwt",
                                WebTokenCheck.AUD to normalizedBaseUrl,
                            ),
                            atTime = now,
                        )
                    } catch (e: InvalidRequestException) {
                        throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", e.message ?: "Invalid proof JWT")
                    } catch (e: IllegalArgumentException) {
                        throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", e.message ?: "Invalid proof JWT")
                    }
                    val nonce = body["nonce"]?.jsonPrimitive?.content
                        ?: throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Proof JWT missing 'nonce'")
                    if (expectedNonce == null) {
                        expectedNonce = nonce
                        try {
                            nonceStore.consumeCredentialNonce(nonce)
                        } catch (_: ChallengeInvalidException) {
                            throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_nonce", "Invalid or expired c_nonce")
                        }
                    } else if (nonce != expectedNonce) {
                        throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Inconsistent c_nonce across batch")
                    }
                    pubKey
                }
            }
            else -> throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Unsupported proof type")
        }
    }

    private suspend fun validateWalletAttestation(
        request: ApplicationRequest,
        clientId: String,
    ): Pair<TrustedWalletRecord, PublicKey> {
        val jwt = request.headers["OAuth-Client-Attestation"]
            ?: throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "invalid_client_attestation",
                "Missing OAuth-Client-Attestation header",
            )
        var matchedWallet: TrustedWalletRecord? = null
        val now = clock.now()
        val body = try {
            validateJwt(
                jwt = jwt,
                jwtName = "Client Attestation",
                publicKey = null,
                maxValidity = Duration.INFINITE,
                checks = mapOf(
                    WebTokenCheck.TYP to "oauth-client-attestation+jwt",
                    WebTokenCheck.SUB to clientId,
                ),
                certificateChainValidator = { chain, atTime ->
                    val found = walletStore.verifyWalletAttestationChain(chain, atTime)
                        ?: throw InvalidRequestException("Wallet attestation certificate is not registered or invalid")
                    matchedWallet = found
                    true
                },
                atTime = now,
            )
        } catch (e: InvalidRequestException) {
            throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "invalid_client_attestation",
                e.message ?: "Invalid client attestation",
            )
        } catch (e: IllegalArgumentException) {
            val msg = if (e.cause is SignatureVerificationException) "Invalid client attestation signature" else e.message
            throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "invalid_client_attestation",
                msg ?: "Invalid client attestation",
            )
        }
        val wallet = matchedWallet
            ?: throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "invalid_client_attestation",
                "Client Attestation must include 'x5c' chained to a registered wallet certificate",
            )
        val cnfJwk = (body["cnf"] as? JsonObject)?.get("jwk") as? JsonObject
            ?: throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "invalid_client_attestation",
                "Client Attestation missing 'cnf.jwk'",
            )
        return wallet to PublicKey.fromJwk(cnfJwk)
    }

    private suspend fun validateWalletAttestationPoP(
        request: ApplicationRequest,
        clientId: String,
        attestationKey: PublicKey,
    ) {
        val popJwt = request.headers["OAuth-Client-Attestation-PoP"]
            ?: throw invalidRequest("Missing OAuth-Client-Attestation-PoP header")
        parseAndValidatePinnedJwtHeader(
            jwt = popJwt,
            jwtName = "Client Attestation PoP",
            rejectKid = false,
            errorCode = "invalid_client_attestation",
        )
        val now = clock.now()
        val body = try {
            validateJwt(
                jwt = popJwt,
                jwtName = "Client Attestation PoP",
                publicKey = attestationKey,
                maxValidity = 10.minutes,
                checks = mapOf(
                    WebTokenCheck.TYP to "oauth-client-attestation-pop+jwt",
                    WebTokenCheck.ISS to clientId,
                    WebTokenCheck.AUD to normalizedBaseUrl,
                    WebTokenCheck.CHALLENGE to "challenge",
                ),
                atTime = now,
                nonceValidator = nonceStore::consumeAttestationChallenge,
            )
        } catch (e: ChallengeInvalidException) {
            throw e
        } catch (e: InvalidRequestException) {
            throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "invalid_client_attestation",
                e.message ?: "Invalid client attestation PoP",
            )
        } catch (e: IllegalArgumentException) {
            throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "invalid_client_attestation",
                e.message ?: "Invalid client attestation PoP",
            )
        }
        val jti = body["jti"]?.jsonPrimitive?.content
            ?: throw invalidRequest("Client Attestation PoP missing 'jti'")
        val exp = (body["exp"] as? JsonPrimitive)?.content?.toLongOrNull()?.let { Instant.fromEpochSeconds(it) }
            ?: (now + 10.minutes)
        try {
            nonceStore.recordJti("client_att_pop:$clientId", jti, exp)
        } catch (e: IllegalArgumentException) {
            throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "invalid_client_attestation",
                e.message ?: "Replayed client attestation PoP jti",
            )
        }
    }

    private suspend fun validateDPoP(
        request: ApplicationRequest,
        publicKey: PublicKey,
        clientId: String,
        expectedHtu: String,
        accessToken: String?,
        isResourceServer: Boolean,
        initial: Boolean,
    ) {
        val dpop = request.headers["DPoP"]
            ?: throw invalidRequest("DPoP header is required")
        parseAndValidatePinnedJwtHeader(
            jwt = dpop,
            jwtName = "DPoP JWT",
            rejectKid = false,
            errorCode = "invalid_request",
        )
        val now = clock.now()
        val nonceValidator: suspend (String) -> Unit = if (isResourceServer) {
            nonceStore::consumeRsDPoPNonce
        } else {
            nonceStore::consumeAsDPoPNonce
        }
        val checks = buildMap {
            put(WebTokenCheck.TYP, "dpop+jwt")
            put(WebTokenCheck.HTM, request.local.method.value)
            put(WebTokenCheck.HTU, expectedHtu)
            if (!initial) {
                put(WebTokenCheck.CHALLENGE, "nonce")
            }
            if (accessToken != null) {
                val ath = Crypto.digest(Algorithm.SHA256, ByteString(accessToken.encodeToByteArray())).toBase64Url()
                put(WebTokenCheck.ATH, ath)
            }
        }
        val body = try {
            validateJwt(
                jwt = dpop,
                jwtName = "DPoP JWT",
                publicKey = publicKey,
                maxValidity = 10.minutes,
                checks = checks,
                atTime = now,
                nonceValidator = nonceValidator,
            )
        } catch (e: ChallengeInvalidException) {
            throw e
        } catch (e: InvalidRequestException) {
            throw invalidRequest(e.message ?: "Invalid DPoP JWT")
        } catch (e: IllegalArgumentException) {
            throw invalidRequest(e.message ?: "Invalid DPoP JWT")
        }
        if (accessToken == null && body.containsKey("ath")) {
            throw invalidRequest("DPoP JWT must not include 'ath' without an access token")
        }
        val jti = body["jti"]?.jsonPrimitive?.content
            ?: throw invalidRequest("DPoP JWT missing 'jti'")
        val exp = (body["exp"] as? JsonPrimitive)?.content?.toLongOrNull()?.let { Instant.fromEpochSeconds(it) }
            ?: (now + 10.minutes)
        nonceStore.recordJti("dpop:$clientId", jti, exp)
    }

    private fun parseAndValidatePinnedJwtHeader(
        jwt: String,
        jwtName: String,
        rejectKid: Boolean,
        errorCode: String,
    ): JsonObject {
        val parts = jwt.split('.')
        if (parts.size != 3) {
            throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, errorCode, "Malformed $jwtName")
        }
        val header = try {
            Json.parseToJsonElementBounded(parts[0].fromBase64Url().toByteArray().decodeToString()).jsonObject
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, errorCode, "Malformed $jwtName header")
        }
        // Reject x5c alongside pinned public keys to prevent validateJwt() from switching verification
        // to an x5c leaf key while binding credentials/sessions to the caller-supplied publicKey/jwk.
        if (header.containsKey("x5c")) {
            throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, errorCode, "$jwtName must not include 'x5c'")
        }
        if (rejectKid && header.containsKey("kid")) {
            throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, errorCode, "$jwtName must not include 'kid' with 'jwk'")
        }
        return header
    }

    private fun extractClientIdFromAttestationHeader(request: ApplicationRequest): String? {
        val jwt = request.headers["OAuth-Client-Attestation"] ?: return null
        val parts = jwt.split('.')
        if (parts.size != 3) return null
        return try {
            val payload = Json.parseToJsonElementBounded(
                parts[1].fromBase64Url().toByteArray().decodeToString()
            ) as? JsonObject ?: return null
            (payload["sub"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()?.takeIf { it.isNotEmpty() }
        } catch (_: Exception) {
            null
        }
    }

    private fun extractInitialDPoPKey(request: ApplicationRequest): PublicKey? {
        val dpopJwt = request.headers["DPoP"] ?: return null
        val parts = dpopJwt.split('.')
        if (parts.size != 3) {
            throw invalidRequest("Malformed DPoP JWT")
        }
        val header = try {
            Json.parseToJsonElementBounded(parts[0].fromBase64Url().toByteArray().decodeToString()).jsonObject
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            throw invalidRequest("Malformed DPoP JWT header")
        }
        val jwk = header["jwk"] as? JsonObject
            ?: throw invalidRequest("DPoP JWT header missing 'jwk'")
        return PublicKey.fromJwk(jwk)
    }

    private fun extractDPoPAccessToken(request: ApplicationRequest): String {
        val auth = request.headers["Authorization"]
            ?: throw OpenId4VciProtocolException(HttpStatusCode.Unauthorized, "invalid_token", "Missing Authorization header")
        if (!auth.startsWith("DPoP ", ignoreCase = true)) {
            throw OpenId4VciProtocolException(HttpStatusCode.Unauthorized, "invalid_token", "DPoP Authorization header required")
        }
        return auth.substring(5).trim().takeIf { it.isNotEmpty() }
            ?: throw OpenId4VciProtocolException(HttpStatusCode.Unauthorized, "invalid_token", "Empty DPoP access token")
    }

    private suspend fun respondNewAttestationChallenge(): ProtocolHttpResponse {
        val dpopNonce = nonceStore.issueAsDPoPNonce()
        val challenge = nonceStore.issueAttestationChallenge()
        return ProtocolHttpResponse(
            status = HttpStatusCode.BadRequest,
            body = buildJsonObject {
                put("error", "use_attestation_challenge")
            }.toString(),
            headers = mapOf(
                "DPoP-Nonce" to dpopNonce,
                "OAuth-Client-Attestation-Challenge" to challenge,
            ),
        )
    }

    private suspend fun respondNewDPoPNonce(isResourceServer: Boolean): ProtocolHttpResponse {
        val dpopNonce = if (isResourceServer) nonceStore.issueRsDPoPNonce() else nonceStore.issueAsDPoPNonce()
        val headers = mutableMapOf(
            "DPoP-Nonce" to dpopNonce,
            "WWW-Authenticate" to "DPoP error=\"use_dpop_nonce\"",
        )
        if (!isResourceServer) {
            headers["OAuth-Client-Attestation-Challenge"] = nonceStore.issueAttestationChallenge()
        }
        return ProtocolHttpResponse(
            status = HttpStatusCode.Unauthorized,
            body = buildJsonObject {
                put("error", "use_dpop_nonce")
                put("error_description", "Use fresh DPoP nonce")
            }.toString(),
            headers = headers,
        )
    }

    private suspend fun resolveParSession(requestUri: String): IssuanceSession {
        if (!requestUri.startsWith(OAUTH_REQUEST_URI_PREFIX)) {
            throw invalidRequest("Invalid 'request_uri' prefix")
        }
        val code = requestUri.removePrefix(OAUTH_REQUEST_URI_PREFIX)
        val sessionId = try {
            keyService.decryptOpaque(OpaqueCodeType.PAR_CODE, code)
        } catch (e: IllegalArgumentException) {
            throw invalidRequest(e.message ?: "Invalid or expired request_uri")
        }
        return sessionStore.getSession(sessionId)
            ?: throw invalidRequest("Authorization session not found or expired")
    }

    private fun resolveScopeAndConfigurationId(parameters: Parameters): Pair<String, String> {
        val authDetailsRaw = parameters["authorization_details"]
        val configId = if (authDetailsRaw != null) {
            val arr = try {
                Json.parseToJsonElementBounded(authDetailsRaw) as? JsonArray
                    ?: throw invalidRequest("'authorization_details' must be a JSON array")
            } catch (e: CancellationException) {
                throw e
            } catch (e: OpenId4VciProtocolException) {
                throw e
            } catch (e: Exception) {
                throw invalidRequest("Invalid 'authorization_details' JSON")
            }
            if (arr.size != 1) {
                throw invalidRequest("Only single-element 'authorization_details' is supported")
            }
            val item = arr[0] as? JsonObject
                ?: throw invalidRequest("'authorization_details' entry must be a JSON object")
            if (item["type"]?.jsonPrimitive?.content != "openid_credential") {
                throw invalidRequest("Only 'openid_credential' authorization_details type is supported")
            }
            item["credential_configuration_id"]?.jsonPrimitive?.content
                ?: throw invalidRequest("Missing 'credential_configuration_id' in authorization_details")
        } else {
            val scopeParam = parameters["scope"]
                ?: throw invalidRequest("Either 'authorization_details' or 'scope' must be supplied")
            val match = registry.factories.firstOrNull { it.scope == scopeParam }
                ?: throw invalidRequest("Unsupported scope '$scopeParam'")
            match.configurationId
        }
        val factory = registry.byId[configId]
            ?: throw invalidRequest("Unsupported credential_configuration_id '$configId'")
        return factory.scope to factory.configurationId
    }

    private fun sanitizeDraftForStorage(
        resolved: ResolvedCredentialDraft,
        identityId: String,
    ): CredentialClaimsDraft {
        // Keep previewUrl and unmodifiedRef for identity portraits; keep rawBase64 for uploaded images
        // so minting at /credential reproduces the exact customized bytes (including raw JP2).
        return resolved.base.copy(
            groups = resolved.base.groups.map { group ->
                group.copy(
                    fields = group.fields.map { field ->
                        val ref = field.imageValue?.unmodifiedRef
                        if (field.type == "image" &&
                            (ref == "identity_portrait:$identityId" || ref == "identity_signature:$identityId")
                        ) {
                            field.copy(imageValue = field.imageValue.copy(rawBase64 = null))
                        } else {
                            field
                        }
                    }
                )
            }
        )
    }

    companion object {
        const val OAUTH_REQUEST_URI_PREFIX = "urn:ietf:params:oauth:request_uri:"
        const val PRE_AUTHORIZED_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:pre-authorized_code"
        const val WALLET_ONBOARDING_ISSUE_URL = "https://github.com/openwallet-foundation/multipaz/issues/new"
        const val BATCH_SIZE = 12
        private val PAR_TIMEOUT = 5.minutes
        private val PREAUTH_OFFER_TTL = 20.hours
        private val SCHEME_REGEX = Regex("^[a-zA-Z][a-zA-Z0-9+.-]{1,63}$")
        private val FORBIDDEN_REDIRECT_SCHEMES = setOf("javascript", "data", "vbscript", "file", "blob")
        private const val NUMERIC_ALPHABET = "0123456789"
        private const val ALPHANUMERIC_ALPHABET = "23456789ABCDEFGHJKLMNPRSTUVWXYZ"

        private fun invalidRequest(message: String): OpenId4VciProtocolException =
            OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_request", message)

        internal fun validateRedirectUri(raw: String): String {
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed.length > 2048 || '#' in trimmed ||
                trimmed.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F }
            ) {
                throw invalidRequest("Invalid 'redirect_uri'")
            }
            val uri = try {
                URI(trimmed)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                throw invalidRequest("Malformed 'redirect_uri'")
            }
            val scheme = uri.scheme?.lowercase()
                ?: throw invalidRequest("'redirect_uri' must include a scheme")
            if (scheme in FORBIDDEN_REDIRECT_SCHEMES) {
                throw invalidRequest("Forbidden 'redirect_uri' scheme '$scheme'")
            }
            return trimmed
        }

        private fun validateOfferScheme(raw: String): String {
            val cleaned = raw.trim().removeSuffix("://").removeSuffix(":")
            if (!SCHEME_REGEX.matches(cleaned) || cleaned.lowercase() in FORBIDDEN_REDIRECT_SCHEMES) {
                throw invalidRequest("Invalid offer URI scheme '$raw'")
            }
            return cleaned
        }

        private fun parseTxKind(txKind: String, txPrompt: String?): Triple<Boolean, Int, String>? {
            val kind = txKind.trim().lowercase()
            if (kind == "none" || kind.isEmpty()) return null
            val isNumeric = when {
                kind.startsWith("n") -> true
                kind.startsWith("a") -> false
                else -> throw invalidRequest("Invalid txKind '$txKind'")
            }
            val len = kind.substring(1).toIntOrNull()
                ?: throw invalidRequest("Invalid txKind length in '$txKind'")
            if (len !in 4..8) {
                throw invalidRequest("Transaction code length must be between 4 and 8")
            }
            val prompt = txPrompt?.trim()?.takeIf { it.isNotEmpty() }?.take(120) ?: "Transaction Code"
            return Triple(isNumeric, len, prompt)
        }

        private fun generateTxCode(isNumeric: Boolean, length: Int, random: Random): String {
            val alphabet = if (isNumeric) NUMERIC_ALPHABET else ALPHANUMERIC_ALPHABET
            return buildString(length) {
                repeat(length) {
                    append(alphabet[random.nextInt(alphabet.length)])
                }
            }
        }

        private fun buildRedirectUrl(redirectUri: String, params: Map<String, String>): String {
            val sep = if ('?' in redirectUri) "&" else "?"
            val query = params.entries.joinToString("&") { (k, v) ->
                "${k.encodeURLParameter()}=${v.encodeURLParameter()}"
            }
            return "$redirectUri$sep$query"
        }
    }
}

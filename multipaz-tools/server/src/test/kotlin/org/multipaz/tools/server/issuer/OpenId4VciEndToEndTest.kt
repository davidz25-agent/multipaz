@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import io.ktor.client.HttpClient
import io.ktor.client.request.forms.submitForm
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.Parameters
import io.ktor.http.contentType
import io.ktor.http.encodeURLParameter
import io.ktor.server.routing.routing
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborMap
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.cose.CoseSign1
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.provisioning.AuthorizationChallenge
import org.multipaz.provisioning.AuthorizationResponse
import org.multipaz.provisioning.CredentialKeyAttestation
import org.multipaz.provisioning.KeyBindingInfo
import org.multipaz.provisioning.openid4vci.OpenID4VCI
import org.multipaz.provisioning.openid4vci.OpenID4VCIBackend
import org.multipaz.provisioning.openid4vci.OpenID4VCIBackendUtil
import org.multipaz.provisioning.openid4vci.OpenID4VCIClientPreferences
import org.multipaz.provisioning.openid4vci.OpenID4VCILocalBackend
import org.multipaz.rpc.backend.BackendEnvironment
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.KeyAttestation
import org.multipaz.securearea.SecureArea
import org.multipaz.securearea.SecureAreaProvider
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.tools.server.TrustedIssuersService
import org.multipaz.tools.server.configureTrustedIssuersEndpoints
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import org.multipaz.webtoken.buildJwt
import java.net.URI
import java.net.URLDecoder
import java.nio.file.Files
import java.util.UUID
import kotlin.reflect.KClass
import kotlin.reflect.cast
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes

class OpenId4VciEndToEndTest {

    private val issuerBase = "https://tools.multipaz.org/issuer"
    private val json = Json { ignoreUnknownKeys = true }

    private data class TestWalletKeys(
        val name: String,
        val clientId: String,
        val walletAttKey: AsymmetricKey.X509CertifiedExplicit,
        val keyAttKey: AsymmetricKey.X509CertifiedExplicit,
        val clientPopKey: AsymmetricKey.AnonymousExplicit,
        val dpopKey: AsymmetricKey.AnonymousExplicit,
    )

    private suspend fun createWalletKeys(name: String, clientId: String): TestWalletKeys {
        val now = Clock.System.now()
        val wPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val wCert = X509Cert.Builder(
            publicKey = wPriv.publicKey,
            signingKey = AsymmetricKey.anonymous(wPriv, Algorithm.ESP256),
            serialNumber = ASN1Integer.fromRandom(64),
            subject = X500Name.fromName("CN=$name Wallet Attestation,C=US"),
            issuer = X500Name.fromName("CN=$name Wallet Attestation,C=US"),
            validFrom = now - 1.days,
            validUntil = now + 365.days,
        ).includeSubjectKeyIdentifier().build()

        val kPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val kCert = X509Cert.Builder(
            publicKey = kPriv.publicKey,
            signingKey = AsymmetricKey.anonymous(kPriv, Algorithm.ESP256),
            serialNumber = ASN1Integer.fromRandom(64),
            subject = X500Name.fromName("CN=$name Key Attestation,C=US"),
            issuer = X500Name.fromName("CN=$name Key Attestation,C=US"),
            validFrom = now - 1.days,
            validUntil = now + 365.days,
        ).includeSubjectKeyIdentifier().build()

        return TestWalletKeys(
            name = name,
            clientId = clientId,
            walletAttKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(wCert)), wPriv, Algorithm.ESP256),
            keyAttKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(kCert)), kPriv, Algorithm.ESP256),
            clientPopKey = AsymmetricKey.AnonymousExplicit(Crypto.createEcPrivateKey(EcCurve.P256), Algorithm.ESP256),
            dpopKey = AsymmetricKey.AnonymousExplicit(Crypto.createEcPrivateKey(EcCurve.P256), Algorithm.ESP256),
        )
    }

    private suspend fun buildWalletAttestation(w: TestWalletKeys): String =
        OpenID4VCIBackendUtil.createWalletAttestation(
            signingKey = w.walletAttKey,
            clientId = w.clientId,
            attestationIssuer = w.walletAttKey.subject,
            attestedKey = w.clientPopKey.publicKey,
            nonce = null,
            walletName = w.name,
            walletLink = "https://wallet.example",
        )

    private suspend fun buildClientPop(
        w: TestWalletKeys,
        challenge: String,
        jti: String = UUID.randomUUID().toString(),
    ): String = buildJwt(
        type = "oauth-client-attestation-pop+jwt",
        key = w.clientPopKey,
        expiresIn = 5.minutes,
    ) {
        put("iss", w.clientId)
        put("aud", issuerBase)
        put("jti", jti)
        put("challenge", challenge)
    }

    private suspend fun buildDPoP(
        w: TestWalletKeys,
        htu: String,
        nonce: String?,
        accessToken: String? = null,
        jti: String = UUID.randomUUID().toString(),
    ): String = buildJwt(
        type = "dpop+jwt",
        key = w.dpopKey,
        header = { put("jwk", w.dpopKey.publicKey.toJwk()) },
        expiresIn = 5.minutes,
    ) {
        put("htm", "POST")
        put("htu", htu)
        put("jti", jti)
        if (nonce != null) put("nonce", nonce)
        if (accessToken != null) {
            put("ath", Crypto.digest(Algorithm.SHA256, ByteString(accessToken.encodeToByteArray())).toBase64Url())
        }
    }

    private suspend fun fetchChallenge(client: HttpClient): Pair<String, String> {
        val resp = client.post("/issuer/challenge")
        assertEquals(HttpStatusCode.OK, resp.status)
        val challenge = json.parseToJsonElement(resp.bodyAsText()).jsonObject["attestation_challenge"]!!.jsonPrimitive.content
        val dpopNonce = assertNotNull(resp.headers["DPoP-Nonce"])
        return challenge to dpopNonce
    }

    private suspend fun fetchCNonce(client: HttpClient): Pair<String, String> {
        val resp = client.post("/issuer/nonce")
        assertEquals(HttpStatusCode.OK, resp.status)
        val cNonce = json.parseToJsonElement(resp.bodyAsText()).jsonObject["c_nonce"]!!.jsonPrimitive.content
        val dpopNonce = assertNotNull(resp.headers["DPoP-Nonce"])
        return cNonce to dpopNonce
    }

    private fun extractMdocElement(credentialB64: String, ns: String, elemId: String): String {
        val issuerSigned = Cbor.decode(credentialB64.fromBase64Url()) as CborMap
        val items = (issuerSigned["nameSpaces"] as CborMap)[ns].asArray
        val entry = items.map { it.asTaggedEncodedCbor as CborMap }
            .first { it["elementIdentifier"].asTstr == elemId }
        return entry["elementValue"].asTstr
    }

    private fun withEnv(
        block: suspend (
            keys: IssuerKeyService,
            wallets: TrustedWalletStore,
            sor: SystemOfRecordStore,
            service: OpenId4VciService,
            trustedIssuers: TrustedIssuersService,
        ) -> Unit,
    ) = runTest {
        val dir = Files.createTempDirectory("multipaz-openid4vci-e2e")
        val storage = openIssuerDatabase(dir.resolve("issuer.db").toString())
        val keys = IssuerKeyService.create(storage, issuerBaseUrl = issuerBase)
        val wallets = TrustedWalletStore.create(storage)
        val sor = SystemOfRecordStore.create(storage)
        val sessions = IssuanceSessionStore.create(storage)
        val nonces = IssuerNonceStore()
        val service = OpenId4VciService(issuerBase, keys, wallets, sor, sessions, nonces)
        val trustedIssuers = TrustedIssuersService.fromJson("""{"trusted_issuers":[]}""")
            .withAdditionalEntries(listOf(keys.toTrustedIssuerEntryDto()))
        try {
            block(keys, wallets, sor, service, trustedIssuers)
        } finally {
            keys.close()
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun authCodeFlowWithCustomizationAndAutoTrustedIaca() = withEnv { keys, wallets, _, service, trustedIssuers ->
        val walletA = createWalletKeys("Wallet A", "client-a")
        wallets.addWallet(
            walletA.name,
            walletA.walletAttKey.certChain.certificates.first().toPem(),
            walletA.keyAttKey.certChain.certificates.first().toPem(),
        )

        testApplication {
            application {
                routing {
                    configureIssuerEndpoints(service)
                    configureTrustedIssuersEndpoints(trustedIssuers)
                }
            }

            // 1. Metadata discovery.
            assertEquals(HttpStatusCode.OK, client.get("/.well-known/openid-credential-issuer/issuer").status)
            assertEquals(HttpStatusCode.OK, client.get("/.well-known/oauth-authorization-server/issuer").status)

            // 2. Server IACA auto-injected into trusted-issuers with test_only = false.
            val tiResp = client.get("/api/verifier/trusted-issuers")
            assertEquals(HttpStatusCode.OK, tiResp.status)
            val tiArr = json.parseToJsonElement(tiResp.bodyAsText()).jsonObject["trusted_issuers"]!!.jsonArray
            val toolsIssuer = tiArr.map { it.jsonObject }
                .firstOrNull { it["display_name"]?.jsonPrimitive?.content == "Multipaz Tools Issuer" }
            assertNotNull(toolsIssuer, "Multipaz Tools Issuer IACA must be auto-trusted")
            assertFalse(toolsIssuer["test_only"]?.jsonPrimitive?.content?.toBoolean() ?: false)
            assertFalse(trustedIssuers.getEntries().first { it.displayName == "Multipaz Tools Issuer" }.testOnly)

            // 3. PAR request with PKCE S256.
            val verifier = "a".repeat(64)
            val codeChallenge = Crypto.digest(Algorithm.SHA256, ByteString(verifier.encodeToByteArray())).toBase64Url()
            val (parChallenge, parDpopNonce) = fetchChallenge(client)
            val parWa = buildWalletAttestation(walletA)
            val parPop = buildClientPop(walletA, parChallenge)
            val parDpop = buildDPoP(walletA, "$issuerBase/par", parDpopNonce)
            val parResp = client.submitForm(
                url = "/issuer/par",
                formParameters = Parameters.build {
                    append("client_id", walletA.clientId)
                    append("response_type", "code")
                    append("code_challenge", codeChallenge)
                    append("code_challenge_method", "S256")
                    append("redirect_uri", "https://wallet.example/callback")
                    append("state", "xyz-state")
                    append("scope", "mDL")
                },
            ) {
                header("OAuth-Client-Attestation", parWa)
                header("OAuth-Client-Attestation-PoP", parPop)
                header("DPoP", parDpop)
            }
            assertEquals(HttpStatusCode.Created, parResp.status)
            val requestUri = json.parseToJsonElement(parResp.bodyAsText()).jsonObject["request_uri"]!!.jsonPrimitive.content

            // 4. Customize family_name via /api/issuer/authorize-decision.
            val draftText = client.get("/api/issuer/draft?configuration_id=mDL&identity_id=erika_mustermann").bodyAsText()
            val baseDraft = json.decodeFromString(CredentialClaimsDraft.serializer(), draftText)
            val customDraft = baseDraft.copy(
                groups = baseDraft.groups.map { g ->
                    g.copy(fields = g.fields.map { f ->
                        if (f.id == "family_name") f.copy(value = "CustomName") else f
                    })
                }
            )
            val decisionResp = client.post("/api/issuer/authorize-decision") {
                contentType(ContentType.Application.Json)
                setBody(
                    json.encodeToString(
                        AuthorizeDecisionRequestDto.serializer(),
                        AuthorizeDecisionRequestDto(
                            requestUri = requestUri,
                            approved = true,
                            identityId = "erika_mustermann",
                            draft = customDraft,
                        ),
                    )
                )
            }
            assertEquals(HttpStatusCode.OK, decisionResp.status)
            val redirectUrl = json.decodeFromString(AuthorizeDecisionResponseDto.serializer(), decisionResp.bodyAsText()).redirectUrl
            val query = URI(redirectUrl).rawQuery.split('&').associate {
                val idx = it.indexOf('=')
                it.substring(0, idx) to it.substring(idx + 1)
            }
            val authCode = assertNotNull(query["code"])
            assertEquals("xyz-state", query["state"])

            // 5. Exchange auth code -> access token (RFC 6749 §4.1.3 requires matching redirect_uri).
            val (tokChallenge, tokDpopNonce) = fetchChallenge(client)
            val tokWa = buildWalletAttestation(walletA)
            val tokPop = buildClientPop(walletA, tokChallenge)
            val tokDpop = buildDPoP(walletA, "$issuerBase/token", tokDpopNonce)
            val tokResp = client.submitForm(
                url = "/issuer/token",
                formParameters = Parameters.build {
                    append("grant_type", "authorization_code")
                    append("code", authCode)
                    append("code_verifier", verifier)
                    append("redirect_uri", "https://wallet.example/callback")
                },
            ) {
                header("OAuth-Client-Attestation", tokWa)
                header("OAuth-Client-Attestation-PoP", tokPop)
                header("DPoP", tokDpop)
            }
            assertEquals(HttpStatusCode.OK, tokResp.status)
            val accessToken = json.parseToJsonElement(tokResp.bodyAsText()).jsonObject["access_token"]!!.jsonPrimitive.content

            // 6. Replaying authorization_code fails.
            val (replayChallenge, replayDpopNonce) = fetchChallenge(client)
            val replayWa = buildWalletAttestation(walletA)
            val replayPop = buildClientPop(walletA, replayChallenge)
            val replayDpop = buildDPoP(walletA, "$issuerBase/token", replayDpopNonce)
            val replayResp = client.submitForm(
                url = "/issuer/token",
                formParameters = Parameters.build {
                    append("grant_type", "authorization_code")
                    append("code", authCode)
                    append("code_verifier", verifier)
                    append("redirect_uri", "https://wallet.example/callback")
                },
            ) {
                header("OAuth-Client-Attestation", replayWa)
                header("OAuth-Client-Attestation-PoP", replayPop)
                header("DPoP", replayDpop)
            }
            assertEquals(HttpStatusCode.BadRequest, replayResp.status)

            // 7. Fetch c_nonce & mint credential.
            val (cNonce, rsDpopNonce) = fetchCNonce(client)
            val holderKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
            val keyAttJwt = OpenID4VCIBackendUtil.createJwtKeyAttestation(
                signingKey = walletA.keyAttKey,
                attestationIssuer = walletA.keyAttKey.subject,
                keysToAttest = listOf(CredentialKeyAttestation("cred-1", KeyAttestation(holderKey, null))),
                challenge = cNonce,
            )
            val credDpop = buildDPoP(walletA, "$issuerBase/credential", rsDpopNonce, accessToken)
            val credResp = client.post("/issuer/credential") {
                header("Authorization", "DPoP $accessToken")
                header("DPoP", credDpop)
                contentType(ContentType.Application.Json)
                setBody(
                    buildJsonObject {
                        put("credential_configuration_id", "mDL")
                        putJsonObject("proofs") {
                            putJsonArray("attestation") { add(keyAttJwt) }
                        }
                    }.toString()
                )
            }
            assertEquals(HttpStatusCode.OK, credResp.status)
            val credB64 = json.parseToJsonElement(credResp.bodyAsText())
                .jsonObject["credentials"]!!.jsonArray[0].jsonObject["credential"]!!.jsonPrimitive.content
            assertEquals("CustomName", extractMdocElement(credB64, "org.iso.18013.5.1", "family_name"))

            // Verify IssuerAuth chains to server IACA.
            val issuerSigned = Cbor.decode(credB64.fromBase64Url()) as CborMap
            val issuerAuth = CoseSign1.fromDataItem(issuerSigned["issuerAuth"])
            val dsCert = issuerAuth.unprotectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN)]!!.asX509CertChain.certificates.first()
            dsCert.verify(keys.iacaCert.publicKey)
            Cose.coseSign1Check(dsCert.publicKey, null, issuerAuth, Algorithm.ESP256)

            // 8. Reusing c_nonce fails with invalid_nonce.
            val (_, rsDpopNonce2) = fetchCNonce(client)
            val reuseDpop = buildDPoP(walletA, "$issuerBase/credential", rsDpopNonce2, accessToken)
            val reuseNonceResp = client.post("/issuer/credential") {
                header("Authorization", "DPoP $accessToken")
                header("DPoP", reuseDpop)
                contentType(ContentType.Application.Json)
                setBody(
                    buildJsonObject {
                        put("credential_configuration_id", "mDL")
                        putJsonObject("proofs") { putJsonArray("attestation") { add(keyAttJwt) } }
                    }.toString()
                )
            }
            assertEquals(HttpStatusCode.BadRequest, reuseNonceResp.status)
            assertEquals(
                "invalid_nonce",
                json.parseToJsonElement(reuseNonceResp.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
            )

            // 9. Cross-configuration substitution fails.
            val (cNonce3, rsDpopNonce3) = fetchCNonce(client)
            val keyAtt3 = OpenID4VCIBackendUtil.createJwtKeyAttestation(
                signingKey = walletA.keyAttKey,
                attestationIssuer = walletA.keyAttKey.subject,
                keysToAttest = listOf(CredentialKeyAttestation("cred-3", KeyAttestation(holderKey, null))),
                challenge = cNonce3,
            )
            val wrongConfigDpop = buildDPoP(walletA, "$issuerBase/credential", rsDpopNonce3, accessToken)
            val wrongConfigResp = client.post("/issuer/credential") {
                header("Authorization", "DPoP $accessToken")
                header("DPoP", wrongConfigDpop)
                contentType(ContentType.Application.Json)
                setBody(
                    buildJsonObject {
                        put("credential_configuration_id", "pid_mdoc")
                        putJsonObject("proofs") { putJsonArray("attestation") { add(keyAtt3) } }
                    }.toString()
                )
            }
            assertEquals(HttpStatusCode.BadRequest, wrongConfigResp.status)
        }
    }

    @Test
    fun realOpenId4VciProvisioningClientAuthCodeAndPreAuthWithTxCode() = withEnv { keys, wallets, _, service, _ ->
        val wallet = createWalletKeys("SDK Client Wallet", "sdk-wallet-client")
        val certPem = wallet.walletAttKey.certChain.certificates.first().toPem()
        wallets.addWallet(wallet.name, certPem, certPem)

        val storage = EphemeralStorage()
        val secureArea: SecureArea = SoftwareSecureArea.create(storage)
        val secureAreaProvider = SecureAreaProvider(Dispatchers.Default) { secureArea }
        val clientPrefs = OpenID4VCIClientPreferences(
            clientId = wallet.clientId,
            redirectUrl = "https://wallet.example/redirect",
            locales = listOf("en-US"),
            signingAlgorithms = listOf(Algorithm.ESP256, Algorithm.ES256),
        )
        val backend = OpenID4VCILocalBackend(
            clientAssertionKey = wallet.walletAttKey,
            attestationKey = wallet.walletAttKey,
            clientId = wallet.clientId,
            walletName = wallet.name,
            walletLink = "https://wallet.example",
        )

        testApplication {
            externalServices {
                hosts("https://tools.multipaz.org") {
                    routing { configureIssuerEndpoints(service) }
                }
            }
            application {
                routing { configureIssuerEndpoints(service) }
            }
            val env = object : BackendEnvironment {
                override fun <T : Any> getInterface(clazz: KClass<T>): T? = when (clazz) {
                    HttpClient::class -> clazz.cast(client)
                    OpenID4VCIBackend::class -> clazz.cast(backend)
                    OpenID4VCIClientPreferences::class -> clazz.cast(clientPrefs)
                    SecureAreaProvider::class -> clazz.cast(secureAreaProvider)
                    else -> null
                }
            }

            withContext(env) {
                // A. Authorization Code Flow via OpenID4VCI.createClientFromOffer with customized claim.
                val authOfferJson = buildJsonObject {
                    put("credential_issuer", issuerBase)
                    putJsonArray("credential_configuration_ids") { add("mDL") }
                    putJsonObject("grants") {
                        putJsonObject("authorization_code") {}
                    }
                }.toString()
                val authOfferUri = "openid-credential-offer://?credential_offer=${authOfferJson.encodeURLParameter()}"
                val authClient = OpenID4VCI.createClientFromOffer(authOfferUri, clientPrefs)
                val authChallenges = authClient.getAuthorizationChallenges()
                assertEquals(1, authChallenges.size)
                val oauthChallenge = assertIs<AuthorizationChallenge.OAuth>(authChallenges.single())
                val reqUriEncoded = URI(oauthChallenge.url).rawQuery.split('&')
                    .map { it.split('=', limit = 2) }
                    .first { it[0] == "request_uri" }[1]
                val requestUri = URLDecoder.decode(reqUriEncoded, Charsets.UTF_8)

                val draftText = client.get("/api/issuer/draft?configuration_id=mDL&identity_id=erika_mustermann").bodyAsText()
                val baseDraft = json.decodeFromString(CredentialClaimsDraft.serializer(), draftText)
                val customDraft = baseDraft.copy(
                    groups = baseDraft.groups.map { g ->
                        g.copy(fields = g.fields.map { f ->
                            if (f.id == "family_name") f.copy(value = "SdkClientCustom") else f
                        })
                    }
                )
                val decisionResp = client.post("/api/issuer/authorize-decision") {
                    contentType(ContentType.Application.Json)
                    setBody(
                        json.encodeToString(
                            AuthorizeDecisionRequestDto.serializer(),
                            AuthorizeDecisionRequestDto(
                                requestUri = requestUri,
                                approved = true,
                                identityId = "erika_mustermann",
                                draft = customDraft,
                            ),
                        )
                    )
                }
                assertEquals(HttpStatusCode.OK, decisionResp.status)
                val redirectUrl = json.decodeFromString(AuthorizeDecisionResponseDto.serializer(), decisionResp.bodyAsText()).redirectUrl

                authClient.authorize(AuthorizationResponse.OAuth(oauthChallenge.id, redirectUrl))
                assertTrue(authClient.getAuthorizationChallenges().isEmpty())

                val authCNonce = authClient.getKeyBindingChallenge()
                val keyInfo = secureArea.createKey(
                    alias = "sdk-mdl-key",
                    createKeySettings = CreateKeySettings(nonce = ByteString(authCNonce.encodeToByteArray())),
                )
                val credResult = authClient.obtainCredentials(
                    KeyBindingInfo.Attestation(
                        listOf(CredentialKeyAttestation("sdk-mdl-key", keyInfo.attestation))
                    )
                )
                val mintedAuth = credResult.certifications.single().issuerData.toBase64Url()
                assertEquals("SdkClientCustom", extractMdocElement(mintedAuth, "org.iso.18013.5.1", "family_name"))
                val authIssuerSigned = Cbor.decode(mintedAuth.fromBase64Url()) as CborMap
                val authIssuerAuth = CoseSign1.fromDataItem(authIssuerSigned["issuerAuth"])
                val authDsCert = authIssuerAuth.unprotectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN)]!!
                    .asX509CertChain.certificates.first()
                authDsCert.verify(keys.iacaCert.publicKey)
                Cose.coseSign1Check(authDsCert.publicKey, null, authIssuerAuth, Algorithm.ESP256)

                // B. Pre-authorized Offer Flow with tx_code via OpenID4VCI.createClientFromOffer.
                val preOffer = service.createPreauthorizedOffer(
                    PreauthorizedOfferRequestDto(
                        configurationId = "mDL",
                        identityId = "erika_mustermann",
                        txKind = "n4",
                    )
                )
                val preClient = OpenID4VCI.createClientFromOffer(preOffer.offerUri, clientPrefs)
                val preChallenges = preClient.getAuthorizationChallenges()
                assertEquals(1, preChallenges.size)
                val txChallenge = assertIs<AuthorizationChallenge.SecretText>(preChallenges.single())
                preClient.authorize(AuthorizationResponse.SecretText(txChallenge.id, assertNotNull(preOffer.txCode)))
                assertTrue(preClient.getAuthorizationChallenges().isEmpty())

                val preCNonce = preClient.getKeyBindingChallenge()
                val preKeyInfo = secureArea.createKey(
                    alias = "sdk-preauth-key",
                    createKeySettings = CreateKeySettings(nonce = ByteString(preCNonce.encodeToByteArray())),
                )
                val preCredResult = preClient.obtainCredentials(
                    KeyBindingInfo.Attestation(
                        listOf(CredentialKeyAttestation("sdk-preauth-key", preKeyInfo.attestation))
                    )
                )
                val mintedPre = preCredResult.certifications.single().issuerData.toBase64Url()
                assertEquals("Mustermann", extractMdocElement(mintedPre, "org.iso.18013.5.1", "family_name"))
                val preIssuerSigned = Cbor.decode(mintedPre.fromBase64Url()) as CborMap
                val preIssuerAuth = CoseSign1.fromDataItem(preIssuerSigned["issuerAuth"])
                val preDsCert = preIssuerAuth.unprotectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN)]!!
                    .asX509CertChain.certificates.first()
                preDsCert.verify(keys.iacaCert.publicKey)
                Cose.coseSign1Check(preDsCert.publicKey, null, preIssuerAuth, Algorithm.ESP256)
            }
        }
    }

    @Test
    fun negativeSecurityChecksCrossWalletBindingTxLockoutDeletionAndRedirects() = withEnv { _, wallets, _, service, _ ->
        val walletA = createWalletKeys("Wallet A", "client-a")
        val walletB = createWalletKeys("Wallet B", "client-b")
        val unregistered = createWalletKeys("Rogue Wallet", "client-rogue")
        wallets.addWallet(
            walletA.name,
            walletA.walletAttKey.certChain.certificates.first().toPem(),
            walletA.keyAttKey.certChain.certificates.first().toPem(),
        )
        wallets.addWallet(
            walletB.name,
            walletB.walletAttKey.certChain.certificates.first().toPem(),
            walletB.keyAttKey.certChain.certificates.first().toPem(),
        )

        testApplication {
            application {
                routing { configureIssuerEndpoints(service) }
            }

            // 1. Dangerous redirect_uri values rejected.
            val codeChallenge = Crypto.digest(Algorithm.SHA256, ByteString("v".repeat(48).encodeToByteArray())).toBase64Url()
            for (badRedirect in listOf("javascript:alert(1)", "https://app.example/cb#fragment")) {
                val (ch, dn) = fetchChallenge(client)
                val wa = buildWalletAttestation(walletA)
                val pop = buildClientPop(walletA, ch)
                val dpop = buildDPoP(walletA, "$issuerBase/par", dn)
                val r = client.submitForm(
                    url = "/issuer/par",
                    formParameters = Parameters.build {
                        append("client_id", walletA.clientId)
                        append("response_type", "code")
                        append("code_challenge", codeChallenge)
                        append("code_challenge_method", "S256")
                        append("redirect_uri", badRedirect)
                        append("scope", "mDL")
                    },
                ) {
                    header("OAuth-Client-Attestation", wa)
                    header("OAuth-Client-Attestation-PoP", pop)
                    header("DPoP", dpop)
                }
                assertEquals(HttpStatusCode.BadRequest, r.status, "Should reject redirect_uri=$badRedirect")
            }

            // 2. Unregistered wallet rejected at /par.
            val (uCh, uDn) = fetchChallenge(client)
            val uWa = buildWalletAttestation(unregistered)
            val uPop = buildClientPop(unregistered, uCh)
            val uDpop = buildDPoP(unregistered, "$issuerBase/par", uDn)
            val unregResp = client.submitForm(
                url = "/issuer/par",
                formParameters = Parameters.build {
                    append("client_id", unregistered.clientId)
                    append("response_type", "code")
                    append("code_challenge", codeChallenge)
                    append("code_challenge_method", "S256")
                    append("redirect_uri", "https://wallet.example/cb")
                    append("scope", "mDL")
                },
            ) {
                header("OAuth-Client-Attestation", uWa)
                header("OAuth-Client-Attestation-PoP", uPop)
                header("DPoP", uDpop)
            }
            assertEquals(HttpStatusCode.BadRequest, unregResp.status)
            assertEquals(
                "invalid_client_attestation",
                json.parseToJsonElement(unregResp.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
            )

            // 3. Cross-wallet key-attestation mismatch rejected at /issuer/credential.
            val preAuthNoPin = service.createPreauthorizedOffer(
                PreauthorizedOfferRequestDto(configurationId = "mDL", identityId = "erika_mustermann", txKind = "none")
            )
            val offerJson = json.parseToJsonElement(
                URLDecoder.decode(preAuthNoPin.offerUri.substringAfter("credential_offer="), Charsets.UTF_8)
            ).jsonObject
            val preCode = offerJson["grants"]!!.jsonObject[OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE]!!
                .jsonObject["pre-authorized_code"]!!.jsonPrimitive.content

            val (pCh, pDn) = fetchChallenge(client)
            val pWa = buildWalletAttestation(walletA)
            val pPop = buildClientPop(walletA, pCh)
            val pDpop = buildDPoP(walletA, "$issuerBase/token", pDn)
            val pTok = client.submitForm(
                url = "/issuer/token",
                formParameters = Parameters.build {
                    append("grant_type", OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE)
                    append("pre-authorized_code", preCode)
                    append("client_id", walletA.clientId)
                },
            ) {
                header("OAuth-Client-Attestation", pWa)
                header("OAuth-Client-Attestation-PoP", pPop)
                header("DPoP", pDpop)
            }
            assertEquals(HttpStatusCode.OK, pTok.status)
            val accessToken = json.parseToJsonElement(pTok.bodyAsText()).jsonObject["access_token"]!!.jsonPrimitive.content

            val (cNonce, rsDn) = fetchCNonce(client)
            val holderKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
            // Wallet B signs key-attestation+jwt while session belongs to Wallet A!
            val wrongWalletKeyAtt = OpenID4VCIBackendUtil.createJwtKeyAttestation(
                signingKey = walletB.keyAttKey,
                attestationIssuer = walletB.keyAttKey.subject,
                keysToAttest = listOf(CredentialKeyAttestation("cred-x", KeyAttestation(holderKey, null))),
                challenge = cNonce,
            )
            val crossDpop = buildDPoP(walletA, "$issuerBase/credential", rsDn, accessToken)
            val crossResp = client.post("/issuer/credential") {
                header("Authorization", "DPoP $accessToken")
                header("DPoP", crossDpop)
                contentType(ContentType.Application.Json)
                setBody(
                    buildJsonObject {
                        put("credential_configuration_id", "mDL")
                        putJsonObject("proofs") { putJsonArray("attestation") { add(wrongWalletKeyAtt) } }
                    }.toString()
                )
            }
            assertEquals(HttpStatusCode.BadRequest, crossResp.status)
            assertEquals(
                "invalid_proof",
                json.parseToJsonElement(crossResp.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
            )

            // 4. Deleting Wallet A immediately blocks issuance even for keyless credential sessions.
            val keylessOffer = service.createPreauthorizedOffer(
                PreauthorizedOfferRequestDto(configurationId = "utopia_movie_ticket_mdoc", identityId = "erika_mustermann", txKind = "none")
            )
            val keylessCode = json.parseToJsonElement(
                URLDecoder.decode(keylessOffer.offerUri.substringAfter("credential_offer="), Charsets.UTF_8)
            ).jsonObject["grants"]!!.jsonObject[OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE]!!
                .jsonObject["pre-authorized_code"]!!.jsonPrimitive.content
            val (kCh, kDn) = fetchChallenge(client)
            val kWa = buildWalletAttestation(walletA)
            val kPop = buildClientPop(walletA, kCh)
            val kDpop = buildDPoP(walletA, "$issuerBase/token", kDn)
            val kTok = client.submitForm(
                url = "/issuer/token",
                formParameters = Parameters.build {
                    append("grant_type", OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE)
                    append("pre-authorized_code", keylessCode)
                    append("client_id", walletA.clientId)
                },
            ) {
                header("OAuth-Client-Attestation", kWa)
                header("OAuth-Client-Attestation-PoP", kPop)
                header("DPoP", kDpop)
            }
            val keylessToken = json.parseToJsonElement(kTok.bodyAsText()).jsonObject["access_token"]!!.jsonPrimitive.content
            wallets.deleteWallet(walletA.name)

            val (_, kRsDn) = fetchCNonce(client)
            val kCredDpop = buildDPoP(walletA, "$issuerBase/credential", kRsDn, keylessToken)
            val deletedWalletCredResp = client.post("/issuer/credential") {
                header("Authorization", "DPoP $keylessToken")
                header("DPoP", kCredDpop)
                contentType(ContentType.Application.Json)
                setBody("""{"credential_configuration_id":"utopia_movie_ticket_mdoc"}""")
            }
            assertEquals(HttpStatusCode.Unauthorized, deletedWalletCredResp.status)

            // 5. Wrong tx_code locks out after 5 attempts (using Wallet B).
            val pinOffer = service.createPreauthorizedOffer(
                PreauthorizedOfferRequestDto(configurationId = "utopia_movie_ticket_mdoc", identityId = "erika_mustermann", txKind = "n4")
            )
            val realPin = assertNotNull(pinOffer.txCode)
            val pinCode = json.parseToJsonElement(
                URLDecoder.decode(pinOffer.offerUri.substringAfter("credential_offer="), Charsets.UTF_8)
            ).jsonObject["grants"]!!.jsonObject[OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE]!!
                .jsonObject["pre-authorized_code"]!!.jsonPrimitive.content

            repeat(IssuanceSession.MAX_TX_CODE_ATTEMPTS) {
                val (ch, dn) = fetchChallenge(client)
                val wa = buildWalletAttestation(walletB)
                val pop = buildClientPop(walletB, ch)
                val dpop = buildDPoP(walletB, "$issuerBase/token", dn)
                val badTx = client.submitForm(
                    url = "/issuer/token",
                    formParameters = Parameters.build {
                        append("grant_type", OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE)
                        append("pre-authorized_code", pinCode)
                        append("tx_code", "XXXX")
                        append("client_id", walletB.clientId)
                    },
                ) {
                    header("OAuth-Client-Attestation", wa)
                    header("OAuth-Client-Attestation-PoP", pop)
                    header("DPoP", dpop)
                }
                assertEquals(HttpStatusCode.BadRequest, badTx.status)
            }
            // Even correct PIN is rejected once locked out.
            val (lockCh, lockDn) = fetchChallenge(client)
            val lockWa = buildWalletAttestation(walletB)
            val lockPop = buildClientPop(walletB, lockCh)
            val lockDpop = buildDPoP(walletB, "$issuerBase/token", lockDn)
            val lockedResp = client.submitForm(
                url = "/issuer/token",
                formParameters = Parameters.build {
                    append("grant_type", OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE)
                    append("pre-authorized_code", pinCode)
                    append("tx_code", realPin)
                    append("client_id", walletB.clientId)
                },
            ) {
                header("OAuth-Client-Attestation", lockWa)
                header("OAuth-Client-Attestation-PoP", lockPop)
                header("DPoP", lockDpop)
            }
            assertEquals(HttpStatusCode.BadRequest, lockedResp.status)
            assertTrue(lockedResp.bodyAsText().contains("locked", ignoreCase = true))

            // 6. Replayed jti rejected.
            val (jCh1, jDn1) = fetchChallenge(client)
            val fixedJti = "fixed-jti-replay-check"
            val jWa1 = buildWalletAttestation(walletB)
            val jPop1 = buildClientPop(walletB, jCh1, jti = fixedJti)
            val jDpop1 = buildDPoP(walletB, "$issuerBase/par", jDn1)
            val firstJti = client.submitForm(
                url = "/issuer/par",
                formParameters = Parameters.build {
                    append("client_id", walletB.clientId)
                    append("response_type", "code")
                    append("code_challenge", codeChallenge)
                    append("code_challenge_method", "S256")
                    append("redirect_uri", "https://wallet.example/cb")
                    append("scope", "mDL")
                },
            ) {
                header("OAuth-Client-Attestation", jWa1)
                header("OAuth-Client-Attestation-PoP", jPop1)
                header("DPoP", jDpop1)
            }
            assertEquals(HttpStatusCode.Created, firstJti.status)

            val (jCh2, jDn2) = fetchChallenge(client)
            val jWa2 = buildWalletAttestation(walletB)
            val jPop2 = buildClientPop(walletB, jCh2, jti = fixedJti)
            val jDpop2 = buildDPoP(walletB, "$issuerBase/par", jDn2)
            val replayJti = client.submitForm(
                url = "/issuer/par",
                formParameters = Parameters.build {
                    append("client_id", walletB.clientId)
                    append("response_type", "code")
                    append("code_challenge", codeChallenge)
                    append("code_challenge_method", "S256")
                    append("redirect_uri", "https://wallet.example/cb")
                    append("scope", "mDL")
                },
            ) {
                header("OAuth-Client-Attestation", jWa2)
                header("OAuth-Client-Attestation-PoP", jPop2)
                header("DPoP", jDpop2)
            }
            assertEquals(HttpStatusCode.BadRequest, replayJti.status)
        }
    }

    @Test
    fun securityReviewRegressionsRateLimitEvictionDpopPinningRedirectUriAndX5c() = runTest {
        val dir = Files.createTempDirectory("multipaz-sec-regressions")
        try {
            val storage = openIssuerDatabase(dir.resolve("issuer.db").toString())
            val keys = IssuerKeyService.create(storage, issuerBaseUrl = issuerBase)
            val wallets = TrustedWalletStore.create(storage)
            val sor = SystemOfRecordStore.create(storage)
            val sessions = IssuanceSessionStore.create(
                storage = storage,
                maxAuthCodeSessions = 5,
                maxPreAuthSessions = 2,
                maxAuthCodeTotalBytes = 1024L * 1024L,
                maxPreAuthTotalBytes = 1024L * 1024L,
            )
            val nonces = IssuerNonceStore()
            val service = OpenId4VciService(issuerBase, keys, wallets, sor, sessions, nonces)
            val walletA = createWalletKeys("Wallet A", "client-a")
            val attackerDpopKey = AsymmetricKey.AnonymousExplicit(Crypto.createEcPrivateKey(EcCurve.P256), Algorithm.ESP256)
            wallets.addWallet(
                walletA.name,
                walletA.walletAttKey.certChain.certificates.first().toPem(),
                walletA.keyAttKey.certChain.certificates.first().toPem(),
            )

            try {
                // F1: Pre-authorized offer flood cannot evict an active authenticated PAR session.
                val parSession = sessions.createSession { id ->
                    IssuanceSession(
                        id = id,
                        flowType = IssuanceSession.FLOW_AUTH_CODE,
                        configurationId = "mDL",
                        scope = "mDL",
                        expiresAtEpochSeconds = Clock.System.now().epochSeconds + 300,
                    )
                }
                val preIds = (1..4).map {
                    sessions.createSession { id ->
                        IssuanceSession(
                            id = id,
                            flowType = IssuanceSession.FLOW_PRE_AUTHORIZED,
                            configurationId = "mDL",
                            scope = "mDL",
                            expiresAtEpochSeconds = Clock.System.now().epochSeconds + 3600,
                        )
                    }.id
                }
                assertNotNull(sessions.getSession(parSession.id), "Pre-auth flood must never evict PAR session")
                assertEquals(null, sessions.getSession(preIds[0]), "Oldest pre-auth session should be evicted")
                assertEquals(null, sessions.getSession(preIds[1]), "Second oldest pre-auth session should be evicted")
                assertNotNull(sessions.getSession(preIds[2]))
                assertNotNull(sessions.getSession(preIds[3]))

                testApplication {
                    application {
                        routing {
                            configureIssuerEndpoints(
                                service = service,
                                offerRateLimitPerMinute = 2,
                                previewRateLimitPerMinute = 2,
                            )
                        }
                    }

                    // F1: Rate limiting on POST /api/issuer/preauthorized-offer and /api/issuer/preview-image.
                    val offerBody = """{"configurationId":"utopia_movie_ticket_mdoc","identityId":"erika_mustermann"}"""
                    repeat(2) {
                        assertEquals(
                            HttpStatusCode.OK,
                            client.post("/api/issuer/preauthorized-offer") {
                                contentType(ContentType.Application.Json)
                                setBody(offerBody)
                            }.status,
                        )
                    }
                    assertEquals(
                        HttpStatusCode.TooManyRequests,
                        client.post("/api/issuer/preauthorized-offer") {
                            contentType(ContentType.Application.Json)
                            setBody(offerBody)
                        }.status,
                    )

                    val previewBody = """{"rawBase64":"AQIDBAUG"}"""
                    repeat(2) {
                        assertEquals(
                            HttpStatusCode.BadRequest,
                            client.post("/api/issuer/preview-image") {
                                contentType(ContentType.Application.Json)
                                setBody(previewBody)
                            }.status,
                        )
                    }
                    assertEquals(
                        HttpStatusCode.TooManyRequests,
                        client.post("/api/issuer/preview-image") {
                            contentType(ContentType.Application.Json)
                            setBody(previewBody)
                        }.status,
                    )

                    // F2 + F3: PAR without DPoP, reject missing/mismatched redirect_uri & client_id,
                    // then persist DPoP key on authorization_code exchange and reject attacker key on refresh_token.
                    val verifier = "r".repeat(64)
                    val codeChallenge = Crypto.digest(Algorithm.SHA256, ByteString(verifier.encodeToByteArray())).toBase64Url()
                    val redirectUri = "https://wallet.example/cb"
                    val (parCh, _) = fetchChallenge(client)
                    val parWa = buildWalletAttestation(walletA)
                    val parPop = buildClientPop(walletA, parCh)
                    val parNoDpopResp = client.submitForm(
                        url = "/issuer/par",
                        formParameters = Parameters.build {
                            append("client_id", walletA.clientId)
                            append("response_type", "code")
                            append("code_challenge", codeChallenge)
                            append("code_challenge_method", "S256")
                            append("redirect_uri", redirectUri)
                            append("scope", "naturalization")
                        },
                    ) {
                        header("OAuth-Client-Attestation", parWa)
                        header("OAuth-Client-Attestation-PoP", parPop)
                    }
                    assertEquals(HttpStatusCode.Created, parNoDpopResp.status)
                    val requestUri = json.parseToJsonElement(parNoDpopResp.bodyAsText())
                        .jsonObject["request_uri"]!!.jsonPrimitive.content

                    val nzBase = json.decodeFromString(
                        CredentialClaimsDraft.serializer(),
                        client.get("/api/issuer/draft?configuration_id=utopia_naturalization&identity_id=erika_mustermann").bodyAsText(),
                    )
                    val decisionResp = client.post("/api/issuer/authorize-decision") {
                        contentType(ContentType.Application.Json)
                        setBody(
                            json.encodeToString(
                                AuthorizeDecisionRequestDto.serializer(),
                                AuthorizeDecisionRequestDto(
                                    requestUri = requestUri,
                                    approved = true,
                                    identityId = "erika_mustermann",
                                    draft = nzBase,
                                ),
                            )
                        )
                    }
                    assertEquals(HttpStatusCode.OK, decisionResp.status)
                    val redirectUrl = json.decodeFromString(
                        AuthorizeDecisionResponseDto.serializer(),
                        decisionResp.bodyAsText(),
                    ).redirectUrl
                    val authCode = URI(redirectUrl).rawQuery.split('&')
                        .map { it.split('=', limit = 2) }
                        .first { it[0] == "code" }[1]

                    // Missing redirect_uri -> invalid_grant.
                    val (mCh, mDn) = fetchChallenge(client)
                    val mWa = buildWalletAttestation(walletA)
                    val mPop = buildClientPop(walletA, mCh)
                    val mDpop = buildDPoP(walletA, "$issuerBase/token", mDn)
                    val missingRedirectResp = client.submitForm(
                        url = "/issuer/token",
                        formParameters = Parameters.build {
                            append("grant_type", "authorization_code")
                            append("code", authCode)
                            append("code_verifier", verifier)
                        },
                    ) {
                        header("OAuth-Client-Attestation", mWa)
                        header("OAuth-Client-Attestation-PoP", mPop)
                        header("DPoP", mDpop)
                    }
                    assertEquals(HttpStatusCode.BadRequest, missingRedirectResp.status)
                    assertEquals(
                        "invalid_grant",
                        json.parseToJsonElement(missingRedirectResp.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
                    )

                    // Mismatched redirect_uri -> invalid_grant.
                    val (mmCh, mmDn) = fetchChallenge(client)
                    val mmWa = buildWalletAttestation(walletA)
                    val mmPop = buildClientPop(walletA, mmCh)
                    val mmDpop = buildDPoP(walletA, "$issuerBase/token", mmDn)
                    val mismatchedRedirectResp = client.submitForm(
                        url = "/issuer/token",
                        formParameters = Parameters.build {
                            append("grant_type", "authorization_code")
                            append("code", authCode)
                            append("code_verifier", verifier)
                            append("redirect_uri", "https://evil.example/cb")
                        },
                    ) {
                        header("OAuth-Client-Attestation", mmWa)
                        header("OAuth-Client-Attestation-PoP", mmPop)
                        header("DPoP", mmDpop)
                    }
                    assertEquals(HttpStatusCode.BadRequest, mismatchedRedirectResp.status)
                    assertEquals(
                        "invalid_grant",
                        json.parseToJsonElement(mismatchedRedirectResp.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
                    )

                    // Mismatched explicit client_id -> invalid_grant.
                    val (mcCh, mcDn) = fetchChallenge(client)
                    val mcWa = buildWalletAttestation(walletA)
                    val mcPop = buildClientPop(walletA, mcCh)
                    val mcDpop = buildDPoP(walletA, "$issuerBase/token", mcDn)
                    val mismatchedClientResp = client.submitForm(
                        url = "/issuer/token",
                        formParameters = Parameters.build {
                            append("grant_type", "authorization_code")
                            append("code", authCode)
                            append("code_verifier", verifier)
                            append("redirect_uri", redirectUri)
                            append("client_id", "wrong-client")
                        },
                    ) {
                        header("OAuth-Client-Attestation", mcWa)
                        header("OAuth-Client-Attestation-PoP", mcPop)
                        header("DPoP", mcDpop)
                    }
                    assertEquals(HttpStatusCode.BadRequest, mismatchedClientResp.status)
                    assertEquals(
                        "invalid_grant",
                        json.parseToJsonElement(mismatchedClientResp.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
                    )

                    // Valid token exchange pins DPoP key despite PAR omitting DPoP.
                    val (okCh, okDn) = fetchChallenge(client)
                    val okWa = buildWalletAttestation(walletA)
                    val okPop = buildClientPop(walletA, okCh)
                    val okDpop = buildDPoP(walletA, "$issuerBase/token", okDn)
                    val okTokResp = client.submitForm(
                        url = "/issuer/token",
                        formParameters = Parameters.build {
                            append("grant_type", "authorization_code")
                            append("code", authCode)
                            append("code_verifier", verifier)
                            append("redirect_uri", redirectUri)
                        },
                    ) {
                        header("OAuth-Client-Attestation", okWa)
                        header("OAuth-Client-Attestation-PoP", okPop)
                        header("DPoP", okDpop)
                    }
                    assertEquals(HttpStatusCode.OK, okTokResp.status)
                    val tokJson = json.parseToJsonElement(okTokResp.bodyAsText()).jsonObject
                    val accessToken = tokJson["access_token"]!!.jsonPrimitive.content
                    val refreshToken = tokJson["refresh_token"]!!.jsonPrimitive.content

                    // F2: Refresh with attacker DPoP key must be rejected.
                    val (rfBadCh, rfBadDn) = fetchChallenge(client)
                    val rfBadWa = buildWalletAttestation(walletA)
                    val rfBadPop = buildClientPop(walletA, rfBadCh)
                    val attackerDpop = buildJwt(
                        type = "dpop+jwt",
                        key = attackerDpopKey,
                        header = { put("jwk", attackerDpopKey.publicKey.toJwk()) },
                        expiresIn = 5.minutes,
                    ) {
                        put("htm", "POST")
                        put("htu", "$issuerBase/token")
                        put("jti", UUID.randomUUID().toString())
                        put("nonce", rfBadDn)
                    }
                    val badRefreshResp = client.submitForm(
                        url = "/issuer/token",
                        formParameters = Parameters.build {
                            append("grant_type", "refresh_token")
                            append("refresh_token", refreshToken)
                        },
                    ) {
                        header("OAuth-Client-Attestation", rfBadWa)
                        header("OAuth-Client-Attestation-PoP", rfBadPop)
                        header("DPoP", attackerDpop)
                    }
                    assertEquals(HttpStatusCode.BadRequest, badRefreshResp.status)

                    // F2: Refresh with pinned DPoP key succeeds.
                    val (rfOkCh, rfOkDn) = fetchChallenge(client)
                    val rfOkWa = buildWalletAttestation(walletA)
                    val rfOkPop = buildClientPop(walletA, rfOkCh)
                    val rfOkDpop = buildDPoP(walletA, "$issuerBase/token", rfOkDn)
                    val okRefreshResp = client.submitForm(
                        url = "/issuer/token",
                        formParameters = Parameters.build {
                            append("grant_type", "refresh_token")
                            append("refresh_token", refreshToken)
                        },
                    ) {
                        header("OAuth-Client-Attestation", rfOkWa)
                        header("OAuth-Client-Attestation-PoP", rfOkPop)
                        header("DPoP", rfOkDpop)
                    }
                    assertEquals(HttpStatusCode.OK, okRefreshResp.status)

                    // F4: jwt proof with both jwk and x5c rejected with invalid_proof.
                    val holderPriv = Crypto.createEcPrivateKey(EcCurve.P256)
                    val holderKey = AsymmetricKey.AnonymousExplicit(holderPriv, Algorithm.ESP256)
                    val attackerLeafPriv = Crypto.createEcPrivateKey(EcCurve.P256)
                    val attackerLeafKey = AsymmetricKey.AnonymousExplicit(attackerLeafPriv, Algorithm.ESP256)
                    val now = Clock.System.now()
                    val signedByHolderCert = X509Cert.Builder(
                        publicKey = attackerLeafPriv.publicKey,
                        signingKey = holderKey,
                        serialNumber = ASN1Integer.fromRandom(64),
                        subject = X500Name.fromName("CN=Attacker Leaf,C=US"),
                        issuer = X500Name.fromName("CN=Target Holder,C=US"),
                        validFrom = now - 1.days,
                        validUntil = now + 30.days,
                    ).includeSubjectKeyIdentifier().build()
                    val (cNonceX5c, rsDnX5c) = fetchCNonce(client)
                    val spoofedProofJwt = buildJwt(
                        type = "openid4vci-proof+jwt",
                        key = attackerLeafKey,
                        header = {
                            put("jwk", holderPriv.publicKey.toJwk())
                            putJsonArray("x5c") { add(signedByHolderCert.encoded.toByteArray().let { ByteString(it).toBase64Url() }) }
                        },
                        expiresIn = 5.minutes,
                    ) {
                        put("aud", issuerBase)
                        put("nonce", cNonceX5c)
                    }
                    val x5cProofDpop = buildDPoP(walletA, "$issuerBase/credential", rsDnX5c, accessToken)
                    val x5cProofResp = client.post("/issuer/credential") {
                        header("Authorization", "DPoP $accessToken")
                        header("DPoP", x5cProofDpop)
                        contentType(ContentType.Application.Json)
                        setBody(
                            buildJsonObject {
                                put("credential_configuration_id", "utopia_naturalization")
                                putJsonObject("proofs") { putJsonArray("jwt") { add(spoofedProofJwt) } }
                            }.toString()
                        )
                    }
                    assertEquals(HttpStatusCode.BadRequest, x5cProofResp.status)
                    assertEquals(
                        "invalid_proof",
                        json.parseToJsonElement(x5cProofResp.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
                    )

                    // F4: jwt proof with both jwk and kid rejected with invalid_proof.
                    val (cNonceKid, rsDnKid) = fetchCNonce(client)
                    val kidProofJwt = buildJwt(
                        type = "openid4vci-proof+jwt",
                        key = holderKey,
                        header = {
                            put("jwk", holderPriv.publicKey.toJwk())
                            put("kid", "some-kid")
                        },
                        expiresIn = 5.minutes,
                    ) {
                        put("aud", issuerBase)
                        put("nonce", cNonceKid)
                    }
                    val kidProofDpop = buildDPoP(walletA, "$issuerBase/credential", rsDnKid, accessToken)
                    val kidProofResp = client.post("/issuer/credential") {
                        header("Authorization", "DPoP $accessToken")
                        header("DPoP", kidProofDpop)
                        contentType(ContentType.Application.Json)
                        setBody(
                            buildJsonObject {
                                put("credential_configuration_id", "utopia_naturalization")
                                putJsonObject("proofs") { putJsonArray("jwt") { add(kidProofJwt) } }
                            }.toString()
                        )
                    }
                    assertEquals(HttpStatusCode.BadRequest, kidProofResp.status)
                    assertEquals(
                        "invalid_proof",
                        json.parseToJsonElement(kidProofResp.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
                    )

                    // F4: DPoP with x5c rejected.
                    val (dxCh, dxDn) = fetchChallenge(client)
                    val dxWa = buildWalletAttestation(walletA)
                    val dxPop = buildClientPop(walletA, dxCh)
                    val dpopWithX5c = buildJwt(
                        type = "dpop+jwt",
                        key = walletA.dpopKey,
                        header = {
                            put("jwk", walletA.dpopKey.publicKey.toJwk())
                            putJsonArray("x5c") { add(signedByHolderCert.encoded.toByteArray().let { ByteString(it).toBase64Url() }) }
                        },
                        expiresIn = 5.minutes,
                    ) {
                        put("htm", "POST")
                        put("htu", "$issuerBase/par")
                        put("jti", UUID.randomUUID().toString())
                        put("nonce", dxDn)
                    }
                    val dxResp = client.submitForm(
                        url = "/issuer/par",
                        formParameters = Parameters.build {
                            append("client_id", walletA.clientId)
                            append("response_type", "code")
                            append("code_challenge", codeChallenge)
                            append("code_challenge_method", "S256")
                            append("redirect_uri", redirectUri)
                            append("scope", "mDL")
                        },
                    ) {
                        header("OAuth-Client-Attestation", dxWa)
                        header("OAuth-Client-Attestation-PoP", dxPop)
                        header("DPoP", dpopWithX5c)
                    }
                    assertEquals(HttpStatusCode.BadRequest, dxResp.status)
                }
            } finally {
                keys.close()
            }
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun reloadedKeysFromPersistedSqliteServeMetadataAndMintMdocAndSdJwt() = runTest {
        val dir = Files.createTempDirectory("issuer-restart-test")
        val dbPath = dir.resolve("issuer.db").toString()
        try {
            // Boot 1: generate and persist IACA + DS keys into SQLite.
            val storage1 = openIssuerDatabase(dbPath)
            val keys1 = IssuerKeyService.create(storage1, issuerBaseUrl = issuerBase)
            try {
                assertEquals(Algorithm.ESP256, keys1.getDsSigningKey().algorithm)
                assertEquals(Algorithm.ESP384.name, keys1.iacaSummary.algorithm)
            } finally {
                keys1.close()
            }

            // Boot 2: reload persisted keys from the exact same SQLite database.
            val storage2 = openIssuerDatabase(dbPath)
            val keys2 = IssuerKeyService.create(storage2, issuerBaseUrl = issuerBase)
            try {
                val reloadedDsKey = keys2.getDsSigningKey()
                assertEquals(Algorithm.ESP256, reloadedDsKey.algorithm)
                assertEquals(Algorithm.ESP384.name, keys2.iacaSummary.algorithm)

                val wallets = TrustedWalletStore.create(storage2)
                val sor = SystemOfRecordStore.create(storage2)
                val sessions = IssuanceSessionStore.create(storage2)
                val nonces = IssuerNonceStore()
                val registry = ToolsCredentialFactoryRegistry()
                val service = OpenId4VciService(issuerBase, keys2, wallets, sor, sessions, nonces, registry = registry)

                testApplication {
                    application {
                        routing {
                            configureIssuerEndpoints(service)
                        }
                    }
                    for (path in listOf(
                        "/.well-known/openid-credential-issuer/issuer",
                        "/issuer/.well-known/openid-credential-issuer",
                    )) {
                        val resp = client.get(path)
                        assertEquals(HttpStatusCode.OK, resp.status, "GET $path failed: ${resp.bodyAsText()}")
                        val metadata = json.parseToJsonElement(resp.bodyAsText()).jsonObject
                        val configs = metadata["credential_configurations_supported"]!!.jsonObject
                        assertEquals(10, configs.size)

                        val mdlAlgs = configs["mDL"]!!.jsonObject["credential_signing_alg_values_supported"]!!.jsonArray
                        assertTrue(mdlAlgs.any { it.jsonPrimitive.content == Algorithm.ESP256.coseAlgorithmIdentifier.toString() })

                        val pidSdJwtAlgs = configs["pid_sd_jwt"]!!.jsonObject["credential_signing_alg_values_supported"]!!.jsonArray
                        assertTrue(pidSdJwtAlgs.any { it.jsonPrimitive.content == Algorithm.ESP256.joseAlgorithmIdentifier })
                    }
                }

                // Mint both an ISO mdoc and an SD-JWT VC using the reloaded DS signing key.
                val erika = assertNotNull(sor.getIdentity("erika_mustermann"))
                val deviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
                val now = Clock.System.now()
                for (configId in listOf("mDL", "pid_sd_jwt")) {
                    val factory = assertNotNull(registry.byId[configId])
                    val baseDraft = factory.buildDraft(erika, instanceId = null, systemOfRecordStore = sor, now = now)
                    val resolved = validateAndResolveDraft(
                        baseDraft = baseDraft,
                        submittedDraft = baseDraft,
                        systemOfRecordStore = sor,
                        now = now,
                        recomputeDerivedAge = factory::recomputeDerivedAge,
                    )
                    val minted = factory.mint(
                        resolvedDraft = resolved,
                        signingKey = reloadedDsKey,
                        issuerBaseUrl = issuerBase,
                        authenticationKey = deviceKey,
                        now = now,
                    )
                    assertTrue(minted.credential.isNotBlank(), "Empty credential for $configId")
                }
            } finally {
                keys2.close()
            }
        } finally {
            dir.toFile().deleteRecursively()
        }
    }
}

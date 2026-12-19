@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import io.ktor.http.ContentDisposition
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.Parameters
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.log
import io.ktor.server.plugins.origin
import io.ktor.server.response.header
import io.ktor.server.response.respondBytes
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.decodeToString
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.tools.server.BoundedBodyResult
import org.multipaz.tools.server.readBoundedBody
import org.multipaz.tools.server.requireJsonContentType
import org.multipaz.tools.server.resolveClientIp
import org.multipaz.util.fromBase64
import org.multipaz.util.toBase64
import java.net.URLDecoder
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

private val json = Json {
    ignoreUnknownKeys = false
    encodeDefaults = true
}

private val ALLOWED_ASSET_TYPES = mapOf(
    "logo.png" to ContentType.Image.PNG,
    "card-mdl.jpg" to ContentType.Image.JPEG,
    "card-pid.jpg" to ContentType.Image.JPEG,
    "card-age-verification.jpg" to ContentType.Image.JPEG,
    "card_payment_sca_v2.jpg" to ContentType.Image.JPEG,
    "card_utopia_wholesale.jpg" to ContentType.Image.JPEG,
    "movie_ticket.jpg" to ContentType.Image.JPEG,
    "naturalization.jpg" to ContentType.Image.JPEG,
)

private val SAFE_ID_REGEX = Regex("^[a-zA-Z0-9_-]{1,64}$")
private const val MAX_PROTOCOL_BODY_BYTES = 512 * 1024
private const val MAX_DRAFT_BODY_BYTES = 4 * 1024 * 1024
private const val MAX_PREVIEW_BODY_BYTES = 3 * 1024 * 1024
private const val DEFAULT_OFFER_MAX_REQUESTS = 10
private const val DEFAULT_PREVIEW_MAX_REQUESTS = 20
private val RATE_LIMIT_WINDOW = 1.minutes

/**
 * Bounded per-IP sliding-window rate limiter protecting unauthenticated state-creating and
 * native-decoding issuer SPA endpoints.
 */
private class IssuerIpRateLimiter(
    private val maxRequests: Int,
    private val window: Duration,
    private val clock: Clock,
    private val maxTrackedIps: Int = 4096,
) {
    private val mutex = Mutex()
    private val attemptsByIp = mutableMapOf<String, MutableList<Instant>>()

    suspend fun tryAcquire(clientIp: String): Boolean {
        val now = clock.now()
        val cutoff = now - window
        return mutex.withLock {
            val emptyIps = mutableListOf<String>()
            for ((ip, list) in attemptsByIp) {
                list.removeAll { it < cutoff }
                if (list.isEmpty()) emptyIps.add(ip)
            }
            emptyIps.forEach { attemptsByIp.remove(it) }
            val list = attemptsByIp.getOrPut(clientIp) { mutableListOf() }
            if (list.size >= maxRequests) {
                return@withLock false
            }
            list.add(now)
            while (attemptsByIp.size > maxTrackedIps) {
                val oldestKey = attemptsByIp
                    .minByOrNull { it.value.lastOrNull() ?: Instant.DISTANT_PAST }
                    ?.key ?: break
                attemptsByIp.remove(oldestKey)
            }
            true
        }
    }
}

private val ContentTypePem = ContentType("application", "x-pem-file")
private val ContentTypePkixCert = ContentType("application", "pkix-cert")

@Serializable
private data class ImagePreviewRequestDto(
    val rawBase64: String,
)

@Serializable
private data class ImagePreviewResponseDto(
    val mediaType: String,
    val byteSize: Int,
    val previewDataUri: String,
)

private suspend fun ApplicationCall.respondProtocol(resp: ProtocolHttpResponse) {
    for ((k, v) in resp.headers) {
        response.header(k, v)
    }
    respondText(resp.body, resp.contentType, resp.status)
}

private suspend fun ApplicationCall.respondOAuthError(
    status: HttpStatusCode,
    error: String,
    description: String,
) {
    respondText(
        buildJsonObject {
            put("error", error)
            put("error_description", description)
        }.toString(),
        ContentType.Application.Json,
        status,
    )
}

private suspend fun handleProtocolCall(
    call: ApplicationCall,
    logLabel: String,
    block: suspend () -> ProtocolHttpResponse,
) {
    try {
        call.respondProtocol(block())
    } catch (e: OpenId4VciProtocolException) {
        call.respondOAuthError(e.status, e.error, e.description)
    } catch (e: IllegalArgumentException) {
        call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", e.message ?: "Invalid request")
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        call.application.log.error("Error handling $logLabel", e)
        call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Internal server error")
    }
}

private suspend fun readBoundedFormParameters(call: ApplicationCall): Parameters {
    val res = readBoundedBody(call, MAX_PROTOCOL_BODY_BYTES)
    val bytes = when (res) {
        is BoundedBodyResult.Ok -> res.bytes
        is BoundedBodyResult.Error -> {
            throw OpenId4VciProtocolException(res.status, "invalid_request", res.message)
        }
    }
    val text = bytes.decodeToString()
    return Parameters.build {
        for (pair in text.split('&')) {
            if (pair.isEmpty()) continue
            val idx = pair.indexOf('=')
            val key = if (idx >= 0) URLDecoder.decode(pair.substring(0, idx), Charsets.UTF_8)
            else URLDecoder.decode(pair, Charsets.UTF_8)
            val value = if (idx >= 0) URLDecoder.decode(pair.substring(idx + 1), Charsets.UTF_8) else ""
            append(key, value)
        }
    }
}

/**
 * Registers all OpenID4VCI protocol endpoints, well-known metadata documents, issuer assets, and
 * supporting SPA APIs for `/issuer` and `/issuer/authorize`.
 *
 * Must be registered **before** `singlePageApplication` so protocol routes take precedence while
 * `GET /issuer` and `GET /issuer/authorize` continue falling through to `index.html`.
 */
fun Route.configureIssuerEndpoints(
    service: OpenId4VciService,
    trustedProxies: Set<String> = emptySet(),
    clock: Clock = Clock.System,
    offerRateLimitPerMinute: Int = DEFAULT_OFFER_MAX_REQUESTS,
    previewRateLimitPerMinute: Int = DEFAULT_PREVIEW_MAX_REQUESTS,
) {
    val offerRateLimiter = IssuerIpRateLimiter(offerRateLimitPerMinute, RATE_LIMIT_WINDOW, clock)
    val previewRateLimiter = IssuerIpRateLimiter(previewRateLimitPerMinute, RATE_LIMIT_WINDOW, clock)
    // OpenID4VCI & RFC 8414 well-known metadata (both RFC path-insertion and legacy subpath aliases).
    val serveCredentialIssuerMetadata: suspend (ApplicationCall) -> Unit = { call ->
        val body = service.buildCredentialIssuerMetadata().toString()
        call.respondText(body, ContentType.Application.Json, HttpStatusCode.OK)
    }
    val serveOauthMetadata: suspend (ApplicationCall) -> Unit = { call ->
        val body = service.buildOauthAuthorizationServerMetadata().toString()
        call.respondText(body, ContentType.Application.Json, HttpStatusCode.OK)
    }
    get("/.well-known/openid-credential-issuer/issuer") { serveCredentialIssuerMetadata(call) }
    get("/issuer/.well-known/openid-credential-issuer") { serveCredentialIssuerMetadata(call) }
    get("/.well-known/oauth-authorization-server/issuer") { serveOauthMetadata(call) }
    get("/issuer/.well-known/oauth-authorization-server") { serveOauthMetadata(call) }

    // OpenID4VCI protocol endpoints.
    post("/issuer/challenge") {
        handleProtocolCall(call, "/issuer/challenge") { service.handleChallenge() }
    }
    post("/issuer/nonce") {
        handleProtocolCall(call, "/issuer/nonce") { service.handleNonce() }
    }
    post("/issuer/par") {
        handleProtocolCall(call, "/issuer/par") {
            val params = readBoundedFormParameters(call)
            service.handlePar(call.request, params)
        }
    }
    post("/issuer/token") {
        handleProtocolCall(call, "/issuer/token") {
            val params = readBoundedFormParameters(call)
            service.handleToken(call.request, params)
        }
    }
    post("/issuer/credential") {
        handleProtocolCall(call, "/issuer/credential") {
            val bodyBytes = when (val res = readBoundedBody(call, MAX_PROTOCOL_BODY_BYTES)) {
                is BoundedBodyResult.Ok -> res.bytes
                is BoundedBodyResult.Error -> throw OpenId4VciProtocolException(res.status, "invalid_request", res.message)
            }
            service.handleCredential(call.request, bodyBytes.decodeToString())
        }
    }

    // Certificates (IACA root & DS signing cert).
    get("/issuer/iaca.pem") {
        call.response.header(
            HttpHeaders.ContentDisposition,
            ContentDisposition.Attachment
                .withParameter(ContentDisposition.Parameters.FileName, "multipaz-tools-issuer-iaca.pem")
                .toString(),
        )
        call.respondText(service.keyService.iacaCert.toPem(), ContentTypePem, HttpStatusCode.OK)
    }
    get("/issuer/iaca.der") {
        call.response.header(
            HttpHeaders.ContentDisposition,
            ContentDisposition.Attachment
                .withParameter(ContentDisposition.Parameters.FileName, "multipaz-tools-issuer-iaca.der")
                .toString(),
        )
        call.respondBytes(service.keyService.iacaCert.encoded.toByteArray(), ContentTypePkixCert, HttpStatusCode.OK)
    }
    get("/issuer/signing_certificate") {
        val credId = call.request.queryParameters["credential_id"]
        if (credId != null && !service.registry.byId.containsKey(credId)) {
            call.respondOAuthError(HttpStatusCode.NotFound, "not_found", "Unknown credential_id '$credId'")
            return@get
        }
        val dsCert = service.keyService.getDsSigningKey().certChain.certificates.first()
        call.respondText(dsCert.toPem(), ContentTypePem, HttpStatusCode.OK)
    }

    // Whitelisted card artwork assets.
    get("/issuer/assets/{name}") {
        val name = call.parameters["name"] ?: ""
        val contentType = ALLOWED_ASSET_TYPES[name]
        if (contentType == null) {
            call.respondOAuthError(HttpStatusCode.NotFound, "not_found", "Asset not found")
            return@get
        }
        val stream = OpenId4VciService::class.java.getResourceAsStream("/issuer/assets/$name")
        if (stream == null) {
            call.respondOAuthError(HttpStatusCode.NotFound, "not_found", "Asset missing")
            return@get
        }
        call.respondBytes(stream.use { it.readAllBytes() }, contentType, HttpStatusCode.OK)
    }

    // Public SPA API endpoints.
    get("/api/issuer/info") {
        try {
            val info = service.getIssuerInfo()
            call.respondText(
                json.encodeToString(IssuerInfoDto.serializer(), info),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling /api/issuer/info", e)
            call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Internal server error")
        }
    }

    get("/api/issuer/identities") {
        try {
            val list = service.systemOfRecordStore.listIdentitySummaries()
            call.respondText(
                json.encodeToString(ListSerializer(IdentitySummaryDto.serializer()), list),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling /api/issuer/identities", e)
            call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Internal server error")
        }
    }

    get("/api/issuer/identities/{id}/portrait") {
        val id = call.parameters["id"] ?: ""
        if (!SAFE_ID_REGEX.matches(id)) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", "Invalid identity id")
            return@get
        }
        try {
            val preview = service.systemOfRecordStore.getPortraitPreview(id)
            if (preview == null) {
                call.respondOAuthError(HttpStatusCode.NotFound, "not_found", "Portrait not found")
                return@get
            }
            call.response.header(HttpHeaders.CacheControl, "no-store")
            val ct = ContentType.parse(preview.mediaType)
            call.respondBytes(preview.bytes.toByteArray(), ct, HttpStatusCode.OK)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error serving portrait for $id", e)
            call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Failed to load portrait")
        }
    }

    get("/api/issuer/identities/{id}/signature") {
        val id = call.parameters["id"] ?: ""
        if (!SAFE_ID_REGEX.matches(id)) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", "Invalid identity id")
            return@get
        }
        try {
            val preview = service.systemOfRecordStore.getSignaturePreview(id)
            if (preview == null) {
                call.respondOAuthError(HttpStatusCode.NotFound, "not_found", "Signature not found")
                return@get
            }
            call.response.header(HttpHeaders.CacheControl, "no-store")
            val ct = ContentType.parse(preview.mediaType)
            call.respondBytes(preview.bytes.toByteArray(), ct, HttpStatusCode.OK)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error serving signature for $id", e)
            call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Failed to load signature")
        }
    }

    get("/api/issuer/draft") {
        val configId = call.request.queryParameters["configuration_id"]?.trim().orEmpty()
        val identityId = call.request.queryParameters["identity_id"]?.trim().orEmpty()
        val instanceId = call.request.queryParameters["instance_id"]?.trim()?.takeIf { it.isNotEmpty() }
        val factory = service.registry.byId[configId]
        if (factory == null) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", "Unknown configuration_id '$configId'")
            return@get
        }
        val identity = service.systemOfRecordStore.getIdentity(identityId)
        if (identity == null) {
            call.respondOAuthError(HttpStatusCode.NotFound, "not_found", "Unknown identity_id '$identityId'")
            return@get
        }
        val draft = factory.buildDraft(identity, instanceId, service.systemOfRecordStore, clock.now())
        call.respondText(
            json.encodeToString(CredentialClaimsDraft.serializer(), draft),
            ContentType.Application.Json,
            HttpStatusCode.OK,
        )
    }

    post("/api/issuer/preview-image") {
        if (!requireJsonContentType(call)) return@post
        val clientIp = resolveClientIp(
            remoteHost = call.request.origin.remoteHost,
            xForwardedFor = call.request.headers["X-Forwarded-For"],
            trustedProxies = trustedProxies,
        )
        if (!previewRateLimiter.tryAcquire(clientIp)) {
            call.respondOAuthError(
                HttpStatusCode.TooManyRequests,
                "rate_limit_exceeded",
                "Too many image preview requests. Try again later.",
            )
            return@post
        }
        try {
            val bytes = when (val res = readBoundedBody(call, MAX_PREVIEW_BODY_BYTES)) {
                is BoundedBodyResult.Ok -> res.bytes
                is BoundedBodyResult.Error -> {
                    call.respondOAuthError(res.status, "invalid_request", res.message)
                    return@post
                }
            }
            val req = json.decodeFromString(ImagePreviewRequestDto.serializer(), bytes.decodeToString())
            val raw = req.rawBase64.filterNot { it.isWhitespace() }.fromBase64()
            require(raw.size in 4..SystemOfRecordStore.MAX_IMAGE_BYTES) {
                "Image exceeds maximum size of ${SystemOfRecordStore.MAX_IMAGE_BYTES} bytes"
            }
            val detectedMime = SystemOfRecordStore.detectSupportedImageMime(raw.toByteArray())
                ?: throw IllegalArgumentException("Unsupported image format (expected JPEG, PNG, WebP, or JPEG2000)")
            val preview = if (SystemOfRecordStore.isJpeg2000Mime(detectedMime)) {
                SystemOfRecordStore.decodeJpeg2000Preview(raw)
            } else {
                DecodedImagePreview(mediaType = detectedMime, bytes = raw)
            }
            val resp = ImagePreviewResponseDto(
                mediaType = detectedMime,
                byteSize = raw.size,
                previewDataUri = "data:${preview.mediaType};base64,${preview.bytes.toBase64()}",
            )
            call.respondText(
                json.encodeToString(ImagePreviewResponseDto.serializer(), resp),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (_: SerializationException) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", "Invalid JSON body")
        } catch (e: IllegalArgumentException) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", e.message ?: "Invalid image")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling /api/issuer/preview-image", e)
            call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Failed to decode image preview")
        }
    }

    post("/api/issuer/preauthorized-offer") {
        if (!requireJsonContentType(call)) return@post
        val clientIp = resolveClientIp(
            remoteHost = call.request.origin.remoteHost,
            xForwardedFor = call.request.headers["X-Forwarded-For"],
            trustedProxies = trustedProxies,
        )
        if (!offerRateLimiter.tryAcquire(clientIp)) {
            call.respondOAuthError(
                HttpStatusCode.TooManyRequests,
                "rate_limit_exceeded",
                "Too many offer creation requests. Try again later.",
            )
            return@post
        }
        try {
            val bytes = when (val res = readBoundedBody(call, MAX_DRAFT_BODY_BYTES)) {
                is BoundedBodyResult.Ok -> res.bytes
                is BoundedBodyResult.Error -> {
                    call.respondOAuthError(res.status, "invalid_request", res.message)
                    return@post
                }
            }
            val req = json.decodeFromString(PreauthorizedOfferRequestDto.serializer(), bytes.decodeToString())
            val resp = service.createPreauthorizedOffer(req)
            call.respondText(
                json.encodeToString(PreauthorizedOfferResponseDto.serializer(), resp),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (e: OpenId4VciProtocolException) {
            call.respondOAuthError(e.status, e.error, e.description)
        } catch (_: SerializationException) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", "Invalid JSON body")
        } catch (e: IllegalArgumentException) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", e.message ?: "Invalid offer request")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling /api/issuer/preauthorized-offer", e)
            call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Internal server error")
        }
    }

    get("/api/issuer/authorize-session") {
        val requestUri = call.request.queryParameters["request_uri"]?.trim().orEmpty()
        try {
            val info = service.getAuthorizeSessionInfo(requestUri)
            call.respondText(
                json.encodeToString(AuthorizeSessionInfoDto.serializer(), info),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (e: OpenId4VciProtocolException) {
            call.respondOAuthError(e.status, e.error, e.description)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling /api/issuer/authorize-session", e)
            call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Internal server error")
        }
    }

    post("/api/issuer/authorize-decision") {
        if (!requireJsonContentType(call)) return@post
        try {
            val bytes = when (val res = readBoundedBody(call, MAX_DRAFT_BODY_BYTES)) {
                is BoundedBodyResult.Ok -> res.bytes
                is BoundedBodyResult.Error -> {
                    call.respondOAuthError(res.status, "invalid_request", res.message)
                    return@post
                }
            }
            val req = json.decodeFromString(AuthorizeDecisionRequestDto.serializer(), bytes.decodeToString())
            val resp = service.submitAuthorizeDecision(req)
            call.respondText(
                json.encodeToString(AuthorizeDecisionResponseDto.serializer(), resp),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (e: OpenId4VciProtocolException) {
            call.respondOAuthError(e.status, e.error, e.description)
        } catch (_: SerializationException) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", "Invalid JSON body")
        } catch (e: IllegalArgumentException) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", e.message ?: "Invalid decision")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling /api/issuer/authorize-decision", e)
            call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Internal server error")
        }
    }
}

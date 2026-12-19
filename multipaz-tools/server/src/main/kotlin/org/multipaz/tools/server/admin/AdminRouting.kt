@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.admin

import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.log
import io.ktor.server.plugins.origin
import io.ktor.server.response.respond
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.delete
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.put
import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.decodeToString
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import org.multipaz.tools.server.BoundedBodyResult
import org.multipaz.tools.server.ErrorResponse
import org.multipaz.tools.server.RateLimitExceededException
import org.multipaz.tools.server.issuer.AdminIdentityDto
import org.multipaz.tools.server.issuer.DuplicateIdentityException
import org.multipaz.tools.server.issuer.DuplicateWalletException
import org.multipaz.tools.server.issuer.IdentityNotFoundException
import org.multipaz.tools.server.issuer.SystemOfRecordStore
import org.multipaz.tools.server.issuer.TrustedWalletDto
import org.multipaz.tools.server.issuer.TrustedWalletStore
import org.multipaz.tools.server.issuer.UpsertIdentityRequestDto
import org.multipaz.tools.server.issuer.WalletNotFoundException
import org.multipaz.tools.server.readBoundedBody
import org.multipaz.tools.server.requireJsonContentType
import org.multipaz.tools.server.resolveClientIp

private val adminJson = Json { ignoreUnknownKeys = false }
private const val MAX_ADMIN_BODY_BYTES = 128 * 1024
private const val MAX_ADMIN_IDENTITY_BODY_BYTES = 6 * 1024 * 1024

@Serializable
private data class AdminLoginRequestDto(
    val password: String,
)

@Serializable
private data class AddWalletRequestDto(
    val name: String,
    val walletAttestationCertPem: String,
    val keyAttestationCertPem: String,
)

@Serializable
private data class UpdateWalletRequestDto(
    val newName: String? = null,
    val walletAttestationCertPem: String,
    val keyAttestationCertPem: String,
)

private suspend fun ApplicationCall.respondAdminError(status: HttpStatusCode, message: String) {
    respondText(
        adminJson.encodeToString(ErrorResponse.serializer(), ErrorResponse(message)),
        ContentType.Application.Json,
        status,
    )
}

private suspend fun requireCsrfHeader(call: ApplicationCall): Boolean {
    val header = call.request.headers[AdminAuthService.CSRF_HEADER_NAME]
    if (header != AdminAuthService.CSRF_HEADER_VALUE) {
        call.respondAdminError(
            HttpStatusCode.Forbidden,
            "Missing or invalid ${AdminAuthService.CSRF_HEADER_NAME} header",
        )
        return false
    }
    return true
}

/**
 * Registers all admin API endpoints under `/api/admin/` for password authentication, trusted
 * wallet management, and System of Record identity management.
 */
fun Route.configureAdminEndpoints(
    authService: AdminAuthService,
    walletStore: TrustedWalletStore,
    systemOfRecordStore: SystemOfRecordStore,
    trustedProxies: Set<String>,
) {
    get("/api/admin/status") {
        val status = authService.getStatus(call)
        call.respondText(
            adminJson.encodeToString(AdminStatusDto.serializer(), status),
            ContentType.Application.Json,
            HttpStatusCode.OK,
        )
    }

    post("/api/admin/login") {
        if (!requireCsrfHeader(call) || !requireJsonContentType(call)) return@post
        try {
            val bytes = when (val res = readBoundedBody(call, MAX_ADMIN_BODY_BYTES)) {
                is BoundedBodyResult.Ok -> res.bytes
                is BoundedBodyResult.Error -> {
                    call.respondAdminError(res.status, res.message)
                    return@post
                }
            }
            val req = adminJson.decodeFromString(AdminLoginRequestDto.serializer(), bytes.decodeToString())
            val clientIp = resolveClientIp(
                remoteHost = call.request.origin.remoteHost,
                xForwardedFor = call.request.headers["X-Forwarded-For"],
                trustedProxies = trustedProxies,
            )
            val status = authService.login(call, req.password, clientIp)
            call.respondText(
                adminJson.encodeToString(AdminStatusDto.serializer(), status),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (e: AdminDisabledException) {
            call.respondAdminError(HttpStatusCode.ServiceUnavailable, e.message ?: "Admin disabled")
        } catch (e: RateLimitExceededException) {
            call.respondAdminError(HttpStatusCode.TooManyRequests, e.message ?: "Rate limit exceeded")
        } catch (e: AdminUnauthorizedException) {
            call.respondAdminError(HttpStatusCode.Unauthorized, e.message ?: "Invalid credentials")
        } catch (_: SerializationException) {
            call.respondAdminError(HttpStatusCode.BadRequest, "Invalid JSON request body")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling /api/admin/login", e)
            call.respondAdminError(HttpStatusCode.InternalServerError, "Internal server error")
        }
    }

    post("/api/admin/logout") {
        if (!requireCsrfHeader(call)) return@post
        authService.logout(call)
        call.respond(HttpStatusCode.NoContent)
    }

    get("/api/admin/wallets") {
        try {
            authService.requireAuthenticated(call)
            val wallets = walletStore.listWallets()
            call.respondText(
                adminJson.encodeToString(ListSerializer(TrustedWalletDto.serializer()), wallets),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (e: AdminDisabledException) {
            call.respondAdminError(HttpStatusCode.ServiceUnavailable, e.message ?: "Admin disabled")
        } catch (e: AdminUnauthorizedException) {
            call.respondAdminError(HttpStatusCode.Unauthorized, e.message ?: "Authentication required")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling GET /api/admin/wallets", e)
            call.respondAdminError(HttpStatusCode.InternalServerError, "Internal server error")
        }
    }

    post("/api/admin/wallets") {
        if (!requireCsrfHeader(call) || !requireJsonContentType(call)) return@post
        try {
            authService.requireAuthenticated(call)
            val bytes = when (val res = readBoundedBody(call, MAX_ADMIN_BODY_BYTES)) {
                is BoundedBodyResult.Ok -> res.bytes
                is BoundedBodyResult.Error -> {
                    call.respondAdminError(res.status, res.message)
                    return@post
                }
            }
            val req = adminJson.decodeFromString(AddWalletRequestDto.serializer(), bytes.decodeToString())
            val created = walletStore.addWallet(
                name = req.name,
                walletCertPem = req.walletAttestationCertPem,
                keyCertPem = req.keyAttestationCertPem,
            )
            call.respondText(
                adminJson.encodeToString(TrustedWalletDto.serializer(), created),
                ContentType.Application.Json,
                HttpStatusCode.Created,
            )
        } catch (e: AdminDisabledException) {
            call.respondAdminError(HttpStatusCode.ServiceUnavailable, e.message ?: "Admin disabled")
        } catch (e: AdminUnauthorizedException) {
            call.respondAdminError(HttpStatusCode.Unauthorized, e.message ?: "Authentication required")
        } catch (e: DuplicateWalletException) {
            call.respondAdminError(HttpStatusCode.Conflict, e.message ?: "Wallet already exists")
        } catch (_: SerializationException) {
            call.respondAdminError(HttpStatusCode.BadRequest, "Invalid JSON request body")
        } catch (e: IllegalArgumentException) {
            call.respondAdminError(HttpStatusCode.BadRequest, e.message ?: "Invalid wallet payload")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling POST /api/admin/wallets", e)
            call.respondAdminError(HttpStatusCode.InternalServerError, "Internal server error")
        }
    }

    put("/api/admin/wallets/{name}") {
        if (!requireCsrfHeader(call) || !requireJsonContentType(call)) return@put
        try {
            authService.requireAuthenticated(call)
            val name = call.parameters["name"].orEmpty()
            val bytes = when (val res = readBoundedBody(call, MAX_ADMIN_BODY_BYTES)) {
                is BoundedBodyResult.Ok -> res.bytes
                is BoundedBodyResult.Error -> {
                    call.respondAdminError(res.status, res.message)
                    return@put
                }
            }
            val req = adminJson.decodeFromString(UpdateWalletRequestDto.serializer(), bytes.decodeToString())
            val updated = walletStore.updateWallet(
                existingName = name,
                newName = req.newName,
                walletCertPem = req.walletAttestationCertPem,
                keyCertPem = req.keyAttestationCertPem,
            )
            call.respondText(
                adminJson.encodeToString(TrustedWalletDto.serializer(), updated),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (e: AdminDisabledException) {
            call.respondAdminError(HttpStatusCode.ServiceUnavailable, e.message ?: "Admin disabled")
        } catch (e: AdminUnauthorizedException) {
            call.respondAdminError(HttpStatusCode.Unauthorized, e.message ?: "Authentication required")
        } catch (e: WalletNotFoundException) {
            call.respondAdminError(HttpStatusCode.NotFound, e.message ?: "Wallet not found")
        } catch (e: DuplicateWalletException) {
            call.respondAdminError(HttpStatusCode.Conflict, e.message ?: "Wallet already exists")
        } catch (_: SerializationException) {
            call.respondAdminError(HttpStatusCode.BadRequest, "Invalid JSON request body")
        } catch (e: IllegalArgumentException) {
            call.respondAdminError(HttpStatusCode.BadRequest, e.message ?: "Invalid wallet payload")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling PUT /api/admin/wallets", e)
            call.respondAdminError(HttpStatusCode.InternalServerError, "Internal server error")
        }
    }

    delete("/api/admin/wallets/{name}") {
        if (!requireCsrfHeader(call)) return@delete
        try {
            authService.requireAuthenticated(call)
            val name = call.parameters["name"].orEmpty()
            walletStore.deleteWallet(name)
            call.respond(HttpStatusCode.NoContent)
        } catch (e: AdminDisabledException) {
            call.respondAdminError(HttpStatusCode.ServiceUnavailable, e.message ?: "Admin disabled")
        } catch (e: AdminUnauthorizedException) {
            call.respondAdminError(HttpStatusCode.Unauthorized, e.message ?: "Authentication required")
        } catch (e: WalletNotFoundException) {
            call.respondAdminError(HttpStatusCode.NotFound, e.message ?: "Wallet not found")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling DELETE /api/admin/wallets", e)
            call.respondAdminError(HttpStatusCode.InternalServerError, "Internal server error")
        }
    }

    get("/api/admin/identities") {
        try {
            authService.requireAuthenticated(call)
            val identities = systemOfRecordStore.listAdminIdentities()
            call.respondText(
                adminJson.encodeToString(ListSerializer(AdminIdentityDto.serializer()), identities),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (e: AdminDisabledException) {
            call.respondAdminError(HttpStatusCode.ServiceUnavailable, e.message ?: "Admin disabled")
        } catch (e: AdminUnauthorizedException) {
            call.respondAdminError(HttpStatusCode.Unauthorized, e.message ?: "Authentication required")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling GET /api/admin/identities", e)
            call.respondAdminError(HttpStatusCode.InternalServerError, "Internal server error")
        }
    }

    post("/api/admin/identities") {
        if (!requireCsrfHeader(call) || !requireJsonContentType(call)) return@post
        try {
            authService.requireAuthenticated(call)
            val bytes = when (val res = readBoundedBody(call, MAX_ADMIN_IDENTITY_BODY_BYTES)) {
                is BoundedBodyResult.Ok -> res.bytes
                is BoundedBodyResult.Error -> {
                    call.respondAdminError(res.status, res.message)
                    return@post
                }
            }
            val req = adminJson.decodeFromString(UpsertIdentityRequestDto.serializer(), bytes.decodeToString())
            val created = systemOfRecordStore.createIdentity(req)
            call.respondText(
                adminJson.encodeToString(AdminIdentityDto.serializer(), created),
                ContentType.Application.Json,
                HttpStatusCode.Created,
            )
        } catch (e: AdminDisabledException) {
            call.respondAdminError(HttpStatusCode.ServiceUnavailable, e.message ?: "Admin disabled")
        } catch (e: AdminUnauthorizedException) {
            call.respondAdminError(HttpStatusCode.Unauthorized, e.message ?: "Authentication required")
        } catch (e: DuplicateIdentityException) {
            call.respondAdminError(HttpStatusCode.Conflict, e.message ?: "Identity already exists")
        } catch (_: SerializationException) {
            call.respondAdminError(HttpStatusCode.BadRequest, "Invalid JSON request body")
        } catch (e: IllegalArgumentException) {
            call.respondAdminError(HttpStatusCode.BadRequest, e.message ?: "Invalid identity payload")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling POST /api/admin/identities", e)
            call.respondAdminError(HttpStatusCode.InternalServerError, "Internal server error")
        }
    }

    put("/api/admin/identities/{id}") {
        if (!requireCsrfHeader(call) || !requireJsonContentType(call)) return@put
        try {
            authService.requireAuthenticated(call)
            val id = call.parameters["id"].orEmpty()
            val bytes = when (val res = readBoundedBody(call, MAX_ADMIN_IDENTITY_BODY_BYTES)) {
                is BoundedBodyResult.Ok -> res.bytes
                is BoundedBodyResult.Error -> {
                    call.respondAdminError(res.status, res.message)
                    return@put
                }
            }
            val req = adminJson.decodeFromString(UpsertIdentityRequestDto.serializer(), bytes.decodeToString())
            val updated = systemOfRecordStore.updateIdentity(id, req)
            call.respondText(
                adminJson.encodeToString(AdminIdentityDto.serializer(), updated),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (e: AdminDisabledException) {
            call.respondAdminError(HttpStatusCode.ServiceUnavailable, e.message ?: "Admin disabled")
        } catch (e: AdminUnauthorizedException) {
            call.respondAdminError(HttpStatusCode.Unauthorized, e.message ?: "Authentication required")
        } catch (e: IdentityNotFoundException) {
            call.respondAdminError(HttpStatusCode.NotFound, e.message ?: "Identity not found")
        } catch (_: SerializationException) {
            call.respondAdminError(HttpStatusCode.BadRequest, "Invalid JSON request body")
        } catch (e: IllegalArgumentException) {
            call.respondAdminError(HttpStatusCode.BadRequest, e.message ?: "Invalid identity payload")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling PUT /api/admin/identities", e)
            call.respondAdminError(HttpStatusCode.InternalServerError, "Internal server error")
        }
    }

    delete("/api/admin/identities/{id}") {
        if (!requireCsrfHeader(call)) return@delete
        try {
            authService.requireAuthenticated(call)
            val id = call.parameters["id"].orEmpty()
            systemOfRecordStore.deleteIdentity(id)
            call.respond(HttpStatusCode.NoContent)
        } catch (e: AdminDisabledException) {
            call.respondAdminError(HttpStatusCode.ServiceUnavailable, e.message ?: "Admin disabled")
        } catch (e: AdminUnauthorizedException) {
            call.respondAdminError(HttpStatusCode.Unauthorized, e.message ?: "Authentication required")
        } catch (e: IdentityNotFoundException) {
            call.respondAdminError(HttpStatusCode.NotFound, e.message ?: "Identity not found")
        } catch (e: IllegalArgumentException) {
            call.respondAdminError(HttpStatusCode.BadRequest, e.message ?: "Identity cannot be deleted")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling DELETE /api/admin/identities", e)
            call.respondAdminError(HttpStatusCode.InternalServerError, "Internal server error")
        }
    }
}

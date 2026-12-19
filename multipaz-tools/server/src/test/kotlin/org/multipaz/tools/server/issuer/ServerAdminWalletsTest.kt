@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import io.ktor.client.request.delete
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.put
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.routing.routing
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.asn1.ASN1Integer
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.tools.server.ShortLinkStore
import org.multipaz.tools.server.admin.AdminAuthService
import org.multipaz.tools.server.admin.AdminStatusDto
import org.multipaz.tools.server.admin.configureAdminEndpoints
import org.multipaz.util.toBase64
import java.nio.file.Files
import java.net.URLEncoder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

class ServerAdminWalletsTest {

    private val json = Json { ignoreUnknownKeys = true }

    private suspend fun makeSelfSignedCert(cn: String): X509Cert {
        val now = Clock.System.now()
        val priv = Crypto.createEcPrivateKey(EcCurve.P256)
        return X509Cert.Builder(
            publicKey = priv.publicKey,
            signingKey = AsymmetricKey.anonymous(priv, Algorithm.ESP256),
            serialNumber = ASN1Integer.fromRandom(64),
            subject = X500Name.fromName("CN=$cn,O=Test,C=US"),
            issuer = X500Name.fromName("CN=$cn,O=Test,C=US"),
            validFrom = now - 1.days,
            validUntil = now + 365.days,
        ).includeSubjectKeyIdentifier().build()
    }

    private fun withTempDb(block: suspend (dbPath: String) -> Unit) = runTest {
        val dir = Files.createTempDirectory("multipaz-admin-test")
        val dbPath = dir.resolve("issuer.db").toString()
        try {
            block(dbPath)
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    private fun extractSessionCookie(setCookieHeader: String?): String {
        assertNotNull(setCookieHeader, "Expected Set-Cookie header")
        assertTrue(setCookieHeader.contains("HttpOnly", ignoreCase = true), "Cookie must be HttpOnly")
        assertTrue(setCookieHeader.contains("SameSite=Strict", ignoreCase = true), "Cookie must be SameSite=Strict")
        return setCookieHeader.substringBefore(';')
    }

    @Test
    fun adminDisabledWhenPasswordUnset() = withTempDb { dbPath ->
        val storage = openIssuerDatabase(dbPath)
        val keys = IssuerKeyService.create(storage, issuerBaseUrl = "https://tools.multipaz.org/issuer")
        val wallets = TrustedWalletStore.create(storage)
        val sor = SystemOfRecordStore.create(storage)
        val auth = AdminAuthService(keys, adminPassword = null)
        try {
            testApplication {
                application {
                    routing {
                        configureAdminEndpoints(auth, wallets, sor, emptySet())
                    }
                }
                val statusResp = client.get("/api/admin/status")
                assertEquals(HttpStatusCode.OK, statusResp.status)
                val status = json.decodeFromString(AdminStatusDto.serializer(), statusResp.bodyAsText())
                assertFalse(status.enabled)
                assertFalse(status.authenticated)

                val loginResp = client.post("/api/admin/login") {
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody("""{"password":"anything"}""")
                }
                assertEquals(HttpStatusCode.ServiceUnavailable, loginResp.status)
            }
        } finally {
            auth.close()
            keys.close()
        }
    }

    @Test
    fun loginRateLimitingCsrfAndCookieProtection() = withTempDb { dbPath ->
        val storage = openIssuerDatabase(dbPath)
        val keys = IssuerKeyService.create(storage, issuerBaseUrl = "https://tools.multipaz.org/issuer")
        val wallets = TrustedWalletStore.create(storage)
        val sor = SystemOfRecordStore.create(storage)
        val auth = AdminAuthService(keys, adminPassword = "super-secret-password")
        try {
            testApplication {
                application {
                    routing {
                        configureAdminEndpoints(auth, wallets, sor, emptySet())
                    }
                }
                // Missing CSRF header -> 403.
                val noCsrf = client.post("/api/admin/login") {
                    contentType(ContentType.Application.Json)
                    setBody("""{"password":"super-secret-password"}""")
                }
                assertEquals(HttpStatusCode.Forbidden, noCsrf.status)

                // Unauthenticated GET /api/admin/wallets -> 401.
                assertEquals(HttpStatusCode.Unauthorized, client.get("/api/admin/wallets").status)

                // 5 wrong password attempts -> 401 each; 6th -> 429.
                repeat(AdminAuthService.MAX_FAILED_ATTEMPTS) {
                    val r = client.post("/api/admin/login") {
                        header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                        contentType(ContentType.Application.Json)
                        setBody("""{"password":"wrong"}""")
                    }
                    assertEquals(HttpStatusCode.Unauthorized, r.status)
                }
                val rateLimited = client.post("/api/admin/login") {
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody("""{"password":"super-secret-password"}""")
                }
                assertEquals(HttpStatusCode.TooManyRequests, rateLimited.status)
            }
        } finally {
            auth.close()
            keys.close()
        }
    }

    @Test
    fun walletCrudValidationPersistencePublicReflectionAndLogout() = withTempDb { dbPath ->
        val walletCert1 = makeSelfSignedCert("Wallet 1 Attestation").toPem()
        val keyCert1 = makeSelfSignedCert("Wallet 1 Key").toPem()
        val walletCert2 = makeSelfSignedCert("Wallet 2 Attestation").toPem()

        val storage1 = openIssuerDatabase(dbPath)
        val keys1 = IssuerKeyService.create(storage1, issuerBaseUrl = "https://tools.multipaz.org/issuer")
        val wallets1 = TrustedWalletStore.create(storage1)
        val sor1 = SystemOfRecordStore.create(storage1)
        val sessions1 = IssuanceSessionStore.create(storage1)
        val nonces1 = IssuerNonceStore()
        val service1 = OpenId4VciService("https://tools.multipaz.org/issuer", keys1, wallets1, sor1, sessions1, nonces1)
        val auth1 = AdminAuthService(keys1, adminPassword = "admin-pw")

        try {
            testApplication {
                application {
                    routing {
                        configureAdminEndpoints(auth1, wallets1, sor1, emptySet())
                        configureIssuerEndpoints(service1)
                    }
                }
                val loginResp = client.post("/api/admin/login") {
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody("""{"password":"admin-pw"}""")
                }
                assertEquals(HttpStatusCode.OK, loginResp.status)
                val cookie = extractSessionCookie(loginResp.headers[HttpHeaders.SetCookie])

                // Missing CSRF header on POST /api/admin/wallets -> 403.
                val missingCsrf = client.post("/api/admin/wallets") {
                    header(HttpHeaders.Cookie, cookie)
                    contentType(ContentType.Application.Json)
                    setBody(
                        buildJsonObject {
                            put("name", "Test Wallet")
                            put("walletAttestationCertPem", walletCert1)
                            put("keyAttestationCertPem", keyCert1)
                        }.toString()
                    )
                }
                assertEquals(HttpStatusCode.Forbidden, missingCsrf.status)

                // Reject private key PEM -> 400.
                val privKeyPayload = client.post("/api/admin/wallets") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody(
                        buildJsonObject {
                            put("name", "Bad Wallet")
                            put("walletAttestationCertPem", "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----")
                            put("keyAttestationCertPem", keyCert1)
                        }.toString()
                    )
                }
                assertEquals(HttpStatusCode.BadRequest, privKeyPayload.status)

                // Reject malformed PEM -> 400.
                val malformedPayload = client.post("/api/admin/wallets") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody(
                        buildJsonObject {
                            put("name", "Bad Wallet 2")
                            put("walletAttestationCertPem", "not a pem cert")
                            put("keyAttestationCertPem", keyCert1)
                        }.toString()
                    )
                }
                assertEquals(HttpStatusCode.BadRequest, malformedPayload.status)

                // Create wallet -> 201 (include '+' to ensure route params are not double-URL-decoded).
                val createResp = client.post("/api/admin/wallets") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody(
                        buildJsonObject {
                            put("name", "My+Wallet")
                            put("walletAttestationCertPem", walletCert1)
                            put("keyAttestationCertPem", keyCert1)
                        }.toString()
                    )
                }
                assertEquals(HttpStatusCode.Created, createResp.status)

                // Duplicate name (case-insensitive) -> 409.
                val dupResp = client.post("/api/admin/wallets") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody(
                        buildJsonObject {
                            put("name", "my+wallet")
                            put("walletAttestationCertPem", walletCert1)
                            put("keyAttestationCertPem", keyCert1)
                        }.toString()
                    )
                }
                assertEquals(HttpStatusCode.Conflict, dupResp.status)

                // Reflected publicly in GET /api/issuer/info.
                val infoResp = client.get("/api/issuer/info")
                assertEquals(HttpStatusCode.OK, infoResp.status)
                val info = json.decodeFromString(IssuerInfoDto.serializer(), infoResp.bodyAsText())
                assertEquals(listOf("My+Wallet"), info.wallets.map { it.name })

                // Rename + rotate cert via PUT -> 200.
                val encodedName = URLEncoder.encode("My+Wallet", Charsets.UTF_8).replace("+", "%20")
                val putResp = client.put("/api/admin/wallets/$encodedName") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody(
                        buildJsonObject {
                            put("newName", "Renamed Wallet")
                            put("walletAttestationCertPem", walletCert2)
                            put("keyAttestationCertPem", keyCert1)
                        }.toString()
                    )
                }
                assertEquals(HttpStatusCode.OK, putResp.status)

                // Verify list reflects rename.
                val listResp = client.get("/api/admin/wallets") {
                    header(HttpHeaders.Cookie, cookie)
                }
                val list = json.decodeFromString(ListSerializer(TrustedWalletDto.serializer()), listResp.bodyAsText())
                assertEquals(listOf("Renamed Wallet"), list.map { it.name })

                // Logout revokes cookie immediately.
                val logoutResp = client.post("/api/admin/logout") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                }
                assertEquals(HttpStatusCode.NoContent, logoutResp.status)
                assertEquals(
                    HttpStatusCode.Unauthorized,
                    client.get("/api/admin/wallets") { header(HttpHeaders.Cookie, cookie) }.status,
                )
            }
        } finally {
            auth1.close()
            keys1.close()
        }

        // Reopen SQLite database and confirm persistence of Renamed Wallet.
        val storage2 = openIssuerDatabase(dbPath)
        val wallets2 = TrustedWalletStore.create(storage2)
        val sor2 = SystemOfRecordStore.create(storage2)
        assertEquals(listOf("Renamed Wallet"), wallets2.listWallets().map { it.name })

        // Delete wallet and confirm removal.
        val keys2 = IssuerKeyService.create(storage2, issuerBaseUrl = "https://tools.multipaz.org/issuer")
        val auth2 = AdminAuthService(keys2, adminPassword = "admin-pw")
        try {
            testApplication {
                application {
                    routing {
                        configureAdminEndpoints(auth2, wallets2, sor2, emptySet())
                    }
                }
                val login = client.post("/api/admin/login") {
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody("""{"password":"admin-pw"}""")
                }
                val cookie = extractSessionCookie(login.headers[HttpHeaders.SetCookie])
                val encodedRenamed = URLEncoder.encode("Renamed Wallet", Charsets.UTF_8).replace("+", "%20")
                val delResp = client.delete("/api/admin/wallets/$encodedRenamed") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                }
                assertEquals(HttpStatusCode.NoContent, delResp.status)
                assertTrue(wallets2.listWallets().isEmpty())

                val status = json.parseToJsonElement(client.get("/api/admin/status") {
                    header(HttpHeaders.Cookie, cookie)
                }.bodyAsText()).jsonObject
                assertTrue(status["authenticated"]!!.jsonPrimitive.boolean)
            }
        } finally {
            auth2.close()
            keys2.close()
        }
        assertFalse(ShortLinkStore.isValidShortLinkPath("/admin"))
        assertFalse(ShortLinkStore.isValidShortLinkPath("/admin/wallets"))
        assertFalse(ShortLinkStore.isValidShortLinkPath("/issuer/authorize"))
        assertFalse(ShortLinkStore.isValidShortLinkPath("/issuer/authorize?request_uri=abc"))
        assertTrue(ShortLinkStore.isValidShortLinkPath("/issuer"))
    }

    @Test
    fun systemOfRecordAdminCrudValidationAndSeedUpgradeTest() = withTempDb { dbPath ->
        val samplePortraitB64 = kotlinx.io.bytestring.ByteString(
            SystemOfRecordStore::class.java.getResourceAsStream("/issuer/identities/dorothy_vance.jpg")!!.readAllBytes()
        ).toBase64()
        val sampleSigB64 = kotlinx.io.bytestring.ByteString(
            SystemOfRecordStore::class.java.getResourceAsStream("/issuer/identities/signature_dorothy_vance.jpg")!!.readAllBytes()
        ).toBase64()
        val altSigB64 = kotlinx.io.bytestring.ByteString(
            SystemOfRecordStore::class.java.getResourceAsStream("/issuer/identities/signature_maya_chen.jpg")!!.readAllBytes()
        ).toBase64()

        // First pass: verify 503 when disabled and simulate a legacy built-in row missing signatureResource.
        val storage = openIssuerDatabase(dbPath)
        val keys0 = IssuerKeyService.create(storage, issuerBaseUrl = "https://tools.multipaz.org/issuer")
        val wallets0 = TrustedWalletStore.create(storage)
        val sor0 = SystemOfRecordStore.create(storage)
        val disabledAuth = AdminAuthService(keys0, adminPassword = null)
        try {
            testApplication {
                application {
                    routing { configureAdminEndpoints(disabledAuth, wallets0, sor0, emptySet()) }
                }
                assertEquals(HttpStatusCode.ServiceUnavailable, client.get("/api/admin/identities").status)
            }
            val staleDorothy = sor0.getIdentity("dorothy_vance")!!.copy(
                portraitResource = "female_sample.jpg",
                signatureResource = null,
            )
            sor0.putIdentity(staleDorothy)
        } finally {
            disabledAuth.close()
            keys0.close()
        }

        // Reload fresh SystemOfRecordStore: built-in seed sync must restore dorothy_vance.jpg and signature_dorothy_vance.jpg.
        val keys1 = IssuerKeyService.create(storage, issuerBaseUrl = "https://tools.multipaz.org/issuer")
        val wallets1 = TrustedWalletStore.create(storage)
        val sor1 = SystemOfRecordStore.create(storage)
        val sessions1 = IssuanceSessionStore.create(storage)
        val nonces1 = IssuerNonceStore()
        val registry1 = ToolsCredentialFactoryRegistry()
        val service1 = OpenId4VciService("https://tools.multipaz.org/issuer", keys1, wallets1, sor1, sessions1, nonces1, registry1)
        val auth1 = AdminAuthService(keys1, adminPassword = "admin-pw")

        val syncedDorothy = assertNotNull(sor1.getIdentity("dorothy_vance"))
        assertEquals("dorothy_vance.jpg", syncedDorothy.portraitResource)
        assertEquals("signature_dorothy_vance.jpg", syncedDorothy.signatureResource)

        try {
            testApplication {
                application {
                    routing {
                        configureAdminEndpoints(auth1, wallets1, sor1, emptySet())
                        configureIssuerEndpoints(service1)
                    }
                }
                // Unauthenticated GET -> 401; missing CSRF POST -> 403.
                assertEquals(HttpStatusCode.Unauthorized, client.get("/api/admin/identities").status)
                assertEquals(
                    HttpStatusCode.Forbidden,
                    client.post("/api/admin/identities") {
                        contentType(ContentType.Application.Json)
                        setBody("""{"givenName":"A","familyName":"B","birthDate":"1990-01-01"}""")
                    }.status,
                )

                val login = client.post("/api/admin/login") {
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody("""{"password":"admin-pw"}""")
                }
                val cookie = extractSessionCookie(login.headers[HttpHeaders.SetCookie])

                // List all 7 built-in identities with core attributes, portraits, and signatures.
                val listResp = client.get("/api/admin/identities") {
                    header(HttpHeaders.Cookie, cookie)
                }
                assertEquals(HttpStatusCode.OK, listResp.status)
                val initialList = json.decodeFromString(ListSerializer(AdminIdentityDto.serializer()), listResp.bodyAsText())
                assertEquals(7, initialList.size)
                assertTrue(initialList.all { it.builtIn && it.portraitUrl != null && it.signatureUrl != null })
                assertTrue(initialList.any { it.id == "erika_mustermann" && it.core["family_name"]!!.jsonPrimitive.content == "Mustermann" })

                // Reject invalid inputs (invalid ID, bad date, bad sex, SVG upload).
                for (badBody in listOf(
                    """{"id":"bad id!","givenName":"A","familyName":"B","birthDate":"1990-01-01"}""",
                    """{"givenName":"A","familyName":"B","birthDate":"not-a-date"}""",
                    """{"givenName":"A","familyName":"B","birthDate":"1990-01-01","sex":7}""",
                    """{"givenName":"A","familyName":"B","birthDate":"1990-01-01","portraitBase64":"${kotlinx.io.bytestring.ByteString("<svg xmlns='http://www.w3.org/2000/svg'/>".encodeToByteArray()).toBase64()}"}""",
                    """{"id":"erika_mustermann","givenName":"A","familyName":"B","birthDate":"1990-01-01"}""",
                )) {
                    val badResp = client.post("/api/admin/identities") {
                        header(HttpHeaders.Cookie, cookie)
                        header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                        contentType(ContentType.Application.Json)
                        setBody(badBody)
                    }
                    assertTrue(
                        badResp.status == HttpStatusCode.BadRequest || badResp.status == HttpStatusCode.Conflict,
                        "Expected 400/409 for $badBody, got ${badResp.status}",
                    )
                }

                // Built-in identity cannot be edited or deleted.
                val editBuiltIn = client.put("/api/admin/identities/erika_mustermann") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody("""{"givenName":"Hack","familyName":"Er","birthDate":"1990-01-01"}""")
                }
                assertEquals(HttpStatusCode.BadRequest, editBuiltIn.status)
                val delBuiltIn = client.delete("/api/admin/identities/erika_mustermann") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                }
                assertEquals(HttpStatusCode.BadRequest, delBuiltIn.status)

                // Create a custom identity with portrait & signature.
                val createPayload = json.encodeToString(
                    UpsertIdentityRequestDto.serializer(),
                    UpsertIdentityRequestDto(
                        givenName = "Ada",
                        familyName = "Lovelace",
                        birthDate = "1992-12-10",
                        sex = 2,
                        birthPlace = "London, GB",
                        nationality = listOf("GB"),
                        utopiaIdNumber = "1815-1852",
                        address = AdminAddressInputDto(
                            houseNumber = "12",
                            street = "St James Square",
                            locality = "London",
                            postalCode = "SW1Y 4RB",
                            country = "GB",
                        ),
                        portraitBase64 = samplePortraitB64,
                        signatureBase64 = sampleSigB64,
                    ),
                )
                val createResp = client.post("/api/admin/identities") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody(createPayload)
                }
                assertEquals(HttpStatusCode.Created, createResp.status, createResp.bodyAsText())
                val created = json.decodeFromString(AdminIdentityDto.serializer(), createResp.bodyAsText())
                assertEquals("ada_lovelace", created.id)
                assertFalse(created.builtIn)
                assertNotNull(created.portraitUrl)
                assertNotNull(created.signatureUrl)

                // Verify public /api/issuer endpoints serve portrait, signature, and mDL draft with signature_usual_mark.
                val publicIds = json.decodeFromString(
                    ListSerializer(IdentitySummaryDto.serializer()),
                    client.get("/api/issuer/identities").bodyAsText(),
                )
                assertEquals(8, publicIds.size)
                assertTrue(publicIds.any { it.id == "ada_lovelace" && it.signatureUrl == "/api/issuer/identities/ada_lovelace/signature" })
                assertEquals(HttpStatusCode.OK, client.get("/api/issuer/identities/ada_lovelace/portrait").status)
                assertEquals(HttpStatusCode.OK, client.get("/api/issuer/identities/ada_lovelace/signature").status)
                assertEquals("no-store", client.get("/api/issuer/identities/ada_lovelace/signature").headers[HttpHeaders.CacheControl])

                val draftResp = client.get("/api/issuer/draft?configuration_id=mDL&identity_id=ada_lovelace")
                assertEquals(HttpStatusCode.OK, draftResp.status)
                val draft = json.decodeFromString(CredentialClaimsDraft.serializer(), draftResp.bodyAsText())
                val sigField = draft.groups.first().fields.first { it.id == "signature_usual_mark" }
                assertTrue(sigField.included)
                assertEquals("identity_signature:ada_lovelace", sigField.imageValue?.unmodifiedRef)

                // Mint both mDL and pid_sd_jwt for the custom identity.
                val adaRecord = assertNotNull(sor1.getIdentity("ada_lovelace"))
                val deviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
                val now = Clock.System.now()
                for (configId in listOf("mDL", "pid_sd_jwt")) {
                    val factory = assertNotNull(registry1.byId[configId])
                    val baseDraft = factory.buildDraft(adaRecord, null, sor1, now)
                    val resolved = validateAndResolveDraft(baseDraft, baseDraft, sor1, now, factory::recomputeDerivedAge)
                    val minted = factory.mint(resolved, keys1.getDsSigningKey(), "https://tools.multipaz.org/issuer", deviceKey, now)
                    assertTrue(minted.credential.isNotBlank())
                }

                // Update custom identity attributes and signature.
                val updatePayload = json.encodeToString(
                    UpsertIdentityRequestDto.serializer(),
                    UpsertIdentityRequestDto(
                        givenName = "Augusta Ada",
                        familyName = "King",
                        birthDate = "1992-12-10",
                        sex = 2,
                        birthPlace = "London, GB",
                        nationality = listOf("GB"),
                        signatureBase64 = altSigB64,
                    ),
                )
                val updateResp = client.put("/api/admin/identities/ada_lovelace") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody(updatePayload)
                }
                assertEquals(HttpStatusCode.OK, updateResp.status)
                val updated = json.decodeFromString(AdminIdentityDto.serializer(), updateResp.bodyAsText())
                assertEquals("Augusta Ada King", updated.displayName)
            }
        } finally {
            auth1.close()
            keys1.close()
        }

        // Reload fresh SystemOfRecordStore from the same SQLite DB: custom identity persists alongside all 7 built-ins; delete removes it.
        val keys2 = IssuerKeyService.create(storage, issuerBaseUrl = "https://tools.multipaz.org/issuer")
        val wallets2 = TrustedWalletStore.create(storage)
        val sor2 = SystemOfRecordStore.create(storage)
        val auth2 = AdminAuthService(keys2, adminPassword = "admin-pw")
        try {
            assertEquals(8, sor2.listAdminIdentities().size)
            assertEquals("Augusta Ada King", sor2.getIdentity("ada_lovelace")?.displayName)
            testApplication {
                application {
                    routing { configureAdminEndpoints(auth2, wallets2, sor2, emptySet()) }
                }
                val login = client.post("/api/admin/login") {
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody("""{"password":"admin-pw"}""")
                }
                val cookie = extractSessionCookie(login.headers[HttpHeaders.SetCookie])
                val delResp = client.delete("/api/admin/identities/ada_lovelace") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                }
                assertEquals(HttpStatusCode.NoContent, delResp.status)
                assertEquals(7, sor2.listAdminIdentities().size)
                assertEquals(
                    HttpStatusCode.NotFound,
                    client.delete("/api/admin/identities/ada_lovelace") {
                        header(HttpHeaders.Cookie, cookie)
                        header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    }.status,
                )
            }
        } finally {
            auth2.close()
            keys2.close()
        }
    }
}

@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.frontend.issuer

import kotlinx.browser.document
import kotlinx.browser.window
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.test.runTest
import kotlinx.datetime.LocalDate
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.tools.frontend.admin.AdminIdentityDto
import org.multipaz.tools.frontend.admin.AdminStatusDto
import org.multipaz.tools.frontend.admin.IdentityModalComponent
import org.multipaz.tools.frontend.admin.ServerAdminComponent
import org.multipaz.tools.frontend.admin.WalletCertModalComponent
import org.multipaz.tools.frontend.admin.parseClientX509CertToPem
import org.w3c.dom.HTMLElement
import react.create
import react.dom.client.createRoot
import web.dom.Element
import kotlin.coroutines.resume
import kotlin.js.Promise
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class IssuerAndAdminUiTest {

    private suspend fun awaitBrowserTick(ms: Int = 50) {
        suspendCancellableCoroutine { cont ->
            val id = window.setTimeout({ cont.resume(Unit) }, ms)
            cont.invokeOnCancellation { window.clearTimeout(id) }
        }
    }

    private fun sampleDraft(): CredentialClaimsDraft = CredentialClaimsDraft(
        configurationId = "mDL",
        format = "mso_mdoc",
        docTypeOrVct = "org.iso.18013.5.1.mDL",
        identityId = "erika_mustermann",
        hasDerivedAgeFields = true,
        derivedAgeAutoSync = true,
        derivedAgeSourceBirthDate = "1986-03-14",
        groups = listOf(
            ClaimNamespaceGroupDto(
                id = "org.iso.18013.5.1",
                label = "Namespace: org.iso.18013.5.1",
                fields = listOf(
                    ClaimFieldDto(id = "family_name", label = "Family name", type = "string", mandatory = true, included = true, value = "Mustermann"),
                    ClaimFieldDto(id = "birth_date", label = "Birth date", type = "date", mandatory = true, included = true, value = "1986-03-14"),
                    ClaimFieldDto(id = "age_in_years", label = "Age in years", type = "number", mandatory = false, included = true, derived = true, value = "40"),
                    ClaimFieldDto(id = "age_birth_year", label = "Birth year", type = "number", mandatory = false, included = true, derived = true, value = "1986"),
                    ClaimFieldDto(id = "age_over_18", label = "Age over 18", type = "boolean", mandatory = false, included = true, derived = true, value = "true"),
                    ClaimFieldDto(id = "age_over_21", label = "Age over 21", type = "boolean", mandatory = false, included = true, derived = true, value = "true"),
                ),
            )
        ),
    )

    @Test
    fun updateDraftFieldAndComputeModifiedCount() {
        val base = sampleDraft()
        assertEquals(0, computeModifiedFieldCount(base, base))

        val edited = updateDraftField(base, "org.iso.18013.5.1", "family_name") {
            it.copy(value = "Updated", modified = true)
        }
        assertEquals("Updated", edited.groups.first().fields.first { it.id == "family_name" }.value)
        assertEquals(1, computeModifiedFieldCount(edited, base))
    }

    @Test
    fun recomputeDraftDerivedAgeRespectsAutoSyncToggle() {
        val today = LocalDate(2026, 6, 15)
        val base = sampleDraft()

        // Auto-sync enabled: DOB in 2010 -> age 16, over 18 false, over 21 false.
        val synced = recomputeDraftDerivedAgeClient(base, "2010-01-01", today)
        val fields = synced.groups.first().fields.associateBy { it.id }
        assertEquals("16", fields["age_in_years"]!!.value)
        assertEquals("2010", fields["age_birth_year"]!!.value)
        assertEquals("false", fields["age_over_18"]!!.value)
        assertEquals("false", fields["age_over_21"]!!.value)

        // Auto-sync disabled: values stay unchanged.
        val manual = base.copy(derivedAgeAutoSync = false)
        val untouched = recomputeDraftDerivedAgeClient(manual, "2010-01-01", today)
        assertEquals("true", untouched.groups.first().fields.first { it.id == "age_over_18" }.value)
    }

    @Test
    fun parseClientX509CertRejectsPrivateKeysBundlesAndGarbage() {
        assertTrue(parseClientX509CertToPem(rawText = "").isFailure)
        assertTrue(
            parseClientX509CertToPem(
                rawText = "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----"
            ).isFailure
        )
        assertTrue(
            parseClientX509CertToPem(
                rawText = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----"
            ).isFailure
        )
        assertTrue(parseClientX509CertToPem(rawText = "not a certificate").isFailure)
    }

    @Test
    fun dataElementCustomizerTransitionsNullToDraftAndExpandsFields() = runTest {
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        val draftData = sampleDraft()
        try {
            root.render(
                DataElementCustomizerComponent.create {
                    draft = null
                    baselineDraft = null
                    onDraftChanged = {}
                }
            )
            awaitBrowserTick(60)
            assertEquals("", container.textContent.orEmpty())

            root.render(
                DataElementCustomizerComponent.create {
                    draft = draftData
                    baselineDraft = draftData
                    onDraftChanged = {}
                }
            )
            awaitBrowserTick(60)
            assertTrue("Customize data elements" in container.textContent.orEmpty())

            // Click the accordion header to expand and verify fields render inside the card.
            val spans = container.querySelectorAll("span")
            var headerSpan: HTMLElement? = null
            for (i in 0 until spans.length) {
                val el = spans.item(i) as? HTMLElement ?: continue
                if (el.textContent?.contains("Customize data elements") == true) {
                    headerSpan = el
                    break
                }
            }
            assertTrue(headerSpan != null, "Expected accordion header span")
            headerSpan.click()
            awaitBrowserTick(60)

            val card = container.firstElementChild
            assertTrue(card != null, "Expected customizer card root element")
            val cardText = card.textContent.orEmpty()
            assertTrue("Namespace: org.iso.18013.5.1" in cardText, "Missing namespace label in card: $cardText")
            assertTrue("Family name" in cardText, "Expected 'Family name' inside expanded card: $cardText")
        } finally {
            root.unmount()
            container.remove()
        }
    }

    @Test
    fun walletCertModalTransitionsClosedToOpenWithoutHookError() = runTest {
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            root.render(
                WalletCertModalComponent.create {
                    isOpen = false
                    existingWallet = null
                    onClose = {}
                    onSaved = {}
                }
            )
            awaitBrowserTick(60)
            assertEquals("", container.textContent.orEmpty())

            root.render(
                WalletCertModalComponent.create {
                    isOpen = true
                    existingWallet = null
                    onClose = {}
                    onSaved = {}
                }
            )
            awaitBrowserTick(60)
            assertTrue("Add Trusted Wallet" in container.textContent.orEmpty())
        } finally {
            root.unmount()
            container.remove()
        }
    }

    @Test
    fun cameraCaptureModalTransitionsClosedToOpenToClosedWithoutHookError() = runTest {
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            root.render(
                CameraCaptureModal.create {
                    isOpen = false
                    fieldLabel = "Portrait"
                    aspectPortrait = true
                    onClose = {}
                    onCaptured = { _, _, _ -> }
                }
            )
            awaitBrowserTick(60)
            assertEquals("", container.textContent.orEmpty())

            root.render(
                CameraCaptureModal.create {
                    isOpen = true
                    fieldLabel = "Portrait"
                    aspectPortrait = true
                    onClose = {}
                    onCaptured = { _, _, _ -> }
                }
            )
            awaitBrowserTick(80)
            assertTrue("Portrait" in container.textContent.orEmpty())

            root.render(
                CameraCaptureModal.create {
                    isOpen = false
                    fieldLabel = "Portrait"
                    aspectPortrait = true
                    onClose = {}
                    onCaptured = { _, _, _ -> }
                }
            )
            awaitBrowserTick(60)
            assertEquals("", container.textContent.orEmpty())
        } finally {
            root.unmount()
            container.remove()
        }
    }

    private fun testJson(): Json = Json { encodeDefaults = true }

    private fun sampleIssuerInfo(): IssuerInfoDto {
        val cert = IssuerCertSummaryDto(
            subject = "CN=Test Issuer",
            issuer = "CN=Test Issuer",
            algorithm = "EC (P-256)",
            notBeforeEpochSeconds = 1_700_000_000L,
            notAfterEpochSeconds = 2_000_000_000L,
            sha256Fingerprint = "AA:BB",
            certPem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
        )
        return IssuerInfoDto(
            issuerUrl = "https://tools.multipaz.org/issuer",
            credentialIssuerMetadataUrl = "https://tools.multipaz.org/.well-known/openid-credential-issuer/issuer",
            oauthAuthorizationServerMetadataUrl = "https://tools.multipaz.org/.well-known/oauth-authorization-server/issuer",
            iacaPemUrl = "https://tools.multipaz.org/issuer/iaca.pem",
            iacaDerUrl = "https://tools.multipaz.org/issuer/iaca.der",
            iaca = cert,
            ds = cert,
            wallets = emptyList(),
            walletOnboardingIssueUrl = "https://github.com/openwallet-foundation/multipaz/issues/new",
            credentials = listOf(
                CredentialConfigSummaryDto(
                    configurationId = "mDL",
                    scope = "mDL",
                    name = "Driver license",
                    format = "mso_mdoc",
                    docTypeOrVct = "org.iso.18013.5.1.mDL",
                    logoUrl = "",
                    keyless = false,
                    requireKeyAttestation = false,
                    acceptAndroidKeyAttestation = false,
                    proofTypes = listOf("jwt"),
                    proofSigningAlgorithms = listOf("ES256"),
                    cryptographicBindingMethods = listOf("cose_key"),
                ),
            ),
        )
    }

    private fun sampleIdentities(): List<IdentitySummaryDto> = listOf(
        IdentitySummaryDto(
            id = "erika_mustermann",
            builtIn = true,
            displayName = "Erika Mustermann",
            givenName = "Erika",
            familyName = "Mustermann",
            birthDate = "1986-03-14",
            portraitUrl = null,
            portraitMediaType = "image/jpeg",
            portraitByteSize = 100,
            availableScopes = listOf("mDL"),
            instancesByScope = mapOf("mDL" to listOf(IdentityInstanceSummaryDto("default", "Default"))),
        ),
        IdentitySummaryDto(
            id = "jay_peg_y2k",
            builtIn = true,
            displayName = "Jay Peg Y2K",
            givenName = "Jay Peg",
            familyName = "Y2K",
            birthDate = "2000-01-01",
            portraitUrl = null,
            portraitMediaType = "image/jp2",
            portraitByteSize = 100,
            availableScopes = listOf("mDL"),
            instancesByScope = mapOf("mDL" to listOf(IdentityInstanceSummaryDto("default", "Default"))),
        ),
    )

    private fun installFetchStub(routes: Map<String, String>): dynamic {
        val originalFetch = window.asDynamic().fetch
        window.asDynamic().fetch = { url: String, _: dynamic ->
            val matched = routes.entries.firstOrNull { entry -> url.startsWith(entry.key) }?.value
            val response: dynamic = js("({})")
            if (matched != null) {
                response.status = 200
                response.text = { Promise.resolve(matched) }
            } else {
                response.status = 404
                response.text = { Promise.resolve("""{"error":"not_found"}""") }
            }
            Promise.resolve<dynamic>(response)
        }
        return originalFetch
    }

    private fun findClickableByText(container: org.w3c.dom.Element, tag: String, needle: String): HTMLElement? {
        val nodes = container.querySelectorAll(tag)
        for (i in 0 until nodes.length) {
            val el = nodes.item(i) as? HTMLElement ?: continue
            if (el.textContent?.contains(needle) == true) return el
        }
        return null
    }

    @Test
    fun issuerComponentPreauthTabRendersIdentityPickerAndCustomizerWithoutCrash() = runTest {
        val json = testJson()
        val originalUrl = window.location.pathname + window.location.search
        val originalFetch = installFetchStub(
            mapOf(
                "/api/issuer/info" to json.encodeToString(IssuerInfoDto.serializer(), sampleIssuerInfo()),
                "/api/issuer/identities" to json.encodeToString(ListSerializer(IdentitySummaryDto.serializer()), sampleIdentities()),
                "/api/issuer/draft" to json.encodeToString(CredentialClaimsDraft.serializer(), sampleDraft()),
            )
        )
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        window.history.replaceState(null, "", "/issuer")
        val root = createRoot(container.unsafeCast<Element>())
        try {
            root.render(IssuerComponent.create {})
            awaitBrowserTick(120)
            assertTrue("OpenID4VCI Test Issuer" in container.textContent.orEmpty(), "Catalog failed to load: ${container.textContent}")

            val mdlCard = findClickableByText(container, "span", "Driver license")
            assertTrue(mdlCard != null, "Expected Driver license card")
            mdlCard.click()
            awaitBrowserTick(80)

            val preauthBtn = findClickableByText(container, "button", "Pre-authorized Offer Flow")
            assertTrue(preauthBtn != null, "Expected Pre-authorized Offer Flow tab button")
            preauthBtn.click()
            awaitBrowserTick(150)

            val preauthText = container.textContent.orEmpty()
            assertTrue("Identity" in preauthText, "Missing Identity picker: $preauthText")
            assertTrue("Erika Mustermann" in preauthText, "Missing Erika Mustermann option: $preauthText")
            assertTrue("Customize data elements" in preauthText, "Missing customizer header: $preauthText")
            assertTrue("Generate Pre-Authorized Offer" in preauthText, "Missing generate button: $preauthText")

            val headerSpan = findClickableByText(container, "span", "Customize data elements")
            assertTrue(headerSpan != null, "Expected customizer accordion header span")
            headerSpan.click()
            awaitBrowserTick(80)

            val expandedText = container.textContent.orEmpty()
            assertTrue("Namespace: org.iso.18013.5.1" in expandedText, "Missing namespace label: $expandedText")
            assertTrue("Family name" in expandedText, "Missing Family name field: $expandedText")
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
            window.history.replaceState(null, "", originalUrl)
        }
    }

    @Test
    fun issuerAuthorizeComponentRendersIdentityPickerAndCustomizerWithoutCrash() = runTest {
        val json = testJson()
        val originalUrl = window.location.pathname + window.location.search
        val session = AuthorizeSessionInfoDto(
            requestUri = "urn:ietf:params:oauth:request_uri:test123",
            configurationId = "mDL",
            credentialName = "Driver license",
            format = "mso_mdoc",
            docTypeOrVct = "org.iso.18013.5.1.mDL",
            scope = "mDL",
            clientId = "test-wallet",
            walletName = "Multipaz Test Wallet",
            redirectHost = "wallet.example",
            expiresAtEpochSeconds = 2_000_000_000L,
        )
        val originalFetch = installFetchStub(
            mapOf(
                "/api/issuer/authorize-session" to json.encodeToString(AuthorizeSessionInfoDto.serializer(), session),
                "/api/issuer/identities" to json.encodeToString(ListSerializer(IdentitySummaryDto.serializer()), sampleIdentities()),
                "/api/issuer/draft" to json.encodeToString(CredentialClaimsDraft.serializer(), sampleDraft()),
            )
        )
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        window.history.replaceState(null, "", "/issuer/authorize?request_uri=urn:ietf:params:oauth:request_uri:test123")
        val root = createRoot(container.unsafeCast<Element>())
        try {
            root.render(IssuerAuthorizeComponent.create {})
            awaitBrowserTick(150)

            val authText = container.textContent.orEmpty()
            assertTrue("Select Identity" in authText, "Missing Select Identity label: $authText")
            assertTrue("Erika Mustermann" in authText, "Missing Erika Mustermann option: $authText")
            assertTrue("Customize data elements" in authText, "Missing customizer header: $authText")
            assertTrue("Authorize & Continue" in authText, "Missing Authorize & Continue button: $authText")

            val headerSpan = findClickableByText(container, "span", "Customize data elements")
            assertTrue(headerSpan != null, "Expected customizer accordion header span")
            headerSpan.click()
            awaitBrowserTick(80)

            val expandedText = container.textContent.orEmpty()
            assertTrue("Namespace: org.iso.18013.5.1" in expandedText, "Missing namespace label: $expandedText")
            assertTrue("Family name" in expandedText, "Missing Family name field: $expandedText")
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
            window.history.replaceState(null, "", originalUrl)
        }
    }

    @Test
    fun identityModalTransitionsClosedToAddAndEditWithoutHookError() = runTest {
        val sampleAdminIdentity = AdminIdentityDto(
            id = "ada_lovelace",
            builtIn = false,
            displayName = "Ada Lovelace",
            core = buildJsonObject {
                put("given_name", "Ada")
                put("family_name", "Lovelace")
                put("birth_date", "1992-12-10")
            },
            portraitUrl = null,
            signatureUrl = null,
            availableScopes = listOf("core"),
            instancesByScope = emptyMap(),
        )
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            root.render(
                IdentityModalComponent.create {
                    isOpen = false
                    existingIdentity = null
                    onClose = {}
                    onSaved = {}
                }
            )
            awaitBrowserTick(60)
            assertEquals("", container.textContent.orEmpty())

            root.render(
                IdentityModalComponent.create {
                    isOpen = true
                    existingIdentity = null
                    onClose = {}
                    onSaved = {}
                }
            )
            awaitBrowserTick(60)
            assertTrue("Add Identity" in container.textContent.orEmpty())
            assertTrue("Generate Cursive" in container.textContent.orEmpty())

            root.render(
                IdentityModalComponent.create {
                    isOpen = true
                    existingIdentity = sampleAdminIdentity
                    onClose = {}
                    onSaved = {}
                }
            )
            awaitBrowserTick(60)
            assertTrue("Edit Identity — Ada Lovelace" in container.textContent.orEmpty())
        } finally {
            root.unmount()
            container.remove()
        }
    }

    @Test
    fun serverAdminSystemOfRecordTabRendersCoreAttributesAndOpensModal() = runTest {
        val json = testJson()
        val sampleAdminIdentities = listOf(
            AdminIdentityDto(
                id = "dorothy_vance",
                builtIn = true,
                displayName = "Dorothy Vance",
                core = buildJsonObject {
                    put("given_name", "Dorothy")
                    put("family_name", "Vance")
                    put("birth_date", "1954-11-03")
                    put("birth_place", "Oldtown, ZZ")
                },
                portraitUrl = null,
                portraitMediaType = "image/jpeg",
                portraitByteSize = 36902,
                signatureUrl = null,
                signatureMediaType = "image/jpeg",
                signatureByteSize = 10421,
                availableScopes = listOf("core", "mDL"),
                instancesByScope = emptyMap(),
            ),
        )
        val originalFetch = installFetchStub(
            mapOf(
                "/api/admin/status" to json.encodeToString(
                    AdminStatusDto.serializer(),
                    AdminStatusDto(enabled = true, authenticated = true, expiresAtEpochSeconds = 2_000_000_000L),
                ),
                "/api/admin/wallets" to "[]",
                "/api/admin/identities" to json.encodeToString(
                    ListSerializer(AdminIdentityDto.serializer()),
                    sampleAdminIdentities,
                ),
            )
        )
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            root.render(ServerAdminComponent.create {})
            awaitBrowserTick(120)

            val sorTab = findClickableByText(container, "button", "System of Record (1)")
            assertTrue(sorTab != null, "Expected System of Record tab button, got: ${container.textContent}")
            sorTab.click()
            awaitBrowserTick(80)

            val tabText = container.textContent.orEmpty()
            assertTrue("Dorothy Vance" in tabText, "Missing Dorothy Vance in System of Record: $tabText")
            assertTrue("1954-11-03" in tabText, "Missing birth_date core attribute: $tabText")
            assertTrue("Oldtown, ZZ" in tabText, "Missing birth_place core attribute: $tabText")
            assertTrue("Built-in" in tabText, "Missing Built-in badge: $tabText")

            val addBtn = findClickableByText(container, "button", "+ Add Identity")
            assertTrue(addBtn != null, "Expected + Add Identity button")
            addBtn.click()
            awaitBrowserTick(80)
            assertTrue("Generate Cursive" in container.textContent.orEmpty(), "Expected IdentityModalComponent to open")
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
        }
    }
}

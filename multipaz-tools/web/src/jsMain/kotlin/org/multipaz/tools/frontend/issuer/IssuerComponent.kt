@file:OptIn(kotlin.time.ExperimentalTime::class, kotlin.js.ExperimentalWasmJsInterop::class)

package org.multipaz.tools.frontend.issuer

import csstype.PropertiesBuilder
import emotion.react.css
import kotlinx.browser.document
import kotlinx.browser.window
import kotlinx.coroutines.await
import kotlinx.coroutines.launch
import kotlinx.datetime.LocalDate
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toLocalDateTime
import kotlinx.datetime.yearsUntil
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.STACKED_LAYOUT_BREAKPOINT_PX
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.onMaxWidth
import org.multipaz.tools.frontend.verifier.QrCodeSvg
import org.multipaz.tools.frontend.verifier.buildX509InspectorPath
import org.multipaz.tools.frontend.verifier.openExternalVerifierTool
import react.FC
import react.Props
import react.dom.html.ReactHTML.a
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.code
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h2
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.img
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.label
import react.dom.html.ReactHTML.option
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.pre
import react.dom.html.ReactHTML.select
import react.dom.html.ReactHTML.span
import react.dom.html.ReactHTML.table
import react.dom.html.ReactHTML.tbody
import react.dom.html.ReactHTML.td
import react.dom.html.ReactHTML.th
import react.dom.html.ReactHTML.thead
import react.dom.html.ReactHTML.tr
import react.useEffect
import react.useState
import web.cssom.AlignItems
import web.cssom.Border
import web.cssom.Color
import web.cssom.Cursor
import web.cssom.Display
import web.cssom.FlexDirection
import web.cssom.FlexWrap
import web.cssom.FontFamily
import web.cssom.FontWeight
import web.cssom.GridTemplateColumns
import web.cssom.JustifyContent
import web.cssom.LineStyle
import web.cssom.None
import web.cssom.ObjectFit
import web.cssom.Overflow
import web.cssom.Padding
import web.cssom.TextAlign
import web.cssom.TextDecoration
import web.cssom.WhiteSpace
import web.cssom.WordBreak
import web.cssom.em
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import web.html.HTMLInputElement
import web.html.HTMLSelectElement
import web.html.InputType
import web.url.URL
import kotlin.js.Promise
import kotlin.time.Clock
import kotlin.time.Instant

private fun toLocalIssuerPath(url: String): String = try {
    val parsed = URL(url)
    parsed.pathname + parsed.search
} catch (_: Throwable) {
    url
}

private fun encodeUriComponent(s: String): String = js("encodeURIComponent(s)") as String

private fun copyToClipboard(text: String, onDone: () -> Unit) {
    try {
        window.navigator.clipboard.writeText(text).asDynamic().then({ onDone() })
    } catch (_: Throwable) {
    }
}

private fun formatEpochDate(epochSec: Long): String {
    val dt = Instant.fromEpochSeconds(epochSec).toLocalDateTime(TimeZone.UTC)
    return "${dt.year}-${dt.monthNumber.toString().padStart(2, '0')}-${dt.dayOfMonth.toString().padStart(2, '0')}"
}

private fun formatEpochDateTime(epochSec: Long): String {
    val dt = Instant.fromEpochSeconds(epochSec).toLocalDateTime(TimeZone.UTC)
    return "${dt.year}-${dt.monthNumber.toString().padStart(2, '0')}-${dt.dayOfMonth.toString().padStart(2, '0')} " +
        "${dt.hour.toString().padStart(2, '0')}:${dt.minute.toString().padStart(2, '0')} UTC"
}

private fun computeAgeLabel(birthDateIso: String): String? = try {
    val dob = LocalDate.parse(birthDateIso)
    val today = Clock.System.now().toLocalDateTime(TimeZone.UTC).date
    "Age ${dob.yearsUntil(today)}"
} catch (_: IllegalArgumentException) {
    null
}

private fun readConfigIdFromQuery(): String? {
    val params = URL(window.location.href).searchParams
    return params.get("config_id")?.takeIf { it.isNotBlank() }
}

private fun invokeDcApiOffer(offerJson: String, onResult: (String?) -> Unit) {
    val hasDcApi = js("typeof navigator !== 'undefined' && !!navigator.credentials && typeof navigator.credentials.create === 'function'") as Boolean
    if (!hasDcApi) {
        onResult("W3C Digital Credentials API (navigator.credentials.create) is not available in this browser.")
        return
    }
    mainScope.launch {
        try {
            val parsedData = js("JSON.parse(offerJson)")
            val request: dynamic = js("({})")
            request.protocol = "openid4vci-v1"
            request.data = parsedData
            val digital: dynamic = js("({})")
            digital.requests = arrayOf(request)
            val options: dynamic = js("({})")
            options.digital = digital
            window.navigator.asDynamic().credentials.create(options).unsafeCast<Promise<dynamic>>().await()
            onResult(null)
        } catch (e: Throwable) {
            onResult(e.message ?: "Digital Credentials API request failed.")
        }
    }
}

private fun buildAuthCodeOfferJson(issuerUrl: String, configurationId: String): String =
    buildJsonObject {
        put("credential_issuer", issuerUrl)
        putJsonArray("credential_configuration_ids") {
            add(configurationId)
        }
        putJsonObject("grants") {
            putJsonObject("authorization_code") {}
        }
    }.toString()

/**
 * Top-level component for `/issuer` and `/issuer?config_id=<id>`.
 */
val IssuerComponent: FC<Props> = FC {
    var issuerInfo by useState<IssuerInfoDto?>(null)
    var identities by useState<List<IdentitySummaryDto>>(emptyList())
    var loading by useState(true)
    var loadError by useState<String?>(null)
    var walletsExpanded by useState(true)
    var selectedConfigId by useState<String?>(readConfigIdFromQuery())
    var activeFlowTab by useState("auth_code") // "auth_code" or "preauth"
    var copyBanner by useState<String?>(null)

    // Offer scheme state
    var schemeChoice by useState("openid-credential-offer")
    var customScheme by useState("")
    var showRawOfferJson by useState(false)
    var dcApiNotice by useState<String?>(null)

    // Pre-authorized flow state
    var selectedIdentityId by useState<String?>(null)
    var selectedInstanceId by useState<String?>(null)
    var initialDraft by useState<CredentialClaimsDraft?>(null)
    var currentDraft by useState<CredentialClaimsDraft?>(null)
    var draftLoading by useState(false)
    var txKind by useState("none")
    var txPrompt by useState("Transaction Code")
    var generatingOffer by useState(false)
    var offerError by useState<String?>(null)
    var generatedOffer by useState<PreauthorizedOfferResponseDto?>(null)

    fun selectCredential(configId: String?) {
        selectedConfigId = configId
        selectedInstanceId = null
        initialDraft = null
        currentDraft = null
        generatedOffer = null
        offerError = null
        dcApiNotice = null
        showRawOfferJson = false
        val target = if (configId != null) {
            "/issuer?config_id=${encodeUriComponent(configId)}"
        } else {
            "/issuer"
        }
        if (window.location.pathname + window.location.search != target) {
            window.history.pushState(null, "", target)
        }
        window.scrollTo(0.0, 0.0)
    }

    fun flashCopied(label: String) {
        copyBanner = label
        window.setTimeout({ copyBanner = null }, 2000)
    }

    useEffect(Unit) {
        mainScope.launch {
            try {
                loading = true
                loadError = null
                val info = IssuerApiClient.getIssuerInfo()
                val ids = IssuerApiClient.getIdentities()
                issuerInfo = info
                identities = ids
                if (selectedIdentityId == null) {
                    selectedIdentityId = ids.firstOrNull()?.id
                }
            } catch (e: Throwable) {
                loadError = e.message ?: "Failed to load issuer details."
            } finally {
                loading = false
            }
        }
    }

    val activeConfig = issuerInfo?.credentials?.firstOrNull { it.configurationId == selectedConfigId }
    val activeIdentity = identities.firstOrNull { it.id == selectedIdentityId } ?: identities.firstOrNull()
    val instancesForScope = if (activeConfig != null && activeIdentity != null) {
        activeIdentity.instancesByScope[activeConfig.scope].orEmpty()
    } else emptyList()

    useEffect(selectedConfigId, activeIdentity?.id, selectedInstanceId, activeFlowTab) {
        val cfg = activeConfig
        val id = activeIdentity
        if (cfg != null && id != null && activeFlowTab == "preauth") {
            val validInstance = instancesForScope.firstOrNull { it.instanceId == selectedInstanceId }?.instanceId
                ?: instancesForScope.firstOrNull()?.instanceId
            if (validInstance != selectedInstanceId && instancesForScope.isNotEmpty()) {
                selectedInstanceId = validInstance
                return@useEffect
            }
            draftLoading = true
            offerError = null
            mainScope.launch {
                try {
                    val d = IssuerApiClient.getDraft(cfg.configurationId, id.id, validInstance)
                    initialDraft = d
                    currentDraft = d
                } catch (e: Throwable) {
                    offerError = e.message ?: "Failed to load credential draft."
                } finally {
                    draftLoading = false
                }
            }
        }
    }

    val effectiveScheme = if (schemeChoice == "custom") {
        customScheme.trim().removeSuffix("://").ifBlank { "openid-credential-offer" }
    } else schemeChoice

    if (loading) {
        div {
            css { padding = 40.px; textAlign = TextAlign.center; color = Color("#94a3b8") }
            +"Loading OpenID4VCI Test Issuer…"
        }
        return@FC
    }

    if (loadError != null || issuerInfo == null) {
        div {
            css {
                background = Color("rgba(220, 38, 38, 0.14)")
                border = Border(1.px, LineStyle.solid, Color("#dc2626"))
                borderRadius = 12.px
                padding = 20.px
                color = Color("#fca5a5")
            }
            +(loadError ?: "Issuer metadata unavailable.")
        }
        return@FC
    }

    val info = issuerInfo!!

    div {
        css {
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 20.px
        }

        if (copyBanner != null) {
            div {
                css {
                    position = web.cssom.Position.fixed
                    bottom = 20.px
                    right = 20.px
                    zIndex = web.cssom.integer(1100)
                    background = Color("#065f46")
                    color = Color("#d1fae5")
                    border = Border(1.px, LineStyle.solid, Color("#10b981"))
                    borderRadius = 8.px
                    padding = Padding(10.px, 16.px)
                    fontSize = 13.px
                    fontWeight = FontWeight.bold
                }
                +"✓ $copyBanner"
            }
        }

        if (activeConfig == null) {
            // ==================== CATALOG VIEW ====================
            // 1. Issuer Quick-Reference Card
            div {
                css {
                    background = Color("#1e293b")
                    border = Border(1.px, LineStyle.solid, Color("#334155"))
                    borderRadius = 12.px
                    padding = 20.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 12.px
                }
                h2 {
                    css { margin = 0.px; fontSize = 22.px; color = Color("#f1f5f9") }
                    +"OpenID4VCI Test Issuer"
                }
                div {
                    css {
                        display = Display.flex
                        flexWrap = FlexWrap.wrap
                        alignItems = AlignItems.center
                        gap = 8.px
                    }
                    div {
                        css {
                            display = Display.flex
                            alignItems = AlignItems.center
                            background = Color("#0f172a")
                            border = Border(1.px, LineStyle.solid, Color("#334155"))
                            borderRadius = 8.px
                            overflow = Overflow.hidden
                        }
                        code {
                            css {
                                fontFamily = FontFamily.monospace
                                fontSize = 13.px
                                color = Color("#93c5fd")
                                padding = Padding(8.px, 12.px)
                                whiteSpace = WhiteSpace.nowrap
                            }
                            +info.issuerUrl
                        }
                        button {
                            css {
                                background = Color("#2563eb")
                                color = Color("#ffffff")
                                border = None.none
                                padding = Padding(8.px, 14.px)
                                fontSize = 13.px
                                fontWeight = FontWeight.bold
                                cursor = Cursor.pointer
                            }
                            onClick = { copyToClipboard(info.issuerUrl) { flashCopied("Issuer URL copied") } }
                            +"Copy"
                        }
                    }
                    a {
                        href = toLocalIssuerPath(info.credentialIssuerMetadataUrl)
                        target = "_blank".unsafeCast<web.window.WindowTarget>()
                        css { pillLinkStyle() }
                        +"OpenID4VCI Metadata"
                    }
                    a {
                        href = toLocalIssuerPath(info.oauthAuthorizationServerMetadataUrl)
                        target = "_blank".unsafeCast<web.window.WindowTarget>()
                        css { pillLinkStyle() }
                        +"OAuth AS Metadata"
                    }
                    a {
                        href = toLocalIssuerPath(info.iacaPemUrl)
                        css { pillLinkStyle() }
                        +"Download IACA (PEM)"
                    }
                    a {
                        href = toLocalIssuerPath(info.iacaDerUrl)
                        css { pillLinkStyle() }
                        +"Download IACA (DER)"
                    }
                    button {
                        css { pillLinkStyle() }
                        onClick = { openExternalVerifierTool(buildX509InspectorPath(info.iaca.certPem)) }
                        +"Inspect Cert"
                    }
                }
            }

            // 2. Registered Wallets Panel (read-only public view + GitHub Issue onboarding)
            div {
                css {
                    background = Color("#1e293b")
                    border = Border(1.px, LineStyle.solid, Color("#334155"))
                    borderRadius = 12.px
                    padding = 20.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 12.px
                }
                div {
                    css {
                        display = Display.flex
                        justifyContent = JustifyContent.spaceBetween
                        alignItems = AlignItems.center
                        flexWrap = FlexWrap.wrap
                        gap = 10.px
                    }
                    button {
                        css {
                            background = Color("transparent")
                            border = None.none
                            color = Color("#f1f5f9")
                            fontSize = 16.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                            padding = 0.px
                        }
                        onClick = { walletsExpanded = !walletsExpanded }
                        +(if (walletsExpanded) "▾ Registered Wallets (${info.wallets.size})" else "▸ Registered Wallets (${info.wallets.size})")
                    }
                    div {
                        css {
                            background = Color("rgba(37, 99, 235, 0.14)")
                            border = Border(1.px, LineStyle.solid, Color("#2563eb"))
                            borderRadius = 8.px
                            padding = Padding(6.px, 12.px)
                            fontSize = 12.px
                            color = Color("#bfdbfe")
                        }
                        +"Want to test your wallet? "
                        a {
                            href = info.walletOnboardingIssueUrl
                            target = "_blank".unsafeCast<web.window.WindowTarget>()
                            rel = "noopener noreferrer"
                            css {
                                color = Color("#93c5fd")
                                fontWeight = FontWeight.bold
                                textDecoration = TextDecoration.underline
                            }
                            +"File an issue on GitHub"
                        }
                        +" with your wallet name and wallet/key attestation certificates."
                    }
                }
                if (walletsExpanded) {
                    if (info.wallets.isEmpty()) {
                        p {
                            css { margin = 0.px; fontSize = 13.px; color = Color("#94a3b8") }
                            +"No wallets are currently registered. An administrator can add trusted wallets at "
                            a {
                                href = "/admin"
                                css { color = Color("#60a5fa"); textDecoration = TextDecoration.underline }
                                +"/admin"
                            }
                            +"."
                        }
                    } else {
                        div {
                            css { overflowX = "auto".unsafeCast<Overflow>() }
                            table {
                                css {
                                    width = 100.pct
                                    borderCollapse = web.cssom.BorderCollapse.collapse
                                    fontSize = 13.px
                                }
                                thead {
                                    tr {
                                        th { css { tableHeaderStyle() }; +"Wallet Name" }
                                        th { css { tableHeaderStyle() }; +"Wallet Attestation Cert" }
                                        th { css { tableHeaderStyle() }; +"Key Attestation Cert" }
                                    }
                                }
                                tbody {
                                    info.wallets.forEach { wallet ->
                                        tr {
                                            key = wallet.name
                                            td {
                                                css { tableCellStyle(); fontWeight = FontWeight.bold; color = Color("#f1f5f9") }
                                                +wallet.name
                                            }
                                            td {
                                                css { tableCellStyle() }
                                                renderCertCell(wallet.walletAttestationCert)
                                            }
                                            td {
                                                css { tableCellStyle() }
                                                renderCertCell(wallet.keyAttestationCert)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 3. Credential Catalog Grid (all 10 configs)
            div {
                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 12.px }
                h3 {
                    css { margin = 0.px; fontSize = 18.px; color = Color("#f1f5f9") }
                    +"Available Credentials — ${info.credentials.size} Configurations"
                }
                div {
                    css {
                        display = Display.grid
                        gridTemplateColumns = "repeat(auto-fill, minmax(300px, 1fr))".unsafeCast<GridTemplateColumns>()
                        gap = 14.px
                    }
                    info.credentials.forEach { cfg ->
                        val isMdoc = cfg.format == "mso_mdoc"
                        div {
                            key = cfg.configurationId
                            css {
                                background = Color("#1e293b")
                                border = Border(1.px, LineStyle.solid, Color("#334155"))
                                borderRadius = 12.px
                                padding = 16.px
                                display = Display.flex
                                gap = 12.px
                                cursor = Cursor.pointer
                                transition = "border-color 0.15s".unsafeCast<web.cssom.Transition>()
                                hover { borderColor = Color("#3b82f6") }
                            }
                            onClick = { selectCredential(cfg.configurationId) }
                            img {
                                src = toLocalIssuerPath(cfg.logoUrl)
                                alt = cfg.name
                                css {
                                    width = 76.px
                                    height = 50.px
                                    objectFit = ObjectFit.cover
                                    borderRadius = 6.px
                                    flexShrink = number(0.0)
                                    border = Border(1.px, LineStyle.solid, Color("#475569"))
                                }
                            }
                            div {
                                css {
                                    display = Display.flex
                                    flexDirection = FlexDirection.column
                                    gap = 6.px
                                    minWidth = 0.px
                                }
                                span {
                                    css { fontSize = 16.px; fontWeight = FontWeight.bold; color = Color("#f1f5f9") }
                                    +cfg.name
                                }
                                div {
                                    css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 5.px }
                                    badgePill(
                                        if (isMdoc) "ISO mdoc" else "SD-JWT VC",
                                        if (isMdoc) "#1e3a8a" else "#4c1d95",
                                        if (isMdoc) "#93c5fd" else "#ddd6fe",
                                    )
                                    if (cfg.keyless) {
                                        badgePill("Keyless", "#334155", "#cbd5e1")
                                    } else if (cfg.requireKeyAttestation) {
                                        badgePill("Key Attestation", "#78350f", "#fcd34d")
                                    } else {
                                        badgePill("JWT Proof", "#064e3b", "#34d399")
                                    }
                                    if (cfg.acceptAndroidKeyAttestation) {
                                        badgePill("Android Keystore", "#064e3b", "#6ee7b7")
                                    }
                                }
                                code {
                                    css {
                                        fontFamily = FontFamily.monospace
                                        fontSize = 11.px
                                        color = Color("#93c5fd")
                                        wordBreak = WordBreak.breakAll
                                    }
                                    +"${cfg.configurationId} · ${cfg.docTypeOrVct}"
                                }
                            }
                        }
                    }
                }
            }
        } else {
            // ==================== CREDENTIAL ISSUANCE VIEW ====================
            div {
                button {
                    css {
                        alignSelf = web.cssom.AlignSelf.flexStart
                        background = Color("#1e293b")
                        color = Color("#e2e8f0")
                        border = Border(1.px, LineStyle.solid, Color("#334155"))
                        borderRadius = 8.px
                        padding = Padding(8.px, 14.px)
                        fontSize = 13.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                    }
                    onClick = { selectCredential(null) }
                    +"← All Credentials"
                }
            }

            // Credential Header Card
            div {
                css {
                    background = Color("#1e293b")
                    border = Border(1.px, LineStyle.solid, Color("#334155"))
                    borderRadius = 12.px
                    padding = 20.px
                    display = Display.flex
                    flexWrap = FlexWrap.wrap
                    justifyContent = JustifyContent.spaceBetween
                    alignItems = AlignItems.center
                    gap = 16.px
                }
                div {
                    css { display = Display.flex; alignItems = AlignItems.center; gap = 14.px; minWidth = 0.px }
                    img {
                        src = toLocalIssuerPath(activeConfig.logoUrl)
                        alt = activeConfig.name
                        css {
                            width = 90.px
                            height = 58.px
                            objectFit = ObjectFit.cover
                            borderRadius = 8.px
                            border = Border(1.px, LineStyle.solid, Color("#475569"))
                        }
                    }
                    div {
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px; minWidth = 0.px }
                        div {
                            css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                            h2 { css { margin = 0.px; fontSize = 20.px; color = Color("#f1f5f9") }; +activeConfig.name }
                            val isMdoc = activeConfig.format == "mso_mdoc"
                            badgePill(
                                if (isMdoc) "ISO mdoc" else "SD-JWT VC",
                                if (isMdoc) "#1e3a8a" else "#4c1d95",
                                if (isMdoc) "#93c5fd" else "#ddd6fe",
                            )
                        }
                        code {
                            css { fontFamily = FontFamily.monospace; fontSize = 12.px; color = Color("#93c5fd"); wordBreak = WordBreak.breakAll }
                            +"${activeConfig.configurationId} · ${activeConfig.docTypeOrVct}"
                        }
                        span {
                            css { fontSize = 12.px; color = Color("#94a3b8") }
                            +if (activeConfig.keyless) {
                                "Keyless credential (no proof-of-possession required)"
                            } else {
                                "Proof types: ${activeConfig.proofTypes.joinToString(", ")} · Algs: ${activeConfig.proofSigningAlgorithms.joinToString(", ")}"
                            }
                        }
                    }
                }
                div {
                    css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
                    a {
                        href = "/issuer/signing_certificate?credential_id=${encodeUriComponent(activeConfig.configurationId)}"
                        css { pillLinkStyle() }
                        +"Download Signing Cert (PEM)"
                    }
                    button {
                        css { pillLinkStyle() }
                        onClick = { openExternalVerifierTool(buildX509InspectorPath(info.ds.certPem)) }
                        +"Inspect DS Cert"
                    }
                }
            }

            // Flow Tabs
            div {
                css {
                    display = Display.flex
                    borderBottom = Border(1.px, LineStyle.solid, Color("#334155"))
                    gap = 4.px
                }
                listOf(
                    "auth_code" to "Authorization Code Flow",
                    "preauth" to "Pre-authorized Offer Flow",
                ).forEach { (tabId, label) ->
                    val isSelected = activeFlowTab == tabId
                    button {
                        key = tabId
                        css {
                            flexGrow = number(1.0)
                            background = Color("transparent")
                            border = None.none
                            borderBottom = Border(2.px, LineStyle.solid, Color(if (isSelected) "#3b82f6" else "transparent"))
                            color = Color(if (isSelected) "#f1f5f9" else "#94a3b8")
                            padding = Padding(12.px, 16.px)
                            fontSize = 14.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                        }
                        onClick = { activeFlowTab = tabId; dcApiNotice = null; showRawOfferJson = false }
                        +label
                    }
                }
            }

            if (activeFlowTab == "auth_code") {
                val offerJson = buildAuthCodeOfferJson(info.issuerUrl, activeConfig.configurationId)
                val offerUri = "$effectiveScheme://?credential_offer=${encodeUriComponent(offerJson)}"
                div {
                    css {
                        background = Color("#1e293b")
                        border = Border(1.px, LineStyle.solid, Color("#334155"))
                        borderRadius = 12.px
                        padding = 24.px
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        alignItems = AlignItems.center
                        gap = 16.px
                    }
                    p {
                        css { margin = 0.px; fontSize = 13.px; color = Color("#94a3b8"); textAlign = TextAlign.center; maxWidth = 600.px }
                        +"Scan the QR code with a wallet or launch on this device. You can select an identity and customize the provisioned data elements in the authorization sheet (/issuer/authorize)."
                    }
                    renderSchemeSelector(schemeChoice, customScheme, { schemeChoice = it }, { customScheme = it })
                    div {
                        css {
                            background = Color("#ffffff")
                            padding = 14.px
                            borderRadius = 12.px
                        }
                        QrCodeSvg {
                            content = offerUri
                            sizePx = 220
                        }
                    }
                    div {
                        css { display = Display.flex; flexWrap = FlexWrap.wrap; justifyContent = JustifyContent.center; gap = 10.px }
                        button {
                            css { primaryButtonStyle() }
                            onClick = { invokeDcApiOffer(offerJson) { dcApiNotice = it } }
                            +"Invoke W3C Digital Credentials API"
                        }
                        a {
                            href = offerUri
                            css { secondaryLinkButtonStyle() }
                            +"Open via $effectiveScheme://"
                        }
                        button {
                            css { secondaryButtonStyle() }
                            onClick = { copyToClipboard(offerUri) { flashCopied("Offer URI copied") } }
                            +"Copy Offer URI"
                        }
                    }
                    if (dcApiNotice != null) {
                        p { css { margin = 0.px; fontSize = 12.px; color = Color("#fcd34d") }; +dcApiNotice!! }
                    }
                    renderRawOfferToggle(showRawOfferJson, offerJson) { showRawOfferJson = !showRawOfferJson }
                }
            } else {
                // Pre-authorized Offer Flow (2-column desktop, stacked mobile)
                div {
                    css {
                        display = Display.grid
                        gridTemplateColumns = "minmax(0, 1.6fr) minmax(0, 1fr)".unsafeCast<GridTemplateColumns>()
                        gap = 20.px
                        alignItems = web.cssom.AlignItems.start
                        onMaxWidth(STACKED_LAYOUT_BREAKPOINT_PX) {
                            gridTemplateColumns = "1fr".unsafeCast<GridTemplateColumns>()
                        }
                    }

                    // LEFT COLUMN: Identity, Customizer, TxCode & Generate button
                    div {
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 14.px }
                        div {
                            css {
                                background = Color("#1e293b")
                                border = Border(1.px, LineStyle.solid, Color("#334155"))
                                borderRadius = 12.px
                                padding = 16.px
                                display = Display.flex
                                flexDirection = FlexDirection.column
                                gap = 10.px
                            }
                            label {
                                css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color("#cbd5e1") }
                                +"Identity"
                            }
                            div {
                                css { display = Display.flex; alignItems = AlignItems.center; gap = 10.px }
                                if (activeIdentity?.portraitUrl != null) {
                                    img {
                                        src = activeIdentity.portraitUrl
                                        alt = activeIdentity.displayName
                                        css {
                                            width = 38.px
                                            height = 38.px
                                            borderRadius = 999.px
                                            objectFit = ObjectFit.cover
                                            border = Border(1.px, LineStyle.solid, Color("#475569"))
                                        }
                                    }
                                }
                                select {
                                    value = activeIdentity?.id.orEmpty()
                                    css {
                                        flexGrow = number(1.0)
                                        background = Color("#0f172a")
                                        color = Color("#f1f5f9")
                                        border = Border(1.px, LineStyle.solid, Color("#475569"))
                                        borderRadius = 8.px
                                        padding = Padding(9.px, 12.px)
                                        fontSize = 13.px
                                    }
                                    onChange = { e ->
                                        selectedIdentityId = e.target.unsafeCast<HTMLSelectElement>().value
                                        selectedInstanceId = null
                                        generatedOffer = null
                                    }
                                    identities.forEach { person ->
                                        val ageTag = computeAgeLabel(person.birthDate)
                                        val jp2Tag = if (person.portraitMediaType.contains("jp2")) " · JPEG2000" else ""
                                        val missingTag = if (activeConfig.scope != "core" && activeConfig.scope !in person.availableScopes) {
                                            " · defaults"
                                        } else ""
                                        option {
                                            key = person.id
                                            value = person.id
                                            +"${person.displayName} (${ageTag ?: person.birthDate}$jp2Tag$missingTag)"
                                        }
                                    }
                                }
                            }
                            if (instancesForScope.size > 1) {
                                div {
                                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                                    label {
                                        css { fontSize = 12.px; color = Color("#94a3b8") }
                                        +"Record instance"
                                    }
                                    select {
                                        value = selectedInstanceId ?: instancesForScope.first().instanceId
                                        css {
                                            background = Color("#0f172a")
                                            color = Color("#f1f5f9")
                                            border = Border(1.px, LineStyle.solid, Color("#475569"))
                                            borderRadius = 8.px
                                            padding = Padding(8.px, 10.px)
                                            fontSize = 13.px
                                        }
                                        onChange = { e ->
                                            selectedInstanceId = e.target.unsafeCast<HTMLSelectElement>().value
                                            generatedOffer = null
                                        }
                                        instancesForScope.forEach { inst ->
                                            option { key = inst.instanceId; value = inst.instanceId; +inst.title }
                                        }
                                    }
                                }
                            }
                        }

                        if (draftLoading) {
                            div {
                                css { color = Color("#94a3b8"); fontSize = 13.px; padding = 8.px }
                                +"Loading credential data elements…"
                            }
                        } else {
                            DataElementCustomizerComponent {
                                draft = currentDraft
                                baselineDraft = initialDraft
                                onDraftChanged = { currentDraft = it }
                            }
                        }

                        // Tx code & scheme controls
                        div {
                            css {
                                background = Color("#1e293b")
                                border = Border(1.px, LineStyle.solid, Color("#334155"))
                                borderRadius = 12.px
                                padding = 16.px
                                display = Display.flex
                                flexWrap = FlexWrap.wrap
                                alignItems = AlignItems.flexEnd
                                gap = 12.px
                            }
                            div {
                                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                                label { css { fontSize = 12.px; color = Color("#94a3b8") }; +"Transaction Code" }
                                select {
                                    value = txKind
                                    css { controlSelectStyle() }
                                    onChange = { txKind = it.target.unsafeCast<HTMLSelectElement>().value }
                                    option { value = "none"; +"None" }
                                    option { value = "n4"; +"4 digits" }
                                    option { value = "a4"; +"4 letters/digits" }
                                    option { value = "n6"; +"6 digits" }
                                    option { value = "a6"; +"6 letters/digits" }
                                }
                            }
                            if (txKind != "none") {
                                div {
                                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px; flexGrow = number(1.0); minWidth = 140.px }
                                    label { css { fontSize = 12.px; color = Color("#94a3b8") }; +"Prompt" }
                                    input {
                                        type = "text".unsafeCast<InputType>()
                                        value = txPrompt
                                        css { controlInputStyle() }
                                        onChange = { txPrompt = it.target.unsafeCast<HTMLInputElement>().value }
                                    }
                                }
                            }
                            renderSchemeSelector(schemeChoice, customScheme, { schemeChoice = it }, { customScheme = it })
                            button {
                                disabled = generatingOffer || activeIdentity == null
                                css { primaryButtonStyle(); marginLeft = web.cssom.Auto.auto }
                                onClick = {
                                    val id = activeIdentity
                                    if (id != null) {
                                        generatingOffer = true
                                        offerError = null
                                        dcApiNotice = null
                                        mainScope.launch {
                                            try {
                                                val resp = IssuerApiClient.createPreauthorizedOffer(
                                                    PreauthorizedOfferRequestDto(
                                                        configurationId = activeConfig.configurationId,
                                                        identityId = id.id,
                                                        instanceId = selectedInstanceId,
                                                        txKind = txKind,
                                                        txPrompt = if (txKind != "none") txPrompt else null,
                                                        urlScheme = effectiveScheme,
                                                        draft = currentDraft,
                                                    )
                                                )
                                                generatedOffer = resp
                                            } catch (e: Throwable) {
                                                offerError = e.message ?: "Failed to generate offer."
                                            } finally {
                                                generatingOffer = false
                                            }
                                        }
                                    }
                                }
                                +(if (generatingOffer) "Generating…" else "Generate Pre-Authorized Offer")
                            }
                        }

                        if (offerError != null) {
                            div {
                                css {
                                    background = Color("rgba(220, 38, 38, 0.15)")
                                    border = Border(1.px, LineStyle.solid, Color("#dc2626"))
                                    borderRadius = 8.px
                                    padding = Padding(10.px, 14.px)
                                    fontSize = 13.px
                                    color = Color("#fca5a5")
                                }
                                +offerError!!
                            }
                        }
                    }

                    // RIGHT COLUMN: Generated Offer Card
                    div {
                        css {
                            background = Color("#1e293b")
                            border = Border(1.px, LineStyle.solid, Color("#334155"))
                            borderRadius = 12.px
                            padding = 20.px
                            display = Display.flex
                            flexDirection = FlexDirection.column
                            alignItems = AlignItems.center
                            gap = 14.px
                        }
                        val offer = generatedOffer
                        if (offer == null) {
                            p {
                                css { margin = 0.px; fontSize = 13.px; color = Color("#94a3b8"); textAlign = TextAlign.center; padding = Padding(32.px, 12.px) }
                                +"Pick an identity, optionally customize the data elements, and click \"Generate Pre-Authorized Offer\" to create a single-use QR code and PIN."
                            }
                        } else {
                            div {
                                css {
                                    width = 100.pct
                                    display = Display.flex
                                    justifyContent = JustifyContent.spaceBetween
                                    alignItems = AlignItems.center
                                    gap = 8.px
                                    flexWrap = FlexWrap.wrap
                                }
                                h3 { css { margin = 0.px; fontSize = 17.px; color = Color("#f1f5f9") }; +"Pre-Authorized Offer Ready" }
                                badgePill("Expires ${formatEpochDateTime(offer.expiresAtEpochSeconds)}", "#064e3b", "#34d399")
                            }
                            if (offer.txCode != null) {
                                div {
                                    css {
                                        width = 100.pct
                                        background = Color("#0f172a")
                                        border = Border(1.px, LineStyle.solid, Color("#334155"))
                                        borderRadius = 10.px
                                        padding = Padding(12.px, 16.px)
                                        display = Display.flex
                                        justifyContent = JustifyContent.spaceBetween
                                        alignItems = AlignItems.center
                                        boxSizing = web.cssom.BoxSizing.borderBox
                                    }
                                    div {
                                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 2.px }
                                        span {
                                            css { fontSize = 10.px; fontWeight = FontWeight.bold; color = Color("#94a3b8"); letterSpacing = 0.08.em }
                                            +(offer.txPrompt ?: "TRANSACTION CODE (PIN)").uppercase()
                                        }
                                        code {
                                            css {
                                                fontFamily = FontFamily.monospace
                                                fontSize = 26.px
                                                fontWeight = FontWeight.bold
                                                color = Color("#f8fafc")
                                                letterSpacing = 0.25.em
                                            }
                                            +offer.txCode
                                        }
                                    }
                                    button {
                                        css { secondaryButtonStyle() }
                                        onClick = { copyToClipboard(offer.txCode) { flashCopied("PIN copied") } }
                                        +"Copy"
                                    }
                                }
                            }
                            div {
                                css { background = Color("#ffffff"); padding = 12.px; borderRadius = 12.px }
                                QrCodeSvg {
                                    content = offer.offerUri
                                    sizePx = 220
                                }
                            }
                            div {
                                css { width = 100.pct; display = Display.flex; flexDirection = FlexDirection.column; gap = 8.px }
                                button {
                                    css { primaryButtonStyle(); width = 100.pct }
                                    onClick = { invokeDcApiOffer(offer.offerJson) { dcApiNotice = it } }
                                    +"Invoke W3C Digital Credentials API"
                                }
                                a {
                                    href = offer.offerUri
                                    css { secondaryLinkButtonStyle(); width = 100.pct; textAlign = TextAlign.center; boxSizing = web.cssom.BoxSizing.borderBox }
                                    +"Open via $effectiveScheme://"
                                }
                                button {
                                    css { secondaryButtonStyle(); width = 100.pct }
                                    onClick = { copyToClipboard(offer.offerUri) { flashCopied("Offer URI copied") } }
                                    +"Copy Offer URI"
                                }
                            }
                            if (dcApiNotice != null) {
                                p { css { margin = 0.px; fontSize = 12.px; color = Color("#fcd34d"); textAlign = TextAlign.center }; +dcApiNotice!! }
                            }
                            renderRawOfferToggle(showRawOfferJson, offer.offerJson) { showRawOfferJson = !showRawOfferJson }
                        }
                    }
                }
            }
        }
    }
}

private fun react.ChildrenBuilder.renderCertCell(cert: WalletCertSummaryDto) {
    div {
        css { display = Display.flex; flexWrap = FlexWrap.wrap; alignItems = AlignItems.center; gap = 6.px }
        span { css { color = Color("#cbd5e1") }; +"CN=${cert.subjectCommonName} · Exp ${formatEpochDate(cert.notAfterEpochSeconds)}" }
        button {
            css {
                background = Color("transparent")
                border = None.none
                color = Color("#60a5fa")
                fontSize = 12.px
                fontWeight = FontWeight.bold
                cursor = Cursor.pointer
                padding = 0.px
                hover { textDecoration = TextDecoration.underline }
            }
            onClick = { openExternalVerifierTool(buildX509InspectorPath(cert.certPem)) }
            +"Inspect"
        }
    }
}

private fun react.ChildrenBuilder.renderSchemeSelector(
    schemeChoice: String,
    customScheme: String,
    onSchemeChange: (String) -> Unit,
    onCustomChange: (String) -> Unit,
) {
    div {
        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
        label { css { fontSize = 12.px; color = Color("#94a3b8") }; +"URI Scheme" }
        div {
            css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
            select {
                value = schemeChoice
                css { controlSelectStyle() }
                onChange = { onSchemeChange(it.target.unsafeCast<HTMLSelectElement>().value) }
                option { value = "openid-credential-offer"; +"openid-credential-offer://" }
                option { value = "haip-vci"; +"haip-vci://" }
                option { value = "custom"; +"Custom…" }
            }
            if (schemeChoice == "custom") {
                input {
                    type = "text".unsafeCast<InputType>()
                    value = customScheme
                    placeholder = "mywallet"
                    css { controlInputStyle(); width = 120.px }
                    onChange = { onCustomChange(it.target.unsafeCast<HTMLInputElement>().value) }
                }
            }
        }
    }
}

private fun react.ChildrenBuilder.renderRawOfferToggle(
    expanded: Boolean,
    offerJson: String,
    onToggle: () -> Unit,
) {
    div {
        css {
            width = 100.pct
            background = Color("#0f172a")
            border = Border(1.px, LineStyle.solid, Color("#334155"))
            borderRadius = 8.px
            padding = Padding(8.px, 12.px)
            boxSizing = web.cssom.BoxSizing.borderBox
        }
        button {
            css {
                width = 100.pct
                background = Color("transparent")
                border = None.none
                color = Color("#cbd5e1")
                fontSize = 12.px
                fontWeight = FontWeight.bold
                textAlign = TextAlign.left
                cursor = Cursor.pointer
                padding = 0.px
            }
            onClick = { onToggle() }
            +(if (expanded) "▾ Raw credential_offer JSON" else "▸ Raw credential_offer JSON")
        }
        if (expanded) {
            pre {
                css {
                    margin = web.cssom.Margin(8.px, 0.px, 0.px, 0.px)
                    fontFamily = FontFamily.monospace
                    fontSize = 11.px
                    color = Color("#93c5fd")
                    overflowX = "auto".unsafeCast<Overflow>()
                    whiteSpace = WhiteSpace.preWrap
                    wordBreak = WordBreak.breakAll
                }
                +prettyPrintJson(offerJson)
            }
        }
    }
}

private val prettyJson = Json { prettyPrint = true }
private fun prettyPrintJson(raw: String): String = try {
    prettyJson.encodeToString(kotlinx.serialization.json.JsonElement.serializer(), Json.parseToJsonElement(raw))
} catch (_: Throwable) {
    raw
}

private fun react.ChildrenBuilder.badgePill(text: String, bg: String, fg: String) {
    span {
        css {
            fontSize = 11.px
            fontWeight = FontWeight.bold
            padding = Padding(2.px, 8.px)
            borderRadius = 999.px
            background = Color(bg)
            color = Color(fg)
        }
        +text
    }
}

private fun PropertiesBuilder.pillLinkStyle() {
    background = Color("#0f172a")
    color = Color("#e2e8f0")
    border = Border(1.px, LineStyle.solid, Color("#475569"))
    borderRadius = 8.px
    padding = Padding(8.px, 12.px)
    fontSize = 12.px
    fontWeight = FontWeight.bold
    textDecoration = None.none
    cursor = Cursor.pointer
    hover { borderColor = Color("#3b82f6") }
}

private fun PropertiesBuilder.primaryButtonStyle() {
    background = Color("#2563eb")
    color = Color("#ffffff")
    border = None.none
    borderRadius = 8.px
    padding = Padding(10.px, 16.px)
    fontSize = 13.px
    fontWeight = FontWeight.bold
    cursor = Cursor.pointer
    hover { background = Color("#1d4ed8") }
}

private fun PropertiesBuilder.secondaryButtonStyle() {
    background = Color("#0f172a")
    color = Color("#e2e8f0")
    border = Border(1.px, LineStyle.solid, Color("#475569"))
    borderRadius = 8.px
    padding = Padding(9.px, 14.px)
    fontSize = 13.px
    fontWeight = FontWeight.bold
    cursor = Cursor.pointer
    hover { borderColor = Color("#3b82f6") }
}

private fun PropertiesBuilder.secondaryLinkButtonStyle() {
    secondaryButtonStyle()
    textDecoration = None.none
    display = Display.inlineBlock
}

private fun PropertiesBuilder.controlSelectStyle() {
    background = Color("#0f172a")
    color = Color("#f1f5f9")
    border = Border(1.px, LineStyle.solid, Color("#475569"))
    borderRadius = 8.px
    padding = Padding(9.px, 10.px)
    fontSize = 13.px
}

private fun PropertiesBuilder.controlInputStyle() {
    background = Color("#0f172a")
    color = Color("#f1f5f9")
    border = Border(1.px, LineStyle.solid, Color("#475569"))
    borderRadius = 8.px
    padding = Padding(9.px, 10.px)
    fontSize = 13.px
}

private fun PropertiesBuilder.tableHeaderStyle() {
    textAlign = TextAlign.left
    padding = Padding(8.px, 10.px)
    fontSize = 11.px
    fontWeight = FontWeight.bold
    color = Color("#94a3b8")
    borderBottom = Border(1.px, LineStyle.solid, Color("#334155"))
}

private fun PropertiesBuilder.tableCellStyle() {
    padding = Padding(10.px, 10.px)
    borderBottom = Border(1.px, LineStyle.solid, Color("#1e293b"))
    color = Color("#cbd5e1")
    onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
        fontSize = 12.px
    }
}

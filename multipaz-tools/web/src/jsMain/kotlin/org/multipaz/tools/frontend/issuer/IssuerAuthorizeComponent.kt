@file:OptIn(kotlin.time.ExperimentalTime::class, kotlin.js.ExperimentalWasmJsInterop::class)

package org.multipaz.tools.frontend.issuer

import emotion.react.css
import kotlinx.browser.window
import kotlinx.coroutines.launch
import kotlinx.datetime.LocalDate
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toLocalDateTime
import kotlinx.datetime.yearsUntil
import org.multipaz.tools.frontend.mainScope
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h1
import react.dom.html.ReactHTML.img
import react.dom.html.ReactHTML.label
import react.dom.html.ReactHTML.option
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.select
import react.dom.html.ReactHTML.span
import react.useEffect
import react.useState
import web.cssom.AlignItems
import web.cssom.Border
import web.cssom.BoxShadow
import web.cssom.Color
import web.cssom.Cursor
import web.cssom.Display
import web.cssom.FlexDirection
import web.cssom.FlexWrap
import web.cssom.FontWeight
import web.cssom.JustifyContent
import web.cssom.LineStyle
import web.cssom.None
import web.cssom.ObjectFit
import web.cssom.Padding
import web.cssom.Position
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import web.cssom.vh
import web.html.HTMLSelectElement
import web.url.URL
import kotlin.time.Clock

private fun computeAuthorizeAgeLabel(birthDateIso: String): String? = try {
    val dob = LocalDate.parse(birthDateIso)
    val today = Clock.System.now().toLocalDateTime(TimeZone.UTC).date
    "Age ${dob.yearsUntil(today)}"
} catch (_: IllegalArgumentException) {
    null
}

/**
 * Standalone mobile-first authorization sheet for `/issuer/authorize` (Authorization Code Flow).
 *
 * Rendered without the main `tools.multipaz.org` header, navigation dropdowns, or footer so it
 * feels native inside `ASWebAuthenticationSession` and Chrome Custom Tabs.
 */
val IssuerAuthorizeComponent: FC<Props> = FC {
    val requestUri = URL(window.location.href).searchParams.get("request_uri").orEmpty()

    var session by useState<AuthorizeSessionInfoDto?>(null)
    var identities by useState<List<IdentitySummaryDto>>(emptyList())
    var selectedIdentityId by useState<String?>(null)
    var selectedInstanceId by useState<String?>(null)
    var initialDraft by useState<CredentialClaimsDraft?>(null)
    var currentDraft by useState<CredentialClaimsDraft?>(null)
    var loading by useState(true)
    var submitting by useState(false)
    var errorMsg by useState<String?>(null)

    useEffect(requestUri) {
        if (requestUri.isBlank()) {
            errorMsg = "Missing request_uri parameter."
            loading = false
            return@useEffect
        }
        mainScope.launch {
            try {
                loading = true
                errorMsg = null
                val s = IssuerApiClient.getAuthorizeSession(requestUri)
                val ids = IssuerApiClient.getIdentities()
                session = s
                identities = ids
                selectedIdentityId = ids.firstOrNull()?.id
            } catch (e: Throwable) {
                errorMsg = e.message ?: "Authorization session not found or expired."
            } finally {
                loading = false
            }
        }
    }

    val activeSession = session
    val activeIdentity = identities.firstOrNull { it.id == selectedIdentityId } ?: identities.firstOrNull()
    val instancesForScope = if (activeSession != null && activeIdentity != null) {
        activeIdentity.instancesByScope[activeSession.scope].orEmpty()
    } else emptyList()

    useEffect(activeSession?.configurationId, activeIdentity?.id, selectedInstanceId) {
        val s = activeSession ?: return@useEffect
        val id = activeIdentity ?: return@useEffect
        val validInstance = instancesForScope.firstOrNull { it.instanceId == selectedInstanceId }?.instanceId
            ?: instancesForScope.firstOrNull()?.instanceId
        if (validInstance != selectedInstanceId && instancesForScope.isNotEmpty()) {
            selectedInstanceId = validInstance
            return@useEffect
        }
        mainScope.launch {
            try {
                val d = IssuerApiClient.getDraft(s.configurationId, id.id, validInstance)
                initialDraft = d
                currentDraft = d
            } catch (e: Throwable) {
                errorMsg = e.message ?: "Failed to load credential data elements."
            }
        }
    }

    fun submitDecision(approved: Boolean) {
        val s = activeSession ?: return
        if (approved && activeIdentity == null) return
        submitting = true
        errorMsg = null
        mainScope.launch {
            try {
                val resp = IssuerApiClient.submitAuthorizeDecision(
                    AuthorizeDecisionRequestDto(
                        requestUri = s.requestUri,
                        approved = approved,
                        identityId = if (approved) activeIdentity?.id else null,
                        instanceId = if (approved) selectedInstanceId else null,
                        draft = if (approved) currentDraft else null,
                    )
                )
                window.location.assign(resp.redirectUrl)
            } catch (e: Throwable) {
                errorMsg = e.message ?: "Failed to complete authorization."
                submitting = false
            }
        }
    }

    div {
        css {
            minHeight = 100.vh
            background = Color("#0f172a")
            color = Color("#f1f5f9")
            display = Display.flex
            flexDirection = FlexDirection.column
            alignItems = AlignItems.center
            padding = Padding(20.px, 14.px, 120.px, 14.px)
        }

        div {
            css {
                width = 100.pct
                maxWidth = 540.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 14.px
            }

            div {
                h1 {
                    css { margin = 0.px; fontSize = 22.px; fontWeight = FontWeight.bold; color = Color("#f1f5f9") }
                    +"Multipaz Tools Issuer"
                }
                p {
                    css { margin = web.cssom.Margin(2.px, 0.px, 0.px, 0.px); fontSize = 13.px; color = Color("#94a3b8") }
                    +"Authorize Credential Issuance"
                }
            }

            if (loading) {
                div {
                    css { color = Color("#94a3b8"); padding = 20.px }
                    +"Loading authorization request…"
                }
            } else if (errorMsg != null && activeSession == null) {
                div {
                    css {
                        background = Color("rgba(220, 38, 38, 0.15)")
                        border = Border(1.px, LineStyle.solid, Color("#dc2626"))
                        borderRadius = 12.px
                        padding = 16.px
                        color = Color("#fca5a5")
                        fontSize = 14.px
                    }
                    +errorMsg!!
                }
            } else if (activeSession != null) {
                // Request summary card
                div {
                    css {
                        background = Color("#1e293b")
                        border = Border(1.px, LineStyle.solid, Color("#334155"))
                        borderRadius = 12.px
                        padding = 14.px
                        display = Display.flex
                        justifyContent = JustifyContent.spaceBetween
                        alignItems = AlignItems.center
                        flexWrap = FlexWrap.wrap
                        gap = 8.px
                    }
                    div {
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 2.px }
                        span {
                            css { fontSize = 15.px; fontWeight = FontWeight.bold; color = Color("#f1f5f9") }
                            +"${activeSession.credentialName} (${activeSession.configurationId})"
                        }
                        span {
                            css { fontSize = 12.px; color = Color("#94a3b8") }
                            +"Redirecting to: ${activeSession.redirectHost}"
                        }
                    }
                    if (activeSession.walletName.isNotBlank()) {
                        span {
                            css {
                                fontSize = 11.px
                                fontWeight = FontWeight.bold
                                padding = Padding(3.px, 9.px)
                                borderRadius = 999.px
                                background = Color("#064e3b")
                                color = Color("#34d399")
                                border = Border(1.px, LineStyle.solid, Color("#059669"))
                            }
                            +"Wallet: ${activeSession.walletName}"
                        }
                    }
                }

                // Identity picker
                div {
                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                    label {
                        css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color("#cbd5e1") }
                        +"Select Identity"
                    }
                    div {
                        css { display = Display.flex; alignItems = AlignItems.center; gap = 10.px }
                        if (activeIdentity?.portraitUrl != null) {
                            img {
                                src = activeIdentity.portraitUrl
                                alt = activeIdentity.displayName
                                css {
                                    width = 40.px
                                    height = 40.px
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
                                background = Color("#1e293b")
                                color = Color("#f1f5f9")
                                border = Border(1.px, LineStyle.solid, Color("#475569"))
                                borderRadius = 10.px
                                padding = Padding(10.px, 12.px)
                                fontSize = 14.px
                            }
                            onChange = { e ->
                                selectedIdentityId = e.target.unsafeCast<HTMLSelectElement>().value
                                selectedInstanceId = null
                            }
                            identities.forEach { person ->
                                val age = computeAuthorizeAgeLabel(person.birthDate)
                                val jp2 = if (person.portraitMediaType.contains("jp2")) " · JP2" else ""
                                option {
                                    key = person.id
                                    value = person.id
                                    +"${person.displayName} (${age ?: person.birthDate}$jp2)"
                                }
                            }
                        }
                    }
                    if (instancesForScope.size > 1) {
                        select {
                            value = selectedInstanceId ?: instancesForScope.first().instanceId
                            css {
                                background = Color("#1e293b")
                                color = Color("#f1f5f9")
                                border = Border(1.px, LineStyle.solid, Color("#475569"))
                                borderRadius = 10.px
                                padding = Padding(9.px, 12.px)
                                fontSize = 13.px
                            }
                            onChange = { selectedInstanceId = it.target.unsafeCast<HTMLSelectElement>().value }
                            instancesForScope.forEach { inst ->
                                option { key = inst.instanceId; value = inst.instanceId; +inst.title }
                            }
                        }
                    }
                }

                // Shared Data Element Customizer
                DataElementCustomizerComponent {
                    draft = currentDraft
                    baselineDraft = initialDraft
                    onDraftChanged = { currentDraft = it }
                    compact = true
                }

                if (errorMsg != null) {
                    div {
                        css {
                            background = Color("rgba(220, 38, 38, 0.15)")
                            border = Border(1.px, LineStyle.solid, Color("#dc2626"))
                            borderRadius = 8.px
                            padding = Padding(10.px, 12.px)
                            fontSize = 13.px
                            color = Color("#fca5a5")
                        }
                        +errorMsg!!
                    }
                }
            }
        }

        // Sticky bottom action bar
        if (activeSession != null) {
            div {
                css {
                    position = Position.fixed
                    bottom = 0.px
                    left = 0.px
                    right = 0.px
                    background = Color("#0f172a")
                    borderTop = Border(1.px, LineStyle.solid, Color("#334155"))
                    padding = Padding(12.px, 14.px)
                    display = Display.flex
                    justifyContent = JustifyContent.center
                    boxShadow = BoxShadow(0.px, (-6).px, 20.px, Color("rgba(0, 0, 0, 0.45)"))
                }
                div {
                    css {
                        width = 100.pct
                        maxWidth = 540.px
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        gap = 8.px
                    }
                    button {
                        disabled = submitting || activeIdentity == null
                        css {
                            width = 100.pct
                            padding = Padding(12.px, 16.px)
                            borderRadius = 10.px
                            border = None.none
                            background = Color(if (submitting) "#334155" else "#2563eb")
                            color = Color("#ffffff")
                            fontSize = 15.px
                            fontWeight = FontWeight.bold
                            cursor = if (submitting) Cursor.notAllowed else Cursor.pointer
                        }
                        onClick = { submitDecision(approved = true) }
                        +(if (submitting) "Authorizing…" else "Authorize & Continue")
                    }
                    button {
                        disabled = submitting
                        css {
                            width = 100.pct
                            padding = Padding(10.px, 16.px)
                            borderRadius = 10.px
                            border = Border(1.px, LineStyle.solid, Color("#475569"))
                            background = Color("transparent")
                            color = Color("#e2e8f0")
                            fontSize = 14.px
                            fontWeight = FontWeight.bold
                            cursor = if (submitting) Cursor.notAllowed else Cursor.pointer
                        }
                        onClick = { submitDecision(approved = false) }
                        +"Deny / Cancel"
                    }
                }
            }
        }
    }
}

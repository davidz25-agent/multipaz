@file:OptIn(kotlin.time.ExperimentalTime::class, kotlin.js.ExperimentalWasmJsInterop::class)

package org.multipaz.tools.frontend.admin

import csstype.PropertiesBuilder
import emotion.react.css
import js.typedarrays.Uint8Array
import kotlinx.browser.document
import kotlinx.coroutines.launch
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.issuer.CameraCaptureModal
import org.multipaz.tools.frontend.issuer.IssuerApiClient
import org.multipaz.tools.frontend.issuer.isLiveCameraCaptureAvailable
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.onMaxWidth
import org.multipaz.util.toBase64
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.img
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.label
import react.dom.html.ReactHTML.option
import react.dom.html.ReactHTML.select
import react.dom.html.ReactHTML.span
import react.useEffect
import react.useRef
import react.useState
import web.cssom.AlignItems
import web.cssom.Border
import web.cssom.BoxShadow
import web.cssom.BoxSizing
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
import web.cssom.Position
import web.cssom.integer
import web.cssom.pct
import web.cssom.px
import web.cssom.vh
import web.file.File
import web.file.FileReader
import web.html.ButtonType
import web.html.HTMLCanvasElement
import web.html.HTMLInputElement
import web.html.HTMLSelectElement
import web.html.InputType

private const val MAX_IMAGE_UPLOAD_BYTES = 2 * 1024 * 1024

external interface IdentityModalProps : Props {
    var isOpen: Boolean
    var existingIdentity: AdminIdentityDto?
    var onClose: () -> Unit
    var onSaved: (AdminIdentityDto) -> Unit
}

private fun JsonObject.str(key: String): String =
    this[key]?.jsonPrimitive?.contentOrNull.orEmpty()

private fun JsonObject.strList(key: String): String =
    (this[key] as? JsonArray)?.mapNotNull { it.jsonPrimitive.contentOrNull }?.joinToString(", ").orEmpty()

private fun isJp2Mime(mime: String): Boolean =
    mime.lowercase() in setOf("image/jp2", "image/j2k", "image/jpx", "image/jpm")

private fun detectImageMime(bytes: ByteArray, fileName: String): String? {
    if (bytes.size >= 3 && (bytes[0].toInt() and 0xFF) == 0xFF && (bytes[1].toInt() and 0xFF) == 0xD8) {
        return "image/jpeg"
    }
    if (bytes.size >= 8 && (bytes[0].toInt() and 0xFF) == 0x89 && bytes[1] == 'P'.code.toByte()) {
        return "image/png"
    }
    if (bytes.size >= 12 && bytes[0] == 'R'.code.toByte() && bytes[8] == 'W'.code.toByte()) {
        return "image/webp"
    }
    if (bytes.size >= 12 && bytes[4] == 'j'.code.toByte() && bytes[5] == 'P'.code.toByte()) {
        return "image/jp2"
    }
    if (bytes.size >= 4 && (bytes[0].toInt() and 0xFF) == 0xFF && (bytes[1].toInt() and 0xFF) == 0x4F) {
        return "image/j2k"
    }
    val lower = fileName.lowercase()
    return when {
        lower.endsWith(".jp2") -> "image/jp2"
        lower.endsWith(".j2k") -> "image/j2k"
        else -> null
    }
}

private fun generateCursiveSignatureJpeg(fullName: String): Pair<String, String> {
    val label = fullName.trim().ifEmpty { "Signature" }
    val width = 360
    val height = 130
    val canvas = document.createElement("canvas").unsafeCast<HTMLCanvasElement>()
    canvas.width = width
    canvas.height = height
    val ctx = canvas.asDynamic().getContext("2d")
    ctx.fillStyle = "#ffffff"
    ctx.fillRect(0, 0, width, height)

    ctx.fillStyle = "#16203a"
    ctx.textAlign = "center"
    ctx.textBaseline = "middle"
    ctx.save()
    ctx.translate(width / 2.0, height / 2.0)
    ctx.transform(1.0, -0.04, -0.18, 1.0, 0.0, 0.0)
    val fontSize = when {
        label.length > 24 -> 26
        label.length > 18 -> 32
        else -> 38
    }
    ctx.font = "italic ${fontSize}px 'Brush Script MT', 'Segoe Script', 'Apple Chancery', 'URW Chancery L', Georgia, cursive"
    ctx.fillText(label, 0.0, -2.0, (width - 36).toDouble())
    ctx.restore()

    val dataUrl = canvas.asDynamic().toDataURL("image/jpeg", 0.90) as String
    val commaIdx = dataUrl.indexOf(',')
    val base64 = if (commaIdx >= 0) dataUrl.substring(commaIdx + 1) else ""
    return base64 to dataUrl
}

/**
 * Modal dialog for creating or editing a custom System of Record identity at `/admin`.
 */
val IdentityModalComponent: FC<IdentityModalProps> = FC { props ->
    val editing = props.existingIdentity

    // Declare all hooks unconditionally before returning early when props.isOpen is false.
    var customId by useState(editing?.id.orEmpty())
    var givenName by useState(editing?.core?.str("given_name").orEmpty())
    var familyName by useState(editing?.core?.str("family_name").orEmpty())
    var birthDate by useState(editing?.core?.str("birth_date").orEmpty())
    var sexCode by useState(editing?.core?.get("sex")?.jsonPrimitive?.intOrNull?.toString().orEmpty())
    var birthPlace by useState(editing?.core?.str("birth_place").orEmpty())
    var nationalityInput by useState(editing?.core?.strList("nationality").orEmpty())
    var utopiaIdNumber by useState(editing?.core?.str("utopia_id_number").orEmpty())
    var portraitCaptureDate by useState(editing?.core?.str("portrait_capture_date").orEmpty())
    var givenNameUnicode by useState(editing?.core?.str("given_name_unicode").orEmpty())
    var familyNameUnicode by useState(editing?.core?.str("family_name_unicode").orEmpty())

    var addrStreet by useState((editing?.core?.get("address") as? JsonObject)?.str("street").orEmpty())
    var addrHouseNumber by useState((editing?.core?.get("address") as? JsonObject)?.str("house_number").orEmpty())
    var addrUnit by useState((editing?.core?.get("address") as? JsonObject)?.str("unit").orEmpty())
    var addrLocality by useState((editing?.core?.get("address") as? JsonObject)?.str("locality").orEmpty())
    var addrRegion by useState((editing?.core?.get("address") as? JsonObject)?.str("region").orEmpty())
    var addrPostalCode by useState((editing?.core?.get("address") as? JsonObject)?.str("postal_code").orEmpty())
    var addrCountry by useState((editing?.core?.get("address") as? JsonObject)?.str("country").orEmpty())
    var addrCountyCode by useState((editing?.core?.get("address") as? JsonObject)?.str("us_county_code").orEmpty())
    var addrFormatted by useState((editing?.core?.get("address") as? JsonObject)?.str("formatted").orEmpty())

    var portraitPreviewUrl by useState<String?>(editing?.portraitUrl)
    var portraitNewBase64 by useState<String?>(null)
    var portraitCleared by useState(false)

    var signaturePreviewUrl by useState<String?>(editing?.signatureUrl)
    var signatureNewBase64 by useState<String?>(null)
    var signatureCleared by useState(false)

    var imageError by useState<String?>(null)
    var submitError by useState<String?>(null)
    var saving by useState(false)
    var cameraOpen by useState(false)

    val portraitFileRef = useRef<HTMLInputElement>(null)
    val portraitCamRef = useRef<HTMLInputElement>(null)
    val signatureFileRef = useRef<HTMLInputElement>(null)

    useEffect(props.isOpen, editing?.id) {
        if (!props.isOpen) return@useEffect
        val core = editing?.core
        val addr = core?.get("address") as? JsonObject
        customId = editing?.id.orEmpty()
        givenName = core?.str("given_name").orEmpty()
        familyName = core?.str("family_name").orEmpty()
        birthDate = core?.str("birth_date").orEmpty()
        sexCode = core?.get("sex")?.jsonPrimitive?.intOrNull?.toString().orEmpty()
        birthPlace = core?.str("birth_place").orEmpty()
        nationalityInput = core?.strList("nationality").orEmpty()
        utopiaIdNumber = core?.str("utopia_id_number").orEmpty()
        portraitCaptureDate = core?.str("portrait_capture_date").orEmpty()
        givenNameUnicode = core?.str("given_name_unicode").orEmpty()
        familyNameUnicode = core?.str("family_name_unicode").orEmpty()
        addrStreet = addr?.str("street").orEmpty()
        addrHouseNumber = addr?.str("house_number").orEmpty()
        addrUnit = addr?.str("unit").orEmpty()
        addrLocality = addr?.str("locality").orEmpty()
        addrRegion = addr?.str("region").orEmpty()
        addrPostalCode = addr?.str("postal_code").orEmpty()
        addrCountry = addr?.str("country").orEmpty()
        addrCountyCode = addr?.str("us_county_code").orEmpty()
        addrFormatted = addr?.str("formatted").orEmpty()
        portraitPreviewUrl = editing?.portraitUrl
        portraitNewBase64 = null
        portraitCleared = false
        signaturePreviewUrl = editing?.signatureUrl
        signatureNewBase64 = null
        signatureCleared = false
        imageError = null
        submitError = null
        saving = false
        cameraOpen = false
    }

    if (!props.isOpen) return@FC

    fun handleImageUpload(file: File, isPortrait: Boolean) {
        imageError = null
        if (file.size.toDouble() > MAX_IMAGE_UPLOAD_BYTES.toDouble()) {
            imageError = "Image exceeds 2 MiB limit."
            return
        }
        val reader = FileReader()
        reader.asDynamic().onload = {
            try {
                val arrayBuffer = reader.result.unsafeCast<js.buffer.ArrayBuffer>()
                val u8 = Uint8Array(arrayBuffer)
                val bytes = ByteArray(u8.length) { idx -> u8.asDynamic()[idx] as Byte }
                val mime = detectImageMime(bytes, file.name) ?: file.type.lowercase().takeIf { it.isNotBlank() }
                if (mime == null || (!isPortrait && isJp2Mime(mime))) {
                    imageError = if (isPortrait) {
                        "Unsupported portrait format (expected JPEG, PNG, WebP, or JPEG2000 .jp2/.j2k)."
                    } else {
                        "Unsupported signature format (expected JPEG, PNG, or WebP)."
                    }
                } else {
                    val rawBase64 = ByteString(bytes).toBase64()
                    if (isPortrait && isJp2Mime(mime)) {
                        mainScope.launch {
                            try {
                                val preview = IssuerApiClient.previewImage(rawBase64)
                                portraitNewBase64 = rawBase64
                                portraitPreviewUrl = preview.previewDataUri
                                portraitCleared = false
                            } catch (e: Throwable) {
                                imageError = e.message ?: "Failed to decode JPEG2000 preview."
                            }
                        }
                    } else {
                        val dataUri = "data:$mime;base64,$rawBase64"
                        if (isPortrait) {
                            portraitNewBase64 = rawBase64
                            portraitPreviewUrl = dataUri
                            portraitCleared = false
                        } else {
                            signatureNewBase64 = rawBase64
                            signaturePreviewUrl = dataUri
                            signatureCleared = false
                        }
                    }
                }
            } catch (e: Throwable) {
                imageError = e.message ?: "Failed reading image file."
            }
        }
        reader.asDynamic().onerror = { imageError = "Failed to read image file." }
        reader.readAsArrayBuffer(file)
    }

    val canSave = !saving &&
        givenName.trim().isNotEmpty() &&
        familyName.trim().isNotEmpty() &&
        birthDate.trim().isNotEmpty()

    div {
        css {
            position = Position.fixed
            inset = 0.px
            zIndex = integer(1050)
            background = Color("rgba(2, 6, 23, 0.82)")
            display = Display.flex
            alignItems = AlignItems.center
            justifyContent = JustifyContent.center
            padding = 16.px
        }
        onClick = { if (!saving) props.onClose() }

        div {
            css {
                width = 100.pct
                maxWidth = 780.px
                maxHeight = 92.vh
                overflowY = "auto".unsafeCast<Overflow>()
                background = Color("#1e293b")
                border = Border(1.px, LineStyle.solid, Color("#475569"))
                borderRadius = 14.px
                padding = 24.px
                boxSizing = BoxSizing.borderBox
                boxShadow = BoxShadow(0.px, 24.px, 48.px, Color("rgba(0, 0, 0, 0.6)"))
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 16.px
                onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                    padding = 16.px
                }
            }
            onClick = { it.stopPropagation() }

            div {
                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; gap = 8.px }
                h3 {
                    css { margin = 0.px; fontSize = 19.px; color = Color("#f1f5f9") }
                    +(if (editing == null) "Add Identity" else "Edit Identity — ${editing.displayName}")
                }
                button {
                    type = "button".unsafeCast<ButtonType>()
                    disabled = saving
                    css {
                        background = Color("transparent")
                        border = None.none
                        color = Color("#94a3b8")
                        fontSize = 18.px
                        cursor = Cursor.pointer
                        hover { color = Color("#f1f5f9") }
                    }
                    onClick = { props.onClose() }
                    +"✕"
                }
            }

            if (imageError != null) {
                div {
                    css {
                        background = Color("rgba(220, 38, 38, 0.15)")
                        border = Border(1.px, LineStyle.solid, Color("#dc2626"))
                        borderRadius = 8.px
                        padding = Padding(8.px, 12.px)
                        fontSize = 12.px
                        color = Color("#fca5a5")
                    }
                    +imageError!!
                }
            }

            // Images Section (Portrait + Signature)
            div {
                css {
                    display = Display.grid
                    gridTemplateColumns = "repeat(auto-fit, minmax(260px, 1fr))".unsafeCast<GridTemplateColumns>()
                    gap = 12.px
                }
                // Portrait Card
                div {
                    css {
                        background = Color("#0f172a")
                        border = Border(1.px, LineStyle.solid, Color("#334155"))
                        borderRadius = 10.px
                        padding = 12.px
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        gap = 10.px
                    }
                    label { css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color("#cbd5e1") }; +"Portrait Photo" }
                    div {
                        css { display = Display.flex; alignItems = AlignItems.center; gap = 12.px; flexWrap = FlexWrap.wrap }
                        if (portraitPreviewUrl != null) {
                            img {
                                src = portraitPreviewUrl!!
                                alt = "Portrait preview"
                                css {
                                    width = 64.px
                                    height = 80.px
                                    objectFit = ObjectFit.cover
                                    borderRadius = 6.px
                                    border = Border(1.px, LineStyle.solid, Color("#475569"))
                                }
                            }
                        } else {
                            div {
                                css {
                                    width = 64.px
                                    height = 80.px
                                    borderRadius = 6.px
                                    border = Border(1.px, LineStyle.dashed, Color("#475569"))
                                    display = Display.flex
                                    alignItems = AlignItems.center
                                    justifyContent = JustifyContent.center
                                    color = Color("#64748b")
                                    fontSize = 11.px
                                }
                                +"None"
                            }
                        }
                        div {
                            css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                            input {
                                type = "file".unsafeCast<InputType>()
                                accept = "image/jpeg,image/png,image/webp,.jp2,.j2k,image/jp2,image/j2k"
                                ref = portraitFileRef
                                css { display = "none".unsafeCast<Display>() }
                                onChange = { e ->
                                    val files = e.target.unsafeCast<HTMLInputElement>().files
                                    if (files != null && files.length > 0) handleImageUpload(files[0], isPortrait = true)
                                    e.target.unsafeCast<HTMLInputElement>().value = ""
                                }
                            }
                            input {
                                type = "file".unsafeCast<InputType>()
                                accept = "image/*"
                                asDynamic().capture = "user"
                                ref = portraitCamRef
                                css { display = "none".unsafeCast<Display>() }
                                onChange = { e ->
                                    val files = e.target.unsafeCast<HTMLInputElement>().files
                                    if (files != null && files.length > 0) handleImageUpload(files[0], isPortrait = true)
                                    e.target.unsafeCast<HTMLInputElement>().value = ""
                                }
                            }
                            div {
                                css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 6.px }
                                button {
                                    type = "button".unsafeCast<ButtonType>()
                                    css { modalOutlineButtonStyle() }
                                    onClick = { portraitFileRef.current?.click() }
                                    +"Choose File"
                                }
                                button {
                                    type = "button".unsafeCast<ButtonType>()
                                    css { modalOutlineButtonStyle(); borderColor = Color("#3b82f6"); color = Color("#93c5fd") }
                                    onClick = {
                                        if (isLiveCameraCaptureAvailable()) cameraOpen = true
                                        else portraitCamRef.current?.click()
                                    }
                                    +"Take Photo"
                                }
                                if (portraitPreviewUrl != null) {
                                    button {
                                        type = "button".unsafeCast<ButtonType>()
                                        css { modalOutlineButtonStyle(); color = Color("#fca5a5") }
                                        onClick = {
                                            portraitPreviewUrl = null
                                            portraitNewBase64 = null
                                            portraitCleared = true
                                        }
                                        +"Clear"
                                    }
                                }
                            }
                            span { css { fontSize = 11.px; color = Color("#64748b") }; +"JPEG, PNG, WebP, or JPEG2000 (.jp2)" }
                        }
                    }
                }

                // Signature Card
                div {
                    css {
                        background = Color("#0f172a")
                        border = Border(1.px, LineStyle.solid, Color("#334155"))
                        borderRadius = 10.px
                        padding = 12.px
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        gap = 10.px
                    }
                    label { css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color("#cbd5e1") }; +"Signature / Usual Mark" }
                    if (signaturePreviewUrl != null) {
                        img {
                            src = signaturePreviewUrl!!
                            alt = "Signature preview"
                            css {
                                width = 100.pct
                                maxWidth = 240.px
                                height = 64.px
                                objectFit = ObjectFit.contain
                                background = Color("#ffffff")
                                borderRadius = 6.px
                                padding = 4.px
                                boxSizing = BoxSizing.borderBox
                                border = Border(1.px, LineStyle.solid, Color("#475569"))
                            }
                        }
                    } else {
                        div {
                            css {
                                width = 100.pct
                                maxWidth = 240.px
                                height = 64.px
                                borderRadius = 6.px
                                border = Border(1.px, LineStyle.dashed, Color("#475569"))
                                display = Display.flex
                                alignItems = AlignItems.center
                                justifyContent = JustifyContent.center
                                color = Color("#64748b")
                                fontSize = 11.px
                            }
                            +"No signature"
                        }
                    }
                    input {
                        type = "file".unsafeCast<InputType>()
                        accept = "image/jpeg,image/png,image/webp"
                        ref = signatureFileRef
                        css { display = "none".unsafeCast<Display>() }
                        onChange = { e ->
                            val files = e.target.unsafeCast<HTMLInputElement>().files
                            if (files != null && files.length > 0) handleImageUpload(files[0], isPortrait = false)
                            e.target.unsafeCast<HTMLInputElement>().value = ""
                        }
                    }
                    div {
                        css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 6.px }
                        button {
                            type = "button".unsafeCast<ButtonType>()
                            css { modalOutlineButtonStyle() }
                            onClick = { signatureFileRef.current?.click() }
                            +"Choose File"
                        }
                        button {
                            type = "button".unsafeCast<ButtonType>()
                            css { modalOutlineButtonStyle(); borderColor = Color("#3b82f6"); color = Color("#93c5fd") }
                            onClick = {
                                val (b64, dataUrl) = generateCursiveSignatureJpeg("$givenName $familyName")
                                if (b64.isNotEmpty()) {
                                    signatureNewBase64 = b64
                                    signaturePreviewUrl = dataUrl
                                    signatureCleared = false
                                }
                            }
                            +"Generate Cursive"
                        }
                        if (signaturePreviewUrl != null) {
                            button {
                                type = "button".unsafeCast<ButtonType>()
                                css { modalOutlineButtonStyle(); color = Color("#fca5a5") }
                                onClick = {
                                    signaturePreviewUrl = null
                                    signatureNewBase64 = null
                                    signatureCleared = true
                                }
                                +"Clear"
                            }
                        }
                    }
                }
            }

            // Core Attributes
            div {
                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 10.px }
                span { css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color("#93c5fd") }; +"Core Attributes" }
                div {
                    css {
                        display = Display.grid
                        gridTemplateColumns = "repeat(auto-fit, minmax(190px, 1fr))".unsafeCast<GridTemplateColumns>()
                        gap = 10.px
                    }
                    if (editing == null) {
                        div {
                            css { fieldGroupStyle() }
                            label { css { fieldLabelStyle() }; +"Identity ID (optional)" }
                            input {
                                type = "text".unsafeCast<InputType>()
                                value = customId
                                placeholder = "auto-generated from name"
                                css { fieldInputStyle() }
                                onChange = { customId = it.target.unsafeCast<HTMLInputElement>().value }
                            }
                        }
                    }
                    div {
                        css { fieldGroupStyle() }
                        label { css { fieldLabelStyle() }; +"Given Name *" }
                        input {
                            type = "text".unsafeCast<InputType>()
                            value = givenName
                            placeholder = "e.g., Ada"
                            css { fieldInputStyle() }
                            onChange = { givenName = it.target.unsafeCast<HTMLInputElement>().value }
                        }
                    }
                    div {
                        css { fieldGroupStyle() }
                        label { css { fieldLabelStyle() }; +"Family Name *" }
                        input {
                            type = "text".unsafeCast<InputType>()
                            value = familyName
                            placeholder = "e.g., Lovelace"
                            css { fieldInputStyle() }
                            onChange = { familyName = it.target.unsafeCast<HTMLInputElement>().value }
                        }
                    }
                    div {
                        css { fieldGroupStyle() }
                        label { css { fieldLabelStyle() }; +"Birth Date *" }
                        input {
                            type = "date".unsafeCast<InputType>()
                            value = birthDate
                            css { fieldInputStyle() }
                            onChange = { birthDate = it.target.unsafeCast<HTMLInputElement>().value }
                        }
                    }
                    div {
                        css { fieldGroupStyle() }
                        label { css { fieldLabelStyle() }; +"Sex (ISO 5218)" }
                        select {
                            value = sexCode
                            css { fieldInputStyle() }
                            onChange = { sexCode = it.target.unsafeCast<HTMLSelectElement>().value }
                            option { value = ""; +"— Unspecified —" }
                            option { value = "0"; +"0 — Not known" }
                            option { value = "1"; +"1 — Male" }
                            option { value = "2"; +"2 — Female" }
                            option { value = "9"; +"9 — Not applicable" }
                        }
                    }
                    div {
                        css { fieldGroupStyle() }
                        label { css { fieldLabelStyle() }; +"Birth Place" }
                        input {
                            type = "text".unsafeCast<InputType>()
                            value = birthPlace
                            placeholder = "e.g., London, GB"
                            css { fieldInputStyle() }
                            onChange = { birthPlace = it.target.unsafeCast<HTMLInputElement>().value }
                        }
                    }
                    div {
                        css { fieldGroupStyle() }
                        label { css { fieldLabelStyle() }; +"Nationalities (comma-separated)" }
                        input {
                            type = "text".unsafeCast<InputType>()
                            value = nationalityInput
                            placeholder = "e.g., US, GB"
                            css { fieldInputStyle() }
                            onChange = { nationalityInput = it.target.unsafeCast<HTMLInputElement>().value }
                        }
                    }
                    div {
                        css { fieldGroupStyle() }
                        label { css { fieldLabelStyle() }; +"Utopia ID Number" }
                        input {
                            type = "text".unsafeCast<InputType>()
                            value = utopiaIdNumber
                            placeholder = "e.g., 1234-5678"
                            css { fieldInputStyle() }
                            onChange = { utopiaIdNumber = it.target.unsafeCast<HTMLInputElement>().value }
                        }
                    }
                    div {
                        css { fieldGroupStyle() }
                        label { css { fieldLabelStyle() }; +"Portrait Capture Date" }
                        input {
                            type = "date".unsafeCast<InputType>()
                            value = portraitCaptureDate
                            css { fieldInputStyle() }
                            onChange = { portraitCaptureDate = it.target.unsafeCast<HTMLInputElement>().value }
                        }
                    }
                    div {
                        css { fieldGroupStyle() }
                        label { css { fieldLabelStyle() }; +"Given Name (National Script)" }
                        input {
                            type = "text".unsafeCast<InputType>()
                            value = givenNameUnicode
                            css { fieldInputStyle() }
                            onChange = { givenNameUnicode = it.target.unsafeCast<HTMLInputElement>().value }
                        }
                    }
                    div {
                        css { fieldGroupStyle() }
                        label { css { fieldLabelStyle() }; +"Family Name (National Script)" }
                        input {
                            type = "text".unsafeCast<InputType>()
                            value = familyNameUnicode
                            css { fieldInputStyle() }
                            onChange = { familyNameUnicode = it.target.unsafeCast<HTMLInputElement>().value }
                        }
                    }
                }
            }

            // Address
            div {
                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 10.px }
                span { css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color("#93c5fd") }; +"Address (Optional)" }
                div {
                    css {
                        display = Display.grid
                        gridTemplateColumns = "repeat(auto-fit, minmax(160px, 1fr))".unsafeCast<GridTemplateColumns>()
                        gap = 10.px
                    }
                    div {
                        css { fieldGroupStyle() }
                        label { css { fieldLabelStyle() }; +"House Number" }
                        input {
                            type = "text".unsafeCast<InputType>()
                            value = addrHouseNumber
                            css { fieldInputStyle() }
                            onChange = { addrHouseNumber = it.target.unsafeCast<HTMLInputElement>().value }
                        }
                    }
                    div {
                        css { fieldGroupStyle() }
                        label { css { fieldLabelStyle() }; +"Street" }
                        input {
                            type = "text".unsafeCast<InputType>()
                            value = addrStreet
                            css { fieldInputStyle() }
                            onChange = { addrStreet = it.target.unsafeCast<HTMLInputElement>().value }
                        }
                    }
                    div {
                        css { fieldGroupStyle() }
                        label { css { fieldLabelStyle() }; +"Unit" }
                        input {
                            type = "text".unsafeCast<InputType>()
                            value = addrUnit
                            css { fieldInputStyle() }
                            onChange = { addrUnit = it.target.unsafeCast<HTMLInputElement>().value }
                        }
                    }
                    div {
                        css { fieldGroupStyle() }
                        label { css { fieldLabelStyle() }; +"Locality / City" }
                        input {
                            type = "text".unsafeCast<InputType>()
                            value = addrLocality
                            css { fieldInputStyle() }
                            onChange = { addrLocality = it.target.unsafeCast<HTMLInputElement>().value }
                        }
                    }
                    div {
                        css { fieldGroupStyle() }
                        label { css { fieldLabelStyle() }; +"Region / State" }
                        input {
                            type = "text".unsafeCast<InputType>()
                            value = addrRegion
                            css { fieldInputStyle() }
                            onChange = { addrRegion = it.target.unsafeCast<HTMLInputElement>().value }
                        }
                    }
                    div {
                        css { fieldGroupStyle() }
                        label { css { fieldLabelStyle() }; +"Postal Code" }
                        input {
                            type = "text".unsafeCast<InputType>()
                            value = addrPostalCode
                            css { fieldInputStyle() }
                            onChange = { addrPostalCode = it.target.unsafeCast<HTMLInputElement>().value }
                        }
                    }
                    div {
                        css { fieldGroupStyle() }
                        label { css { fieldLabelStyle() }; +"Country Code" }
                        input {
                            type = "text".unsafeCast<InputType>()
                            value = addrCountry
                            placeholder = "e.g., US"
                            css { fieldInputStyle() }
                            onChange = { addrCountry = it.target.unsafeCast<HTMLInputElement>().value }
                        }
                    }
                    div {
                        css { fieldGroupStyle() }
                        label { css { fieldLabelStyle() }; +"US County Code" }
                        input {
                            type = "text".unsafeCast<InputType>()
                            value = addrCountyCode
                            css { fieldInputStyle() }
                            onChange = { addrCountyCode = it.target.unsafeCast<HTMLInputElement>().value }
                        }
                    }
                }
                div {
                    css { fieldGroupStyle() }
                    label { css { fieldLabelStyle() }; +"Formatted Address (auto-composed if blank)" }
                    input {
                        type = "text".unsafeCast<InputType>()
                        value = addrFormatted
                        placeholder = "Optional single-line formatted address"
                        css { fieldInputStyle() }
                        onChange = { addrFormatted = it.target.unsafeCast<HTMLInputElement>().value }
                    }
                }
            }

            if (submitError != null) {
                div {
                    css {
                        background = Color("rgba(220, 38, 38, 0.15)")
                        border = Border(1.px, LineStyle.solid, Color("#dc2626"))
                        borderRadius = 8.px
                        padding = Padding(10.px, 14.px)
                        fontSize = 13.px
                        color = Color("#fca5a5")
                    }
                    +submitError!!
                }
            }

            div {
                css { display = Display.flex; justifyContent = JustifyContent.flexEnd; gap = 10.px; flexWrap = FlexWrap.wrap }
                button {
                    type = "button".unsafeCast<ButtonType>()
                    disabled = saving
                    css {
                        background = Color("#0f172a")
                        color = Color("#e2e8f0")
                        border = Border(1.px, LineStyle.solid, Color("#475569"))
                        borderRadius = 8.px
                        padding = Padding(10.px, 16.px)
                        fontSize = 13.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                    }
                    onClick = { props.onClose() }
                    +"Cancel"
                }
                button {
                    type = "button".unsafeCast<ButtonType>()
                    disabled = !canSave
                    css {
                        background = Color(if (canSave) "#2563eb" else "#334155")
                        color = Color(if (canSave) "#ffffff" else "#94a3b8")
                        border = None.none
                        borderRadius = 8.px
                        padding = Padding(10.px, 18.px)
                        fontSize = 13.px
                        fontWeight = FontWeight.bold
                        cursor = if (canSave) Cursor.pointer else Cursor.notAllowed
                        hover {
                            if (canSave) background = Color("#1d4ed8")
                        }
                    }
                    onClick = {
                        if (canSave) {
                            saving = true
                            submitError = null
                            val hasAddr = listOf(
                                addrFormatted, addrStreet, addrHouseNumber, addrUnit,
                                addrLocality, addrRegion, addrPostalCode, addrCountry, addrCountyCode,
                            ).any { it.isNotBlank() }
                            val req = UpsertIdentityRequestDto(
                                id = if (editing == null) customId.trim().takeIf { it.isNotEmpty() } else null,
                                givenName = givenName.trim(),
                                familyName = familyName.trim(),
                                birthDate = birthDate.trim(),
                                sex = sexCode.toIntOrNull(),
                                birthPlace = birthPlace.trim().takeIf { it.isNotEmpty() },
                                portraitCaptureDate = portraitCaptureDate.trim().takeIf { it.isNotEmpty() },
                                nationality = nationalityInput.split(',').map { it.trim() }.filter { it.isNotEmpty() },
                                utopiaIdNumber = utopiaIdNumber.trim().takeIf { it.isNotEmpty() },
                                givenNameUnicode = givenNameUnicode.trim().takeIf { it.isNotEmpty() },
                                familyNameUnicode = familyNameUnicode.trim().takeIf { it.isNotEmpty() },
                                address = if (hasAddr) {
                                    AdminAddressInputDto(
                                        formatted = addrFormatted.trim().takeIf { it.isNotEmpty() },
                                        street = addrStreet.trim().takeIf { it.isNotEmpty() },
                                        houseNumber = addrHouseNumber.trim().takeIf { it.isNotEmpty() },
                                        unit = addrUnit.trim().takeIf { it.isNotEmpty() },
                                        locality = addrLocality.trim().takeIf { it.isNotEmpty() },
                                        region = addrRegion.trim().takeIf { it.isNotEmpty() },
                                        postalCode = addrPostalCode.trim().takeIf { it.isNotEmpty() },
                                        country = addrCountry.trim().takeIf { it.isNotEmpty() },
                                        usCountyCode = addrCountyCode.trim().takeIf { it.isNotEmpty() },
                                    )
                                } else null,
                                portraitBase64 = portraitNewBase64,
                                clearPortrait = portraitCleared,
                                signatureBase64 = signatureNewBase64,
                                clearSignature = signatureCleared,
                            )
                            mainScope.launch {
                                try {
                                    val saved = if (editing == null) {
                                        AdminApiClient.createIdentity(req)
                                    } else {
                                        AdminApiClient.updateIdentity(editing.id, req)
                                    }
                                    props.onSaved(saved)
                                } catch (e: Throwable) {
                                    submitError = e.message ?: "Failed to save identity."
                                } finally {
                                    saving = false
                                }
                            }
                        }
                    }
                    +(if (saving) "Saving…" else if (editing == null) "Save Identity" else "Save Changes")
                }
            }
        }
    }

    CameraCaptureModal {
        isOpen = cameraOpen
        fieldLabel = "Portrait"
        aspectPortrait = true
        onClose = { cameraOpen = false }
        onCaptured = { b64, _, dataUri ->
            portraitNewBase64 = b64
            portraitPreviewUrl = dataUri
            portraitCleared = false
        }
    }
}

private fun PropertiesBuilder.fieldGroupStyle() {
    display = Display.flex
    flexDirection = FlexDirection.column
    gap = 4.px
}

private fun PropertiesBuilder.fieldLabelStyle() {
    fontSize = 11.px
    fontWeight = FontWeight.bold
    color = Color("#cbd5e1")
}

private fun PropertiesBuilder.fieldInputStyle() {
    background = Color("#0f172a")
    color = Color("#f1f5f9")
    border = Border(1.px, LineStyle.solid, Color("#475569"))
    borderRadius = 7.px
    padding = Padding(8.px, 10.px)
    fontSize = 13.px
    width = 100.pct
    boxSizing = BoxSizing.borderBox
}

private fun PropertiesBuilder.modalOutlineButtonStyle() {
    background = Color("#1e293b")
    color = Color("#e2e8f0")
    border = Border(1.px, LineStyle.solid, Color("#475569"))
    borderRadius = 6.px
    padding = Padding(5.px, 10.px)
    fontSize = 12.px
    fontWeight = FontWeight.bold
    cursor = Cursor.pointer
}

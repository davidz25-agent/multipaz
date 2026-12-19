@file:OptIn(kotlin.time.ExperimentalTime::class, kotlin.js.ExperimentalWasmJsInterop::class)

package org.multipaz.tools.frontend.issuer

import csstype.PropertiesBuilder
import emotion.react.css
import kotlinx.io.bytestring.ByteString
import js.typedarrays.Uint8Array
import kotlinx.coroutines.launch
import kotlinx.datetime.DateTimeUnit
import kotlinx.datetime.LocalDate
import kotlinx.datetime.TimeZone
import kotlinx.datetime.plus
import kotlinx.datetime.toLocalDateTime
import kotlinx.datetime.yearsUntil
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.onMaxWidth
import org.multipaz.util.toBase64
import react.ChildrenBuilder
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.code
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.img
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.label
import react.dom.html.ReactHTML.option
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.select
import react.dom.html.ReactHTML.span
import react.useEffect
import react.useRef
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
import web.cssom.Padding
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import web.file.File
import web.file.FileReader
import web.html.HTMLInputElement
import web.html.HTMLSelectElement
import web.html.InputType
import kotlin.time.Clock

private const val MAX_UPLOAD_BYTES = 2 * 1024 * 1024

internal fun computeModifiedFieldCount(draft: CredentialClaimsDraft, baseline: CredentialClaimsDraft?): Int {
    if (baseline == null) return draft.groups.sumOf { g -> g.fields.count { it.modified } }
    var count = 0
    val baseMap = baseline.groups.associateBy { it.id }
    for (group in draft.groups) {
        val bg = baseMap[group.id] ?: continue
        val bfMap = bg.fields.associateBy { it.id }
        for (field in group.fields) {
            val bf = bfMap[field.id] ?: continue
            if (field.included != bf.included ||
                field.value != bf.value ||
                field.listValue != bf.listValue ||
                field.drivingPrivileges != bf.drivingPrivileges ||
                field.imageValue?.rawBase64 != bf.imageValue?.rawBase64
            ) {
                count++
            }
        }
    }
    return count
}

internal fun recomputeDraftDerivedAgeClient(
    draft: CredentialClaimsDraft,
    birthDateIso: String,
    today: LocalDate = Clock.System.now().toLocalDateTime(TimeZone.UTC).date,
): CredentialClaimsDraft {
    if (!draft.hasDerivedAgeFields || !draft.derivedAgeAutoSync) return draft
    val dob = try {
        LocalDate.parse(birthDateIso.trim())
    } catch (_: IllegalArgumentException) {
        return draft
    }
    val years = dob.yearsUntil(today).coerceAtLeast(0)
    return draft.copy(
        derivedAgeSourceBirthDate = birthDateIso.trim(),
        groups = draft.groups.map { group ->
            group.copy(
                fields = group.fields.map { field ->
                    when {
                        field.id == "age_in_years" -> field.copy(value = years.toString())
                        field.id == "age_birth_year" -> field.copy(value = dob.year.toString())
                        field.id.startsWith("age_over_") -> {
                            val thresh = field.id.removePrefix("age_over_").toIntOrNull()
                            if (thresh != null) {
                                val over = dob.plus(thresh, DateTimeUnit.YEAR) <= today
                                field.copy(value = over.toString())
                            } else field
                        }
                        field.id.startsWith("age_equal_or_over.") -> {
                            val thresh = field.id.removePrefix("age_equal_or_over.").toIntOrNull()
                            if (thresh != null) {
                                val over = dob.plus(thresh, DateTimeUnit.YEAR) <= today
                                field.copy(value = over.toString())
                            } else field
                        }
                        else -> field
                    }
                }
            )
        }
    )
}

internal fun updateDraftField(
    draft: CredentialClaimsDraft,
    groupId: String,
    fieldId: String,
    transform: (ClaimFieldDto) -> ClaimFieldDto,
): CredentialClaimsDraft {
    val updated = draft.copy(
        groups = draft.groups.map { group ->
            if (group.id != groupId) {
                group
            } else {
                group.copy(
                    fields = group.fields.map { field ->
                        if (field.id == fieldId) transform(field) else field
                    }
                )
            }
        }
    )
    return if ((fieldId == "birth_date" || fieldId == "birthdate") && updated.derivedAgeAutoSync) {
        val newDob = updated.groups.firstOrNull { it.id == groupId }
            ?.fields?.firstOrNull { it.id == fieldId }?.value.orEmpty()
        recomputeDraftDerivedAgeClient(updated, newDob)
    } else {
        updated
    }
}

private fun formatByteSize(bytes: Int): String =
    if (bytes >= 1024) "${(bytes + 512) / 1024} KB" else "$bytes B"

private fun formatMediaBadge(mediaType: String, byteSize: Int): String {
    val label = when {
        mediaType.contains("jp2", ignoreCase = true) || mediaType.contains("j2k", ignoreCase = true) -> "JPEG2000"
        mediaType.contains("jpeg", ignoreCase = true) -> "JPEG"
        mediaType.contains("png", ignoreCase = true) -> "PNG"
        mediaType.contains("webp", ignoreCase = true) -> "WebP"
        else -> mediaType.uppercase()
    }
    return "$label · ${formatByteSize(byteSize)}"
}

private fun isJp2Mime(mime: String): Boolean =
    mime.lowercase() in setOf("image/jp2", "image/j2k", "image/jpx", "image/jpm")

private fun detectMimeClient(bytes: ByteArray, fileName: String): String? {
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

external interface DataElementCustomizerProps : Props {
    var draft: CredentialClaimsDraft?
    var baselineDraft: CredentialClaimsDraft?
    var onDraftChanged: (CredentialClaimsDraft) -> Unit
    var compact: Boolean?
}

/**
 * Reusable wire-level data element customizer shared by the Pre-authorized Offer Flow (`/issuer`)
 * and Authorization Code Flow (`/issuer/authorize`).
 *
 * Shows only the exact data elements / claims that will be provisioned for the selected credential
 * (no internal "core" vs "record" split).
 */
val DataElementCustomizerComponent: FC<DataElementCustomizerProps> = FC { props ->
    val baseline = props.baselineDraft
    val compact = props.compact == true

    // Declare all hooks unconditionally before returning early when props.draft is null.
    var expanded by useState(props.draft?.usingDefaultRecord == true)
    var imageError by useState<String?>(null)
    var cameraTarget by useState<Triple<String, String, String>?>(null) // (groupId, fieldId, label)
    var customDobHelper by useState(props.draft?.derivedAgeSourceBirthDate.orEmpty())
    val fileInputRefs = useRef<dynamic>(js("({})"))
    val nativeCamRefs = useRef<dynamic>(js("({})"))

    useEffect(
        props.draft?.configurationId,
        props.draft?.identityId,
        props.draft?.instanceId,
        props.draft?.usingDefaultRecord,
    ) {
        val d = props.draft ?: return@useEffect
        if (d.usingDefaultRecord) {
            expanded = true
        }
        customDobHelper = d.derivedAgeSourceBirthDate.orEmpty()
        imageError = null
    }

    val draft = props.draft ?: return@FC

    val modifiedCount = computeModifiedFieldCount(draft, baseline)

    fun handleUploadedFile(groupId: String, fieldId: String, file: File) {
        imageError = null
        if (file.size.toDouble() > MAX_UPLOAD_BYTES.toDouble()) {
            imageError = "Image exceeds 2 MiB limit."
            return
        }
        val reader = FileReader()
        reader.asDynamic().onload = {
            try {
                val arrayBuffer = reader.result.unsafeCast<js.buffer.ArrayBuffer>()
                val u8 = Uint8Array(arrayBuffer)
                val bytes = ByteArray(u8.length) { idx -> u8.asDynamic()[idx] as Byte }
                val mime = detectMimeClient(bytes, file.name) ?: file.type.lowercase().takeIf { it.isNotBlank() }
                if (mime == null) {
                    imageError = "Unsupported image format (expected JPEG, PNG, WebP, or JPEG2000 .jp2/.j2k)."
                } else {
                val rawBase64 = ByteString(bytes).toBase64()
                if (isJp2Mime(mime)) {
                    mainScope.launch {
                        try {
                            val preview = IssuerApiClient.previewImage(rawBase64)
                            props.onDraftChanged(
                                updateDraftField(draft, groupId, fieldId) { f ->
                                    f.copy(
                                        included = true,
                                        modified = true,
                                        imageValue = ImageFieldValueDto(
                                            mediaType = preview.mediaType,
                                            byteSize = preview.byteSize,
                                            previewUrl = preview.previewDataUri,
                                            rawBase64 = rawBase64,
                                            unmodifiedRef = null,
                                        )
                                    )
                                }
                            )
                        } catch (e: Throwable) {
                            imageError = e.message ?: "Failed to decode JPEG2000 preview."
                        }
                    }
                } else {
                    val dataUri = "data:$mime;base64,$rawBase64"
                    props.onDraftChanged(
                        updateDraftField(draft, groupId, fieldId) { f ->
                            f.copy(
                                included = true,
                                modified = true,
                                imageValue = ImageFieldValueDto(
                                    mediaType = mime,
                                    byteSize = bytes.size,
                                    previewUrl = dataUri,
                                    rawBase64 = rawBase64,
                                    unmodifiedRef = null,
                                )
                            )
                        }
                    )
                }
                }
            } catch (e: Throwable) {
                imageError = e.message ?: "Failed reading image file."
            }
        }
        reader.readAsArrayBuffer(file)
    }

    fun isFieldModified(groupId: String, field: ClaimFieldDto): Boolean {
        val bf = baseline?.groups?.firstOrNull { it.id == groupId }?.fields?.firstOrNull { it.id == field.id }
            ?: return field.modified
        return field.included != bf.included ||
            field.value != bf.value ||
            field.listValue != bf.listValue ||
            field.drivingPrivileges != bf.drivingPrivileges ||
            field.imageValue?.rawBase64 != bf.imageValue?.rawBase64
    }

    fun ChildrenBuilder.renderFieldInput(groupId: String, field: ClaimFieldDto) {
        val mod = isFieldModified(groupId, field)
        if (field.type == "image") {
            val imgVal = field.imageValue
            val refKey = "$groupId:${field.id}"
            val isSignature = field.id.contains("signature", ignoreCase = true)
            div {
                key = field.id
                css {
                    gridColumn = "1 / -1".unsafeCast<web.cssom.GridColumn>()
                    background = Color("#0f172a")
                    border = Border(1.px, LineStyle.solid, Color(if (mod) "#d97706" else "#334155"))
                    borderRadius = 10.px
                    padding = 12.px
                    display = Display.flex
                    flexWrap = FlexWrap.wrap
                    alignItems = AlignItems.center
                    gap = 12.px
                }
                if (imgVal?.previewUrl != null) {
                    img {
                        src = imgVal.previewUrl
                        alt = field.label
                        css {
                            if (isSignature) {
                                width = 160.px
                                height = 60.px
                                objectFit = ObjectFit.contain
                                background = Color("#ffffff")
                                padding = 4.px
                                boxSizing = web.cssom.BoxSizing.borderBox
                            } else {
                                width = 64.px
                                height = 80.px
                                objectFit = ObjectFit.cover
                                background = Color("#020617")
                            }
                            borderRadius = 6.px
                            border = Border(1.px, LineStyle.solid, Color("#475569"))
                        }
                    }
                } else {
                    div {
                        css {
                            width = if (isSignature) 160.px else 64.px
                            height = if (isSignature) 60.px else 80.px
                            borderRadius = 6.px
                            border = Border(1.px, LineStyle.dashed, Color("#475569"))
                            display = Display.flex
                            alignItems = AlignItems.center
                            justifyContent = JustifyContent.center
                            color = Color("#64748b")
                            fontSize = 11.px
                        }
                        +"No image"
                    }
                }
                div {
                    css {
                        flexGrow = number(1.0)
                        minWidth = 150.px
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        gap = 4.px
                    }
                    div {
                        css {
                            display = Display.flex
                            alignItems = AlignItems.center
                            gap = 6.px
                            flexWrap = FlexWrap.wrap
                        }
                        span {
                            css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color("#f1f5f9") }
                            +field.label
                        }
                        code {
                            css { fontFamily = FontFamily.monospace; fontSize = 11.px; color = Color("#93c5fd") }
                            +field.id
                        }
                        if (imgVal != null) {
                            span {
                                css {
                                    fontSize = 11.px
                                    fontWeight = FontWeight.bold
                                    padding = Padding(2.px, 7.px)
                                    borderRadius = 999.px
                                    background = Color(if (isJp2Mime(imgVal.mediaType)) "#4c1d95" else "#1e3a8a")
                                    color = Color(if (isJp2Mime(imgVal.mediaType)) "#ddd6fe" else "#bfdbfe")
                                }
                                +formatMediaBadge(imgVal.mediaType, imgVal.byteSize)
                            }
                        }
                    }
                    if (imgVal != null && isJp2Mime(imgVal.mediaType)) {
                        span {
                            css { fontSize = 11.px; color = Color("#c4b5fd") }
                            +"Decoded preview (raw .jp2 bytes preserved verbatim)"
                        }
                    }
                }
                div {
                    css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 6.px }
                    input {
                        type = "file".unsafeCast<InputType>()
                        accept = "image/jpeg,image/png,image/webp,.jp2,.j2k,image/jp2,image/j2k"
                        asDynamic().ref = { el: HTMLInputElement? -> fileInputRefs.current[refKey] = el }
                        css { display = "none".unsafeCast<Display>() }
                        onChange = { e ->
                            val files = e.target.unsafeCast<HTMLInputElement>().files
                            if (files != null && files.length > 0) {
                                handleUploadedFile(groupId, field.id, files[0])
                            }
                            e.target.unsafeCast<HTMLInputElement>().value = ""
                        }
                    }
                    input {
                        type = "file".unsafeCast<InputType>()
                        accept = "image/*"
                        asDynamic().capture = "user"
                        asDynamic().ref = { el: HTMLInputElement? -> nativeCamRefs.current[refKey] = el }
                        css { display = "none".unsafeCast<Display>() }
                        onChange = { e ->
                            val files = e.target.unsafeCast<HTMLInputElement>().files
                            if (files != null && files.length > 0) {
                                handleUploadedFile(groupId, field.id, files[0])
                            }
                            e.target.unsafeCast<HTMLInputElement>().value = ""
                        }
                    }
                    button {
                        type = "button".unsafeCast<web.html.ButtonType>()
                        css { compactOutlineButtonStyle() }
                        onClick = { fileInputRefs.current[refKey]?.click() }
                        +"Choose File"
                    }
                    button {
                        type = "button".unsafeCast<web.html.ButtonType>()
                        css {
                            compactOutlineButtonStyle()
                            borderColor = Color("#3b82f6")
                            color = Color("#93c5fd")
                        }
                        onClick = {
                            if (isLiveCameraCaptureAvailable()) {
                                cameraTarget = Triple(groupId, field.id, field.label)
                            } else {
                                nativeCamRefs.current[refKey]?.click()
                            }
                        }
                        +"Take Photo"
                    }
                    if (mod && baseline != null) {
                        button {
                            type = "button".unsafeCast<web.html.ButtonType>()
                            css { compactOutlineButtonStyle() }
                            onClick = {
                                val orig = baseline.groups.firstOrNull { it.id == groupId }
                                    ?.fields?.firstOrNull { it.id == field.id }
                                if (orig != null) {
                                    props.onDraftChanged(updateDraftField(draft, groupId, field.id) { orig })
                                }
                            }
                            +"Reset"
                        }
                    }
                    if (!field.mandatory) {
                        button {
                            type = "button".unsafeCast<web.html.ButtonType>()
                            css { compactOutlineButtonStyle(); color = Color("#fca5a5") }
                            onClick = {
                                props.onDraftChanged(
                                    updateDraftField(draft, groupId, field.id) { it.copy(included = false) }
                                )
                            }
                            +"Remove"
                        }
                    }
                }
            }
            return
        }

        if (field.type == "driving_privileges") {
            val rows = field.drivingPrivileges ?: emptyList()
            div {
                key = field.id
                css {
                    gridColumn = "1 / -1".unsafeCast<web.cssom.GridColumn>()
                    background = Color("#0f172a")
                    border = Border(1.px, LineStyle.solid, Color(if (mod) "#d97706" else "#334155"))
                    borderRadius = 10.px
                    padding = 12.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 8.px
                }
                div {
                    css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px }
                    span {
                        css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color("#f1f5f9") }
                        +field.label
                    }
                    code {
                        css { fontFamily = FontFamily.monospace; fontSize = 11.px; color = Color("#93c5fd") }
                        +field.id
                    }
                }
                rows.forEachIndexed { idx, row ->
                    div {
                        key = "priv-$idx"
                        css {
                            display = Display.flex
                            flexWrap = FlexWrap.wrap
                            gap = 6.px
                            alignItems = AlignItems.center
                        }
                        input {
                            type = "text".unsafeCast<InputType>()
                            value = row.vehicleCategoryCode
                            placeholder = "Category (e.g. B)"
                            css { inputBaseStyle(); width = 92.px }
                            onChange = { e ->
                                val v = e.target.unsafeCast<HTMLInputElement>().value
                                props.onDraftChanged(
                                    updateDraftField(draft, groupId, field.id) { f ->
                                        val next = (f.drivingPrivileges ?: emptyList()).toMutableList()
                                        next[idx] = next[idx].copy(vehicleCategoryCode = v)
                                        f.copy(drivingPrivileges = next, modified = true)
                                    }
                                )
                            }
                        }
                        input {
                            type = "date".unsafeCast<InputType>()
                            value = row.issueDate
                            css { inputBaseStyle(); flexGrow = number(1.0); minWidth = 125.px }
                            onChange = { e ->
                                val v = e.target.unsafeCast<HTMLInputElement>().value
                                props.onDraftChanged(
                                    updateDraftField(draft, groupId, field.id) { f ->
                                        val next = (f.drivingPrivileges ?: emptyList()).toMutableList()
                                        next[idx] = next[idx].copy(issueDate = v)
                                        f.copy(drivingPrivileges = next, modified = true)
                                    }
                                )
                            }
                        }
                        input {
                            type = "date".unsafeCast<InputType>()
                            value = row.expiryDate
                            css { inputBaseStyle(); flexGrow = number(1.0); minWidth = 125.px }
                            onChange = { e ->
                                val v = e.target.unsafeCast<HTMLInputElement>().value
                                props.onDraftChanged(
                                    updateDraftField(draft, groupId, field.id) { f ->
                                        val next = (f.drivingPrivileges ?: emptyList()).toMutableList()
                                        next[idx] = next[idx].copy(expiryDate = v)
                                        f.copy(drivingPrivileges = next, modified = true)
                                    }
                                )
                            }
                        }
                        button {
                            type = "button".unsafeCast<web.html.ButtonType>()
                            disabled = rows.size <= 1 && field.mandatory
                            css {
                                compactOutlineButtonStyle()
                                color = Color("#fca5a5")
                                padding = Padding(6.px, 9.px)
                            }
                            onClick = {
                                props.onDraftChanged(
                                    updateDraftField(draft, groupId, field.id) { f ->
                                        val next = (f.drivingPrivileges ?: emptyList()).filterIndexed { i, _ -> i != idx }
                                        f.copy(drivingPrivileges = next, modified = true)
                                    }
                                )
                            }
                            +"×"
                        }
                    }
                }
                button {
                    type = "button".unsafeCast<web.html.ButtonType>()
                    css {
                        alignSelf = web.cssom.AlignSelf.flexStart
                        background = Color("transparent")
                        border = None.none
                        color = Color("#60a5fa")
                        fontSize = 12.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                        padding = Padding(2.px, 0.px)
                    }
                    onClick = {
                        props.onDraftChanged(
                            updateDraftField(draft, groupId, field.id) { f ->
                                val next = (f.drivingPrivileges ?: emptyList()) +
                                    DrivingPrivilegeRowDto(vehicleCategoryCode = "B", issueDate = "", expiryDate = "")
                                f.copy(drivingPrivileges = next, modified = true)
                            }
                        )
                    }
                    +"+ Add driving privilege"
                }
            }
            return
        }

        // Standard scalar / enum / boolean / list field
        div {
            key = field.id
            css {
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 4.px
                minWidth = 0.px
            }
            div {
                css {
                    display = Display.flex
                    justifyContent = JustifyContent.spaceBetween
                    alignItems = AlignItems.center
                    gap = 4.px
                }
                div {
                    css {
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        minWidth = 0.px
                    }
                    span {
                        css {
                            fontSize = 12.px
                            fontWeight = FontWeight.bold
                            color = Color("#e2e8f0")
                            display = Display.flex
                            alignItems = AlignItems.center
                            gap = 5.px
                        }
                        +field.label
                        if (mod) {
                            span {
                                css {
                                    width = 6.px
                                    height = 6.px
                                    borderRadius = 999.px
                                    background = Color("#f59e0b")
                                    display = Display.inlineBlock
                                }
                            }
                        }
                    }
                    code {
                        css { fontFamily = FontFamily.monospace; fontSize = 10.px; color = Color("#93c5fd") }
                        +field.id
                    }
                }
                if (!field.mandatory) {
                    button {
                        type = "button".unsafeCast<web.html.ButtonType>()
                        title = "Omit optional field"
                        css {
                            background = Color("transparent")
                            border = None.none
                            color = Color("#64748b")
                            fontSize = 15.px
                            cursor = Cursor.pointer
                            padding = Padding(0.px, 4.px)
                            hover { color = Color("#fca5a5") }
                        }
                        onClick = {
                            props.onDraftChanged(
                                updateDraftField(draft, groupId, field.id) { it.copy(included = false) }
                            )
                        }
                        +"×"
                    }
                }
            }

            when (field.type) {
                "date" -> input {
                    type = "date".unsafeCast<InputType>()
                    value = field.value.orEmpty()
                    css { inputBaseStyle(mod) }
                    onChange = { e ->
                        val v = e.target.unsafeCast<HTMLInputElement>().value
                        props.onDraftChanged(
                            updateDraftField(draft, groupId, field.id) { it.copy(value = v, modified = true) }
                        )
                    }
                }
                "datetime" -> input {
                    type = "datetime-local".unsafeCast<InputType>()
                    value = field.value.orEmpty().removeSuffix("Z").take(16)
                    css { inputBaseStyle(mod) }
                    onChange = { e ->
                        val v = e.target.unsafeCast<HTMLInputElement>().value
                        props.onDraftChanged(
                            updateDraftField(draft, groupId, field.id) { it.copy(value = v, modified = true) }
                        )
                    }
                }
                "number" -> input {
                    type = "number".unsafeCast<InputType>()
                    value = field.value.orEmpty()
                    css { inputBaseStyle(mod) }
                    onChange = { e ->
                        val v = e.target.unsafeCast<HTMLInputElement>().value
                        props.onDraftChanged(
                            updateDraftField(draft, groupId, field.id) { it.copy(value = v, modified = true) }
                        )
                    }
                }
                "boolean" -> select {
                    value = field.value ?: "false"
                    css { inputBaseStyle(mod) }
                    onChange = { e ->
                        val v = e.target.unsafeCast<HTMLSelectElement>().value
                        props.onDraftChanged(
                            updateDraftField(draft, groupId, field.id) { it.copy(value = v, modified = true) }
                        )
                    }
                    option { value = "true"; +"true" }
                    option { value = "false"; +"false" }
                }
                "enum", "int_enum" -> select {
                    value = field.value.orEmpty()
                    css { inputBaseStyle(mod) }
                    onChange = { e ->
                        val v = e.target.unsafeCast<HTMLSelectElement>().value
                        props.onDraftChanged(
                            updateDraftField(draft, groupId, field.id) { it.copy(value = v, modified = true) }
                        )
                    }
                    option { value = ""; +"— Select —" }
                    (field.options ?: emptyList()).forEach { opt ->
                        option { key = opt.value; value = opt.value; +opt.label }
                    }
                }
                "string_list" -> input {
                    type = "text".unsafeCast<InputType>()
                    value = (field.listValue ?: emptyList()).joinToString(", ")
                    placeholder = "Comma-separated (e.g. DE, US)"
                    css { inputBaseStyle(mod) }
                    onChange = { e ->
                        val raw = e.target.unsafeCast<HTMLInputElement>().value
                        val list = raw.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                        props.onDraftChanged(
                            updateDraftField(draft, groupId, field.id) { it.copy(listValue = list, modified = true) }
                        )
                    }
                }
                else -> input {
                    type = "text".unsafeCast<InputType>()
                    value = field.value.orEmpty()
                    css { inputBaseStyle(mod) }
                    onChange = { e ->
                        val v = e.target.unsafeCast<HTMLInputElement>().value
                        props.onDraftChanged(
                            updateDraftField(draft, groupId, field.id) { it.copy(value = v, modified = true) }
                        )
                    }
                }
            }
        }
    }

    div {
        css {
            background = Color("#1e293b")
            border = Border(1.px, LineStyle.solid, Color(if (expanded) "#3b82f6" else "#334155"))
            borderRadius = 12.px
            padding = if (compact) 12.px else 16.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 12.px
        }

        // Accordion header
        div {
            css {
                display = Display.flex
                justifyContent = JustifyContent.spaceBetween
                alignItems = AlignItems.center
                flexWrap = FlexWrap.wrap
                gap = 8.px
                cursor = Cursor.pointer
            }
            onClick = { expanded = !expanded }

            div {
                css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                span {
                    css { fontSize = 14.px; fontWeight = FontWeight.bold; color = Color("#f1f5f9") }
                    +(if (expanded) "▾ Customize data elements" else "▸ Customize data elements (optional)")
                }
                if (modifiedCount > 0) {
                    span {
                        css {
                            fontSize = 11.px
                            fontWeight = FontWeight.bold
                            padding = Padding(2.px, 8.px)
                            borderRadius = 999.px
                            background = Color("#78350f")
                            color = Color("#fcd34d")
                        }
                        +"Modified ($modifiedCount)"
                    }
                }
            }
            if (modifiedCount > 0 && baseline != null) {
                button {
                    type = "button".unsafeCast<web.html.ButtonType>()
                    css { compactOutlineButtonStyle() }
                    onClick = { e ->
                        e.stopPropagation()
                        props.onDraftChanged(baseline)
                    }
                    +"Reset to defaults"
                }
            }
        }

        if (expanded) {
            if (draft.usingDefaultRecord) {
                div {
                    css {
                        background = Color("rgba(217, 119, 6, 0.14)")
                        border = Border(1.px, LineStyle.solid, Color("#d97706"))
                        borderRadius = 8.px
                        padding = Padding(8.px, 12.px)
                        fontSize = 12.px
                        color = Color("#fde68a")
                    }
                    +"This identity has no saved record for this credential type — editable defaults have been pre-filled."
                }
            } else {
                p {
                    css { margin = 0.px; fontSize = 12.px; color = Color("#94a3b8") }
                    +"Edits apply only to this issuance. Showing exact data elements to be provisioned."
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

            // AgeVerification helper bar when credential has no birth_date field
            val hasBirthDateField = draft.groups.any { g -> g.fields.any { it.id == "birth_date" || it.id == "birthdate" } }
            if (draft.hasDerivedAgeFields && !hasBirthDateField) {
                div {
                    css {
                        display = Display.flex
                        flexWrap = FlexWrap.wrap
                        alignItems = AlignItems.center
                        gap = 8.px
                        background = Color("#0f172a")
                        border = Border(1.px, LineStyle.solid, Color("#334155"))
                        borderRadius = 8.px
                        padding = Padding(8.px, 12.px)
                    }
                    span {
                        css { fontSize = 12.px; color = Color("#cbd5e1"); fontWeight = FontWeight.bold }
                        +"Compute from Birth Date:"
                    }
                    input {
                        type = "date".unsafeCast<InputType>()
                        value = customDobHelper
                        css { inputBaseStyle(); width = 160.px }
                        onChange = { e -> customDobHelper = e.target.unsafeCast<HTMLInputElement>().value }
                    }
                    button {
                        type = "button".unsafeCast<web.html.ButtonType>()
                        css { compactOutlineButtonStyle(); borderColor = Color("#3b82f6"); color = Color("#93c5fd") }
                        onClick = {
                            if (customDobHelper.isNotBlank()) {
                                val next = recomputeDraftDerivedAgeClient(
                                    draft.copy(derivedAgeAutoSync = true),
                                    customDobHelper,
                                )
                                props.onDraftChanged(next)
                            }
                        }
                        +"Apply"
                    }
                }
            }

            draft.groups.forEach { group ->
                val includedNonDerived = group.fields.filter { it.included && !(draft.hasDerivedAgeFields && hasBirthDateField && it.derived) }
                val derivedFields = if (draft.hasDerivedAgeFields && hasBirthDateField) group.fields.filter { it.derived } else emptyList()
                val optionalOmitted = group.fields.filter { !it.included }

                div {
                    key = group.id
                    css {
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        gap = 10.px
                        paddingTop = 8.px
                        borderTop = Border(1.px, LineStyle.solid, Color("#334155"))
                    }
                    span {
                        css {
                            alignSelf = web.cssom.AlignSelf.flexStart
                            fontSize = 11.px
                            fontWeight = FontWeight.bold
                            fontFamily = FontFamily.monospace
                            color = Color("#93c5fd")
                            background = Color("#0f172a")
                            border = Border(1.px, LineStyle.solid, Color("#334155"))
                            borderRadius = 6.px
                            padding = Padding(3.px, 8.px)
                        }
                        +group.label
                    }

                    div {
                        css {
                            display = Display.grid
                            gridTemplateColumns = if (compact) "1fr".unsafeCast<GridTemplateColumns>()
                            else "repeat(2, minmax(0, 1fr))".unsafeCast<GridTemplateColumns>()
                            gap = 10.px
                            onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                                gridTemplateColumns = "1fr".unsafeCast<GridTemplateColumns>()
                            }
                        }
                        includedNonDerived.forEach { field ->
                            renderFieldInput(group.id, field)
                        }
                    }

                    // Derived age assertions strip (for mDL, pid_mdoc, pid_sd_jwt)
                    if (derivedFields.isNotEmpty()) {
                        div {
                            css {
                                background = Color("#0f172a")
                                border = Border(1.px, LineStyle.solid, Color("#334155"))
                                borderRadius = 8.px
                                padding = 10.px
                                display = Display.flex
                                flexDirection = FlexDirection.column
                                gap = 8.px
                            }
                            div {
                                css {
                                    display = Display.flex
                                    justifyContent = JustifyContent.spaceBetween
                                    alignItems = AlignItems.center
                                    flexWrap = FlexWrap.wrap
                                    gap = 6.px
                                }
                                span {
                                    css { fontSize = 12.px; color = Color("#94a3b8"); fontWeight = FontWeight.bold }
                                    +"Derived from birth_date"
                                }
                                label {
                                    css {
                                        display = Display.flex
                                        alignItems = AlignItems.center
                                        gap = 6.px
                                        fontSize = 12.px
                                        color = Color("#cbd5e1")
                                        cursor = Cursor.pointer
                                    }
                                    input {
                                        type = "checkbox".unsafeCast<InputType>()
                                        checked = draft.derivedAgeAutoSync
                                        onChange = { e ->
                                            val auto = e.target.unsafeCast<HTMLInputElement>().checked
                                            val baseNext = draft.copy(derivedAgeAutoSync = auto)
                                            val dob = draft.groups.flatMap { it.fields }
                                                .firstOrNull { it.id == "birth_date" || it.id == "birthdate" }?.value
                                            props.onDraftChanged(
                                                if (auto && !dob.isNullOrBlank()) recomputeDraftDerivedAgeClient(baseNext, dob) else baseNext
                                            )
                                        }
                                    }
                                    +"Auto-sync"
                                }
                            }
                            div {
                                css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 6.px }
                                derivedFields.forEach { df ->
                                    if (draft.derivedAgeAutoSync) {
                                        val isTrue = df.value == "true"
                                        val isBool = df.type == "boolean"
                                        span {
                                            key = df.id
                                            css {
                                                fontFamily = FontFamily.monospace
                                                fontSize = 11.px
                                                fontWeight = FontWeight.bold
                                                padding = Padding(3.px, 8.px)
                                                borderRadius = 6.px
                                                background = Color(
                                                    when {
                                                        isBool && isTrue -> "#064e3b"
                                                        isBool && !isTrue -> "#7f1d1d"
                                                        else -> "#1e293b"
                                                    }
                                                )
                                                color = Color(
                                                    when {
                                                        isBool && isTrue -> "#34d399"
                                                        isBool && !isTrue -> "#fca5a5"
                                                        else -> "#cbd5e1"
                                                    }
                                                )
                                            }
                                            +"${df.id}: ${df.value}"
                                        }
                                    } else {
                                        renderFieldInput(group.id, df)
                                    }
                                }
                            }
                        }
                    }

                    // + Add optional data element picker
                    if (optionalOmitted.isNotEmpty()) {
                        div {
                            css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px }
                            select {
                                value = ""
                                css {
                                    inputBaseStyle()
                                    width = web.cssom.Auto.auto
                                    minWidth = 220.px
                                    fontSize = 12.px
                                }
                                onChange = { e ->
                                    val selectedId = e.target.unsafeCast<HTMLSelectElement>().value
                                    if (selectedId.isNotEmpty()) {
                                        props.onDraftChanged(
                                            updateDraftField(draft, group.id, selectedId) {
                                                it.copy(included = true, modified = true)
                                            }
                                        )
                                    }
                                }
                                option {
                                    value = ""
                                    +"+ Add optional data element (${optionalOmitted.size} available)"
                                }
                                optionalOmitted.forEach { om ->
                                    option { key = om.id; value = om.id; +"${om.label} (${om.id})" }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    cameraTarget?.let { (gId, fId, label) ->
        CameraCaptureModal {
            isOpen = true
            fieldLabel = label
            aspectPortrait = fId == "portrait" || fId == "picture"
            onClose = { cameraTarget = null }
            onCaptured = { b64, byteSize, dataUri ->
                props.onDraftChanged(
                    updateDraftField(draft, gId, fId) { f ->
                        f.copy(
                            included = true,
                            modified = true,
                            imageValue = ImageFieldValueDto(
                                mediaType = "image/jpeg",
                                byteSize = byteSize,
                                previewUrl = dataUri,
                                rawBase64 = b64,
                                unmodifiedRef = null,
                            )
                        )
                    }
                )
            }
        }
    }
}

private fun PropertiesBuilder.inputBaseStyle(modified: Boolean = false) {
    background = Color("#0f172a")
    color = Color("#f1f5f9")
    border = Border(1.px, LineStyle.solid, Color(if (modified) "#d97706" else "#475569"))
    borderRadius = 7.px
    padding = Padding(7.px, 10.px)
    fontSize = 13.px
    width = 100.pct
    boxSizing = web.cssom.BoxSizing.borderBox
}

private fun PropertiesBuilder.compactOutlineButtonStyle() {
    background = Color("#0f172a")
    color = Color("#e2e8f0")
    border = Border(1.px, LineStyle.solid, Color("#475569"))
    borderRadius = 6.px
    padding = Padding(5.px, 10.px)
    fontSize = 12.px
    fontWeight = FontWeight.bold
    cursor = Cursor.pointer
}

@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import kotlinx.datetime.DateTimeUnit
import kotlinx.datetime.LocalDate
import kotlinx.datetime.TimeZone
import kotlinx.datetime.atStartOfDayIn
import kotlinx.datetime.plus
import kotlinx.datetime.toLocalDateTime
import kotlinx.datetime.yearsUntil
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Uint
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.cbor.toDataItemDateTimeString
import org.multipaz.cbor.toDataItemFullDate
import org.multipaz.documenttype.DocumentAttributeType
import org.multipaz.documenttype.StringOption
import org.multipaz.util.fromBase64
import org.multipaz.util.toBase64
import kotlin.time.Instant

internal const val MAX_DRAFT_STRING_LENGTH = 4096
internal const val MAX_DRAFT_LIST_SIZE = 32
internal const val MAX_DRIVING_PRIVILEGES = 20

/**
 * Dropdown option for enum-typed credential claims.
 */
@Serializable
data class EnumOptionDto(
    val value: String,
    val label: String,
)

/**
 * Editable row for ISO mDL `driving_privileges` entries.
 */
@Serializable
data class DrivingPrivilegeRowDto(
    val vehicleCategoryCode: String,
    val issueDate: String = "",
    val expiryDate: String = "",
)

/**
 * Image field value sent between server and browser customizer.
 *
 * When [unmodifiedRef] is non-null and [rawBase64] is null, the server resolves the exact raw
 * image bytes from its System of Record (preserving JPEG2000 `.jp2` bytes verbatim without
 * re-encoding). When [rawBase64] is set, it contains newly uploaded or camera-captured bytes.
 */
@Serializable
data class ImageFieldValueDto(
    val mediaType: String,
    val byteSize: Int,
    val previewUrl: String? = null,
    val rawBase64: String? = null,
    val unmodifiedRef: String? = null,
)

/**
 * Single wire-level data element / claim in a credential draft.
 */
@Serializable
data class ClaimFieldDto(
    val id: String,
    val label: String,
    val type: String, // string, date, datetime, number, boolean, enum, int_enum, string_list, image, driving_privileges
    val mandatory: Boolean,
    val included: Boolean,
    val derived: Boolean = false,
    val value: String? = null,
    val listValue: List<String>? = null,
    val options: List<EnumOptionDto>? = null,
    val imageValue: ImageFieldValueDto? = null,
    val drivingPrivileges: List<DrivingPrivilegeRowDto>? = null,
    val modified: Boolean = false,
)

/**
 * Group of wire-level claims. For ISO mdoc, [id] is the exact mdoc namespace identifier (e.g.
 * `org.iso.18013.5.1`). For SD-JWT VC, [id] is `"claims"` (top-level) or a nested object name
 * such as `"address"` / `"place_of_birth"`.
 */
@Serializable
data class ClaimNamespaceGroupDto(
    val id: String,
    val label: String,
    val fields: List<ClaimFieldDto>,
)

/**
 * Wire-exact editable draft representing only the actual data elements / claims that will be
 * provisioned for one credential issuance.
 */
@Serializable
data class CredentialClaimsDraft(
    val configurationId: String,
    val format: String,
    val docTypeOrVct: String,
    val identityId: String,
    val instanceId: String? = null,
    val usingDefaultRecord: Boolean = false,
    val hasDerivedAgeFields: Boolean = false,
    val derivedAgeAutoSync: Boolean = true,
    val derivedAgeSourceBirthDate: String? = null,
    val groups: List<ClaimNamespaceGroupDto>,
)

/**
 * Resolved image bytes paired with validated MIME type.
 */
data class ResolvedImage(
    val bytes: ByteString,
    val mediaType: String,
)

/**
 * Resolved, validated draft ready to be minted into a credential.
 */
data class ResolvedCredentialDraft(
    val base: CredentialClaimsDraft,
    val resolvedImages: Map<Pair<String, String>, ResolvedImage>,
)

internal fun DocumentAttributeType.toFieldSpec(): Pair<String, List<EnumOptionDto>?> = when (this) {
    is DocumentAttributeType.String -> "string" to null
    is DocumentAttributeType.Date -> "date" to null
    is DocumentAttributeType.DateTime -> "datetime" to null
    is DocumentAttributeType.Number -> "number" to null
    is DocumentAttributeType.Boolean -> "boolean" to null
    is DocumentAttributeType.Picture -> "image" to null
    is DocumentAttributeType.StringOptions -> "enum" to this.options.toOptionDtos()
    is DocumentAttributeType.IntegerOptions -> "int_enum" to this.options.map {
        EnumOptionDto(value = it.value.toString(), label = it.displayName)
    }
    is DocumentAttributeType.ComplexType -> "string" to null
    is DocumentAttributeType.Blob -> "string" to null
}

internal fun List<StringOption>.toOptionDtos(): List<EnumOptionDto> =
    mapNotNull { opt ->
        val v = opt.value ?: return@mapNotNull null
        EnumOptionDto(value = v, label = opt.displayName)
    }

internal fun JsonObject.str(key: String): String? =
    (this[key] as? JsonPrimitive)?.contentOrNull

internal fun JsonObject.intVal(key: String): Int? =
    (this[key] as? JsonPrimitive)?.intOrNull

internal fun JsonObject.boolVal(key: String): Boolean? =
    (this[key] as? JsonPrimitive)?.booleanOrNull

internal fun JsonObject.strList(key: String): List<String>? =
    (this[key] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }

internal fun computeAgeYears(birthDate: LocalDate, atInstant: Instant): Int {
    val today = atInstant.toLocalDateTime(TimeZone.UTC).date
    return birthDate.yearsUntil(today).coerceAtLeast(0)
}

internal fun computeAgeOver(birthDate: LocalDate, thresholdYears: Int, atInstant: Instant): Boolean {
    val today = atInstant.toLocalDateTime(TimeZone.UTC).date
    return birthDate.plus(thresholdYears, DateTimeUnit.YEAR) <= today
}

internal fun computeAgeOverIsoInstant(birthDate: LocalDate, thresholdYears: Int, atInstant: Instant): Boolean {
    val tz = TimeZone.UTC
    return atInstant >= birthDate.atStartOfDayIn(tz).plus(thresholdYears, DateTimeUnit.YEAR, tz)
}

internal fun parseIsoDateOrThrow(raw: String, fieldLabel: String): LocalDate {
    val trimmed = raw.trim()
    return try {
        LocalDate.parse(trimmed)
    } catch (e: IllegalArgumentException) {
        throw IllegalArgumentException("Invalid ISO date (YYYY-MM-DD) for '$fieldLabel': '$trimmed'", e)
    }
}

internal fun parseDateTimeStringOrThrow(raw: String, fieldLabel: String): String {
    val trimmed = raw.trim()
    require(trimmed.isNotEmpty() && trimmed.length <= 64) {
        "Invalid date/time value for '$fieldLabel'"
    }
    return when {
        Regex("^\\d{4}-\\d{2}-\\d{2}$").matches(trimmed) -> {
            parseIsoDateOrThrow(trimmed, fieldLabel)
            "${trimmed}T00:00:00Z"
        }
        trimmed.endsWith("Z", ignoreCase = true) -> {
            val normalized = trimmed.dropLast(1) + "Z"
            try {
                Instant.parse(normalized)
                normalized
            } catch (e: IllegalArgumentException) {
                throw IllegalArgumentException("Invalid date/time for '$fieldLabel': '$trimmed'", e)
            }
        }
        Regex("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}$").matches(trimmed) -> {
            val normalized = "$trimmed:00Z"
            try {
                Instant.parse(normalized)
                normalized
            } catch (e: IllegalArgumentException) {
                throw IllegalArgumentException("Invalid date/time for '$fieldLabel': '$trimmed'", e)
            }
        }
        Regex("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}$").matches(trimmed) -> {
            val normalized = "${trimmed}Z"
            try {
                Instant.parse(normalized)
                normalized
            } catch (e: IllegalArgumentException) {
                throw IllegalArgumentException("Invalid date/time for '$fieldLabel': '$trimmed'", e)
            }
        }
        else -> {
            // Accept RFC 3339 offsets too.
            try {
                Instant.parse(trimmed)
                trimmed
            } catch (e: IllegalArgumentException) {
                throw IllegalArgumentException("Invalid date/time for '$fieldLabel': '$trimmed'", e)
            }
        }
    }
}

internal fun parseDrivingPrivilegesFromJson(arr: JsonArray?): List<DrivingPrivilegeRowDto> {
    if (arr == null) return emptyList()
    return arr.mapNotNull { el ->
        val obj = el as? JsonObject ?: return@mapNotNull null
        val code = obj.str("vehicle_category_code")?.trim().orEmpty()
        if (code.isEmpty()) return@mapNotNull null
        DrivingPrivilegeRowDto(
            vehicleCategoryCode = code,
            issueDate = obj.str("issue_date").orEmpty(),
            expiryDate = obj.str("expiry_date").orEmpty(),
        )
    }
}

internal fun drivingPrivilegesToDataItem(rows: List<DrivingPrivilegeRowDto>): DataItem =
    buildCborArray {
        for (row in rows) {
            add(
                buildCborMap {
                    put("vehicle_category_code", Tstr(row.vehicleCategoryCode.trim()))
                    if (row.issueDate.isNotBlank()) {
                        put("issue_date", parseIsoDateOrThrow(row.issueDate, "driving_privileges.issue_date").toDataItemFullDate())
                    }
                    if (row.expiryDate.isNotBlank()) {
                        put("expiry_date", parseIsoDateOrThrow(row.expiryDate, "driving_privileges.expiry_date").toDataItemFullDate())
                    }
                }
            )
        }
    }

internal fun fieldToMdocDataItem(
    field: ClaimFieldDto,
    groupId: String,
    resolvedImages: Map<Pair<String, String>, ResolvedImage>,
): DataItem {
    return when (field.type) {
        "string", "enum" -> Tstr(field.value.orEmpty())
        "date" -> parseIsoDateOrThrow(field.value.orEmpty(), field.id).toDataItemFullDate()
        "datetime" -> {
            val normalized = parseDateTimeStringOrThrow(field.value.orEmpty(), field.id)
            Instant.parse(normalized).toDataItemDateTimeString()
        }
        "number", "int_enum" -> {
            val num = field.value?.trim()?.toLongOrNull()
                ?: throw IllegalArgumentException("Expected integer value for '${field.id}'")
            require(num >= 0L) { "Value for '${field.id}' must be non-negative" }
            Uint(num.toULong())
        }
        "boolean" -> {
            when (field.value?.trim()?.lowercase()) {
                "true" -> Simple.TRUE
                "false" -> Simple.FALSE
                else -> throw IllegalArgumentException("Expected boolean ('true'/'false') for '${field.id}'")
            }
        }
        "string_list" -> {
            val items = field.listValue ?: emptyList()
            buildCborArray { items.forEach { add(Tstr(it)) } }
        }
        "driving_privileges" -> {
            drivingPrivilegesToDataItem(field.drivingPrivileges ?: emptyList())
        }
        "image" -> {
            val resolved = resolvedImages[groupId to field.id]
                ?: throw IllegalArgumentException("Missing image data for '${field.id}'")
            Bstr(resolved.bytes)
        }
        else -> throw IllegalArgumentException("Unsupported field type '${field.type}' for '${field.id}'")
    }
}

/**
 * Validates a caller-submitted [submittedDraft] strictly against the schema defined in [baseDraft],
 * resolves image bytes (either from [SystemOfRecordStore] when unmodified or validated base64 upload),
 * enforces mandatory fields, rejects unknown groups/fields, and recomputes derived age assertions
 * when `derivedAgeAutoSync` is enabled.
 *
 * @throws IllegalArgumentException if any validation check fails.
 */
suspend fun validateAndResolveDraft(
    baseDraft: CredentialClaimsDraft,
    submittedDraft: CredentialClaimsDraft?,
    systemOfRecordStore: SystemOfRecordStore,
    now: Instant,
    recomputeDerivedAge: (fieldsByGroup: Map<String, MutableMap<String, ClaimFieldDto>>, birthDate: LocalDate, now: Instant) -> Unit,
): ResolvedCredentialDraft {
    val workingAutoSync = submittedDraft?.derivedAgeAutoSync ?: baseDraft.derivedAgeAutoSync
    val workingGroups = baseDraft.groups.map { baseGroup ->
        baseGroup.id to baseGroup.fields.associateBy { it.id }.toMutableMap()
    }.toMap(linkedMapOf())

    if (submittedDraft != null) {
        require(submittedDraft.configurationId == baseDraft.configurationId) {
            "Draft configurationId mismatch"
        }
        val baseGroupsById = baseDraft.groups.associateBy { it.id }
        for (subGroup in submittedDraft.groups) {
            val baseGroup = baseGroupsById[subGroup.id]
                ?: throw IllegalArgumentException("Unknown claim group '${subGroup.id}'")
            val baseFieldsById = baseGroup.fields.associateBy { it.id }
            val targetMap = workingGroups.getValue(subGroup.id)
            for (subField in subGroup.fields) {
                val baseField = baseFieldsById[subField.id]
                    ?: throw IllegalArgumentException("Unknown claim '${subField.id}' in group '${subGroup.id}'")
                val included = if (baseField.mandatory) true else subField.included
                if (!included) {
                    targetMap[subField.id] = baseField.copy(included = false)
                    continue
                }
                val merged = validateSingleField(baseField, subField)
                targetMap[subField.id] = merged
            }
        }
    }

    // Recompute derived age fields if auto-sync is enabled and a birth date is present.
    if (baseDraft.hasDerivedAgeFields && workingAutoSync) {
        val dobStr = findBirthDate(workingGroups) ?: submittedDraft?.derivedAgeSourceBirthDate
            ?: baseDraft.derivedAgeSourceBirthDate
        if (!dobStr.isNullOrBlank()) {
            val dob = parseIsoDateOrThrow(dobStr, "birth_date")
            recomputeDerivedAge(workingGroups, dob, now)
        }
    }

    // Validate mandatory presence and resolve all included image fields.
    val resolvedImages = mutableMapOf<Pair<String, String>, ResolvedImage>()
    val finalGroups = baseDraft.groups.map { baseGroup ->
        val fieldMap = workingGroups.getValue(baseGroup.id)
        val orderedFields = baseGroup.fields.map { baseField ->
            val field = fieldMap.getValue(baseField.id)
            if (field.mandatory && !field.included) {
                throw IllegalArgumentException("Mandatory claim '${field.id}' must be included")
            }
            if (field.included) {
                when (field.type) {
                    "string", "enum" -> {
                        if (field.mandatory && field.value.isNullOrBlank()) {
                            throw IllegalArgumentException("Mandatory claim '${field.id}' cannot be blank")
                        }
                    }
                    "date" -> {
                        if (field.mandatory || !field.value.isNullOrBlank()) {
                            parseIsoDateOrThrow(field.value.orEmpty(), field.id)
                        }
                    }
                    "datetime" -> {
                        if (field.mandatory || !field.value.isNullOrBlank()) {
                            parseDateTimeStringOrThrow(field.value.orEmpty(), field.id)
                        }
                    }
                    "number", "int_enum" -> {
                        if (field.mandatory || !field.value.isNullOrBlank()) {
                            val num = field.value?.trim()?.toLongOrNull()
                                ?: throw IllegalArgumentException("Claim '${field.id}' must be an integer")
                            require(num in 0L..10_000_000L) {
                                "Claim '${field.id}' integer value out of range"
                            }
                        }
                    }
                    "boolean" -> {
                        if (field.mandatory || !field.value.isNullOrBlank()) {
                            val b = field.value?.trim()?.lowercase()
                            require(b == "true" || b == "false") {
                                "Claim '${field.id}' must be 'true' or 'false'"
                            }
                        }
                    }
                    "image" -> {
                        val img = field.imageValue
                        if (img == null) {
                            if (field.mandatory) {
                                throw IllegalArgumentException("Mandatory image claim '${field.id}' is missing")
                            }
                        } else {
                            resolvedImages[baseGroup.id to field.id] =
                                resolveImageField(field.id, img, baseDraft.identityId, systemOfRecordStore)
                        }
                    }
                    "driving_privileges" -> {
                        val rows = field.drivingPrivileges ?: emptyList()
                        require(rows.size <= MAX_DRIVING_PRIVILEGES) {
                            "Too many driving privileges (max $MAX_DRIVING_PRIVILEGES)"
                        }
                        for (row in rows) {
                            require(row.vehicleCategoryCode.trim().isNotEmpty() && row.vehicleCategoryCode.length <= 16) {
                                "Invalid vehicle_category_code in driving_privileges"
                            }
                            if (row.issueDate.isNotBlank()) {
                                parseIsoDateOrThrow(row.issueDate, "driving_privileges.issue_date")
                            }
                            if (row.expiryDate.isNotBlank()) {
                                parseIsoDateOrThrow(row.expiryDate, "driving_privileges.expiry_date")
                            }
                        }
                    }
                }
            }
            field
        }
        baseGroup.copy(fields = orderedFields)
    }

    val updatedDraft = baseDraft.copy(
        derivedAgeAutoSync = workingAutoSync,
        derivedAgeSourceBirthDate = submittedDraft?.derivedAgeSourceBirthDate ?: baseDraft.derivedAgeSourceBirthDate,
        groups = finalGroups,
    )
    return ResolvedCredentialDraft(base = updatedDraft, resolvedImages = resolvedImages)
}

private fun findBirthDate(groups: Map<String, MutableMap<String, ClaimFieldDto>>): String? {
    for (fields in groups.values) {
        fields["birth_date"]?.takeIf { it.included && !it.value.isNullOrBlank() }?.value?.let { return it }
        fields["birthdate"]?.takeIf { it.included && !it.value.isNullOrBlank() }?.value?.let { return it }
    }
    return null
}

private fun validateSingleField(baseField: ClaimFieldDto, subField: ClaimFieldDto): ClaimFieldDto {
    return when (baseField.type) {
        "string" -> {
            val v = subField.value.orEmpty()
            require(v.length <= MAX_DRAFT_STRING_LENGTH) {
                "Field '${baseField.id}' exceeds maximum length of $MAX_DRAFT_STRING_LENGTH characters"
            }
            baseField.copy(included = true, value = v, modified = v != baseField.value)
        }
        "date" -> {
            val v = subField.value.orEmpty().trim()
            if (v.isNotEmpty() || baseField.mandatory) {
                parseIsoDateOrThrow(v, baseField.id)
            }
            baseField.copy(included = true, value = v, modified = v != baseField.value)
        }
        "datetime" -> {
            val v = subField.value.orEmpty().trim()
            if (v.isNotEmpty() || baseField.mandatory) {
                parseDateTimeStringOrThrow(v, baseField.id)
            }
            baseField.copy(included = true, value = v, modified = v != baseField.value)
        }
        "number" -> {
            val v = subField.value.orEmpty().trim()
            if (v.isNotEmpty() || baseField.mandatory) {
                val parsed = v.toLongOrNull()
                    ?: throw IllegalArgumentException("Field '${baseField.id}' must be an integer")
                require(parsed in 0L..10_000_000L) {
                    "Field '${baseField.id}' integer value out of range"
                }
            }
            baseField.copy(included = true, value = v, modified = v != baseField.value)
        }
        "boolean" -> {
            val v = subField.value.orEmpty().trim().lowercase()
            require(v == "true" || v == "false") {
                "Field '${baseField.id}' must be 'true' or 'false'"
            }
            baseField.copy(included = true, value = v, modified = v != baseField.value)
        }
        "enum", "int_enum" -> {
            val v = subField.value.orEmpty().trim()
            val allowed = baseField.options?.map { it.value }?.toSet()
            if (v.isNotEmpty() || baseField.mandatory) {
                require(allowed == null || v in allowed) {
                    "Invalid option '$v' for field '${baseField.id}'"
                }
            }
            baseField.copy(included = true, value = v, modified = v != baseField.value)
        }
        "string_list" -> {
            val list = (subField.listValue ?: emptyList()).map { it.trim() }.filter { it.isNotEmpty() }
            require(list.size <= MAX_DRAFT_LIST_SIZE) {
                "Field '${baseField.id}' exceeds maximum list size of $MAX_DRAFT_LIST_SIZE"
            }
            list.forEach {
                require(it.length <= 256) { "Item in '${baseField.id}' exceeds 256 characters" }
            }
            baseField.copy(included = true, listValue = list, modified = list != baseField.listValue)
        }
        "driving_privileges" -> {
            val rows = subField.drivingPrivileges ?: emptyList()
            require(rows.size <= MAX_DRIVING_PRIVILEGES) {
                "Too many driving privileges (max $MAX_DRIVING_PRIVILEGES)"
            }
            val cleaned = rows.map { row ->
                DrivingPrivilegeRowDto(
                    vehicleCategoryCode = row.vehicleCategoryCode.trim(),
                    issueDate = row.issueDate.trim(),
                    expiryDate = row.expiryDate.trim(),
                )
            }
            baseField.copy(
                included = true,
                drivingPrivileges = cleaned,
                modified = cleaned != baseField.drivingPrivileges,
            )
        }
        "image" -> {
            val img = subField.imageValue
            if (img == null) {
                baseField.copy(included = true, imageValue = baseField.imageValue)
            } else {
                // Prevent arbitrary cross-identity unmodifiedRef spoofing.
                val safeImg = if (img.rawBase64 != null) {
                    img.copy(unmodifiedRef = null)
                } else {
                    img.copy(unmodifiedRef = baseField.imageValue?.unmodifiedRef)
                }
                baseField.copy(included = true, imageValue = safeImg, modified = img.rawBase64 != null)
            }
        }
        else -> throw IllegalArgumentException("Unsupported field type '${baseField.type}'")
    }
}

private suspend fun resolveImageField(
    fieldId: String,
    img: ImageFieldValueDto,
    identityId: String,
    systemOfRecordStore: SystemOfRecordStore,
): ResolvedImage {
    val rawB64 = img.rawBase64
    if (!rawB64.isNullOrBlank()) {
        // Reject oversized base64 strings before decoding.
        val maxB64Len = (SystemOfRecordStore.MAX_IMAGE_BYTES * 4) / 3 + 16
        require(rawB64.length <= maxB64Len) {
            "Image '$fieldId' exceeds maximum size of ${SystemOfRecordStore.MAX_IMAGE_BYTES} bytes"
        }
        val bytes = try {
            rawB64.filterNot { it.isWhitespace() }.fromBase64()
        } catch (e: IllegalArgumentException) {
            throw IllegalArgumentException("Invalid base64 image data for '$fieldId'", e)
        }
        require(bytes.size in 4..SystemOfRecordStore.MAX_IMAGE_BYTES) {
            "Image '$fieldId' exceeds maximum size of ${SystemOfRecordStore.MAX_IMAGE_BYTES} bytes"
        }
        val detectedMime = SystemOfRecordStore.detectSupportedImageMime(bytes.toByteArray())
            ?: throw IllegalArgumentException(
                "Unsupported image format for '$fieldId' (expected JPEG, PNG, WebP, or JPEG2000 .jp2/.j2k)"
            )
        return ResolvedImage(bytes = bytes, mediaType = detectedMime)
    }
    if (img.unmodifiedRef != null) {
        if (img.unmodifiedRef == "identity_portrait:$identityId") {
            val (raw, mime) = systemOfRecordStore.getPortraitRaw(identityId)
                ?: throw IllegalArgumentException("Portrait for identity '$identityId' not found")
            return ResolvedImage(bytes = raw, mediaType = mime)
        }
        if (img.unmodifiedRef == "identity_signature:$identityId") {
            val (raw, mime) = systemOfRecordStore.getSignatureRaw(identityId)
                ?: throw IllegalArgumentException("Signature for identity '$identityId' not found")
            return ResolvedImage(bytes = raw, mediaType = mime)
        }
    }
    throw IllegalArgumentException("Missing image bytes for '$fieldId'")
}

internal fun DataItem.toSafeJsonElement(): JsonElement = when (this) {
    is Tstr -> JsonPrimitive(asTstr)
    is Uint -> JsonPrimitive(value.toLong())
    is Simple -> when (this) {
        Simple.TRUE -> JsonPrimitive(true)
        Simple.FALSE -> JsonPrimitive(false)
        else -> JsonPrimitive(toString())
    }
    else -> JsonPrimitive(toString())
}

internal fun imageToDataUri(bytes: ByteString, mediaType: String): String =
    "data:$mediaType;base64,${bytes.toBase64()}"

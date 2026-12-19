@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import kotlinx.datetime.LocalDate
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.jpeg2000.decodeJpeg2000ToBufferedImage
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import org.multipaz.util.fromBase64
import org.multipaz.util.toBase64
import java.io.ByteArrayOutputStream
import java.util.UUID
import javax.imageio.ImageIO
import kotlin.time.Clock

/** Thrown when attempting to create an identity with an ID that already exists (case-insensitive). */
class DuplicateIdentityException(message: String) : RuntimeException(message)

/** Thrown when an identity ID does not exist in the System of Record. */
class IdentityNotFoundException(message: String) : RuntimeException(message)

/**
 * Stored identity record in the built-in System of Record.
 *
 * The schema mirrors the legacy `multipaz-records-server` layout (`core` + per-scope `records`
 * instances) so `/admin` identity management operates directly on this store.
 */
@Serializable
data class IdentityRecord(
    val id: String,
    val builtIn: Boolean = false,
    val portraitResource: String? = null,
    val portraitBase64: String? = null,
    val portraitMediaType: String = "image/jpeg",
    val signatureResource: String? = null,
    val signatureBase64: String? = null,
    val signatureMediaType: String = "image/jpeg",
    val core: JsonObject,
    val records: Map<String, Map<String, JsonObject>> = emptyMap(),
) {
    /** Human-readable full name derived from `core.given_name` and `core.family_name`. */
    val displayName: String
        get() {
            val given = core["given_name"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
            val family = core["family_name"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
            return "$given $family".trim().ifEmpty { id }
        }
}

/**
 * Public summary of one identity returned to `/issuer` and `/issuer/authorize`.
 */
@Serializable
data class IdentitySummaryDto(
    val id: String,
    val builtIn: Boolean,
    val displayName: String,
    val givenName: String,
    val familyName: String,
    val birthDate: String,
    val portraitUrl: String?,
    val portraitMediaType: String,
    val portraitByteSize: Int,
    val signatureUrl: String? = null,
    val signatureMediaType: String? = null,
    val signatureByteSize: Int = 0,
    val availableScopes: List<String>,
    val instancesByScope: Map<String, List<IdentityInstanceSummaryDto>>,
)

/**
 * Public summary for a single record instance under a scope (e.g., two payment cards).
 */
@Serializable
data class IdentityInstanceSummaryDto(
    val instanceId: String,
    val title: String,
)

/**
 * Structured address payload accepted when creating or updating a System of Record identity via
 * `/api/admin/identities`.
 */
@Serializable
data class AdminAddressInputDto(
    val formatted: String? = null,
    val street: String? = null,
    val houseNumber: String? = null,
    val unit: String? = null,
    val locality: String? = null,
    val region: String? = null,
    val postalCode: String? = null,
    val country: String? = null,
    val usCountyCode: String? = null,
)

/**
 * Request body for creating or updating a custom identity via `/api/admin/identities`.
 */
@Serializable
data class UpsertIdentityRequestDto(
    val id: String? = null,
    val givenName: String,
    val familyName: String,
    val birthDate: String,
    val sex: Int? = null,
    val birthPlace: String? = null,
    val portraitCaptureDate: String? = null,
    val nationality: List<String> = emptyList(),
    val utopiaIdNumber: String? = null,
    val givenNameUnicode: String? = null,
    val familyNameUnicode: String? = null,
    val address: AdminAddressInputDto? = null,
    val portraitBase64: String? = null,
    val clearPortrait: Boolean = false,
    val signatureBase64: String? = null,
    val clearSignature: Boolean = false,
)

/**
 * Full identity record view returned to `/admin` (including raw `core` attributes, portrait/signature
 * metadata, and per-scope record instances).
 */
@Serializable
data class AdminIdentityDto(
    val id: String,
    val builtIn: Boolean,
    val displayName: String,
    val core: JsonObject,
    val portraitUrl: String? = null,
    val portraitMediaType: String? = null,
    val portraitByteSize: Int = 0,
    val signatureUrl: String? = null,
    val signatureMediaType: String? = null,
    val signatureByteSize: Int = 0,
    val availableScopes: List<String>,
    val instancesByScope: Map<String, List<IdentityInstanceSummaryDto>>,
)

/**
 * Result of decoding an image into browser-renderable preview bytes.
 */
data class DecodedImagePreview(
    val mediaType: String,
    val bytes: ByteString,
)

/**
 * SQLite-backed System of Record supporting both the 7 seeded built-in personas and dynamic
 * identity CRUD exposed in `/admin`.
 */
class SystemOfRecordStore private constructor(
    private val table: StorageTable,
    private val clock: Clock,
) {
    private val mutex = Mutex()
    private val identities = linkedMapOf<String, IdentityRecord>()
    private val rawPortraitCache = mutableMapOf<String, Pair<ByteString, String>>()
    private val previewPortraitCache = mutableMapOf<String, DecodedImagePreview>()
    private val rawSignatureCache = mutableMapOf<String, Pair<ByteString, String>>()
    private val previewSignatureCache = mutableMapOf<String, DecodedImagePreview>()

    private suspend fun loadAllAndSeed() {
        val existingRows = table.enumerateWithData()
        for ((id, bytes) in existingRows) {
            val record = json.decodeFromString(IdentityRecord.serializer(), bytes.toByteArray().decodeToString())
            identities[id] = record
        }
        val seedJson = SystemOfRecordStore::class.java
            .getResourceAsStream(DEFAULT_IDENTITIES_RESOURCE)
            ?.bufferedReader(Charsets.UTF_8)
            ?.use { it.readText() }
            ?: throw IllegalStateException("Missing bundled resource $DEFAULT_IDENTITIES_RESOURCE")
        val seedList = json.decodeFromString(ListSerializer(IdentityRecord.serializer()), seedJson)
        for (seed in seedList) {
            val existing = identities[seed.id]
            if (existing == null) {
                val encoded = ByteString(json.encodeToString(IdentityRecord.serializer(), seed).encodeToByteArray())
                table.insert(key = seed.id, data = encoded)
                identities[seed.id] = seed
            } else if (existing.builtIn && existing != seed) {
                // Keep built-in seed records synced across upgrades while preserving custom identities.
                val encoded = ByteString(json.encodeToString(IdentityRecord.serializer(), seed).encodeToByteArray())
                table.update(key = seed.id, data = encoded)
                identities[seed.id] = seed
                clearImageCachesLocked(seed.id)
            }
        }
    }

    private fun clearImageCachesLocked(identityId: String) {
        rawPortraitCache.remove(identityId)
        previewPortraitCache.remove(identityId)
        rawSignatureCache.remove(identityId)
        previewSignatureCache.remove(identityId)
    }

    private fun buildScopeMetadata(record: IdentityRecord): Pair<List<String>, Map<String, List<IdentityInstanceSummaryDto>>> {
        val instances = record.records.mapValues { (scope, map) ->
            map.entries.map { (instanceId, obj) ->
                val title = obj["instance_title"]?.jsonPrimitive?.contentOrNull?.takeIf { it.isNotBlank() }
                    ?: "$scope ($instanceId)"
                IdentityInstanceSummaryDto(instanceId = instanceId, title = title)
            }
        }
        val scopesWithCore = buildSet {
            add("core")
            record.records.forEach { (scope, map) ->
                if (map.isNotEmpty()) add(scope)
            }
        }.sorted()
        return scopesWithCore to instances
    }

    /**
     * Lists all identities in stable order (built-in personas first, then dynamic additions).
     */
    suspend fun listIdentityRecords(): List<IdentityRecord> = mutex.withLock {
        val builtIns = identities.values.filter { it.builtIn }
        val custom = identities.values.filterNot { it.builtIn }.sortedBy { it.displayName.lowercase() }
        builtIns + custom
    }

    /**
     * Lists public summary DTOs for all identities.
     */
    suspend fun listIdentitySummaries(): List<IdentitySummaryDto> {
        val records = listIdentityRecords()
        return records.map { record ->
            val rawPortrait = getPortraitRaw(record.id)
            val rawSignature = getSignatureRaw(record.id)
            val (scopesWithCore, instances) = buildScopeMetadata(record)
            IdentitySummaryDto(
                id = record.id,
                builtIn = record.builtIn,
                displayName = record.displayName,
                givenName = record.core["given_name"]?.jsonPrimitive?.contentOrNull.orEmpty(),
                familyName = record.core["family_name"]?.jsonPrimitive?.contentOrNull.orEmpty(),
                birthDate = record.core["birth_date"]?.jsonPrimitive?.contentOrNull.orEmpty(),
                portraitUrl = if (rawPortrait != null) "/api/issuer/identities/${record.id}/portrait" else null,
                portraitMediaType = rawPortrait?.second ?: record.portraitMediaType,
                portraitByteSize = rawPortrait?.first?.size ?: 0,
                signatureUrl = if (rawSignature != null) "/api/issuer/identities/${record.id}/signature" else null,
                signatureMediaType = rawSignature?.second,
                signatureByteSize = rawSignature?.first?.size ?: 0,
                availableScopes = scopesWithCore,
                instancesByScope = instances,
            )
        }
    }

    /**
     * Lists full [AdminIdentityDto] views (including `core` attributes, portrait, and signature
     * metadata) for `/admin`.
     */
    suspend fun listAdminIdentities(): List<AdminIdentityDto> =
        listIdentityRecords().map { toAdminDto(it) }

    private suspend fun toAdminDto(record: IdentityRecord): AdminIdentityDto {
        val rawPortrait = getPortraitRaw(record.id)
        val rawSignature = getSignatureRaw(record.id)
        val (scopesWithCore, instances) = buildScopeMetadata(record)
        return AdminIdentityDto(
            id = record.id,
            builtIn = record.builtIn,
            displayName = record.displayName,
            core = record.core,
            portraitUrl = if (rawPortrait != null) "/api/issuer/identities/${record.id}/portrait" else null,
            portraitMediaType = rawPortrait?.second,
            portraitByteSize = rawPortrait?.first?.size ?: 0,
            signatureUrl = if (rawSignature != null) "/api/issuer/identities/${record.id}/signature" else null,
            signatureMediaType = rawSignature?.second,
            signatureByteSize = rawSignature?.first?.size ?: 0,
            availableScopes = scopesWithCore,
            instancesByScope = instances,
        )
    }

    /**
     * Creates a new custom identity record after validating all core attributes and image payloads.
     *
     * @throws DuplicateIdentityException if an explicit [UpsertIdentityRequestDto.id] collides
     *   case-insensitively with an existing identity.
     * @throws IllegalArgumentException if any attribute, image, or limit check fails.
     */
    suspend fun createIdentity(req: UpsertIdentityRequestDto): AdminIdentityDto {
        val core = buildValidatedCoreObject(req)
        val given = core["given_name"]!!.jsonPrimitive.contentOrNull.orEmpty()
        val family = core["family_name"]!!.jsonPrimitive.contentOrNull.orEmpty()
        val validatedPortrait = req.portraitBase64?.takeIf { it.isNotBlank() }?.let {
            validateAndNormalizeImage("portrait", it)
        }
        val validatedSignature = req.signatureBase64?.takeIf { it.isNotBlank() }?.let {
            validateAndNormalizeImage("signature", it)
        }

        val explicitId = req.id?.trim()?.takeIf { it.isNotEmpty() }
        if (explicitId != null) {
            require(ID_REGEX.matches(explicitId)) {
                "Identity id must match [a-zA-Z0-9_-]{1,64}"
            }
        }

        val created = mutex.withLock {
            val customCount = identities.values.count { !it.builtIn }
            require(customCount < MAX_CUSTOM_IDENTITIES) {
                "Maximum number of custom identities ($MAX_CUSTOM_IDENTITIES) reached"
            }
            val resolvedId = if (explicitId != null) {
                if (identities.keys.any { it.equals(explicitId, ignoreCase = true) }) {
                    throw DuplicateIdentityException("Identity '$explicitId' already exists")
                }
                explicitId
            } else {
                generateUniqueIdentityIdLocked(given, family)
            }
            val record = IdentityRecord(
                id = resolvedId,
                builtIn = false,
                portraitResource = null,
                portraitBase64 = validatedPortrait?.first,
                portraitMediaType = validatedPortrait?.second ?: "image/jpeg",
                signatureResource = null,
                signatureBase64 = validatedSignature?.first,
                signatureMediaType = validatedSignature?.second ?: "image/jpeg",
                core = core,
                records = emptyMap(),
            )
            val encoded = ByteString(json.encodeToString(IdentityRecord.serializer(), record).encodeToByteArray())
            require(encoded.size <= MAX_IDENTITY_JSON_BYTES) {
                "Identity record exceeds maximum size of $MAX_IDENTITY_JSON_BYTES bytes"
            }
            table.insert(key = resolvedId, data = encoded)
            identities[resolvedId] = record
            clearImageCachesLocked(resolvedId)
            record
        }
        return toAdminDto(created)
    }

    /**
     * Updates an existing non-built-in identity record, preserving its per-scope `records`.
     *
     * @throws IdentityNotFoundException if [existingId] does not exist.
     * @throws IllegalArgumentException if [existingId] is built-in or any field/image is invalid.
     */
    suspend fun updateIdentity(existingId: String, req: UpsertIdentityRequestDto): AdminIdentityDto {
        val core = buildValidatedCoreObject(req)
        val newPortrait = req.portraitBase64?.takeIf { it.isNotBlank() }?.let {
            validateAndNormalizeImage("portrait", it)
        }
        val newSignature = req.signatureBase64?.takeIf { it.isNotBlank() }?.let {
            validateAndNormalizeImage("signature", it)
        }

        val updated = mutex.withLock {
            val existing = identities[existingId]
                ?: throw IdentityNotFoundException("Identity '$existingId' not found")
            require(!existing.builtIn) { "Built-in identity '$existingId' cannot be modified" }
            val (portraitB64, portraitMime) = when {
                newPortrait != null -> newPortrait
                req.clearPortrait -> null to "image/jpeg"
                else -> existing.portraitBase64 to existing.portraitMediaType
            }
            val (signatureB64, signatureMime) = when {
                newSignature != null -> newSignature
                req.clearSignature -> null to "image/jpeg"
                else -> existing.signatureBase64 to existing.signatureMediaType
            }
            val record = existing.copy(
                builtIn = false,
                portraitResource = null,
                portraitBase64 = portraitB64,
                portraitMediaType = portraitMime,
                signatureResource = null,
                signatureBase64 = signatureB64,
                signatureMediaType = signatureMime,
                core = core,
            )
            val encoded = ByteString(json.encodeToString(IdentityRecord.serializer(), record).encodeToByteArray())
            require(encoded.size <= MAX_IDENTITY_JSON_BYTES) {
                "Identity record exceeds maximum size of $MAX_IDENTITY_JSON_BYTES bytes"
            }
            table.update(key = existingId, data = encoded)
            identities[existingId] = record
            clearImageCachesLocked(existingId)
            record
        }
        return toAdminDto(updated)
    }

    private fun generateUniqueIdentityIdLocked(given: String, family: String): String {
        val rawSlug = "${given}_${family}"
            .lowercase()
            .replace(Regex("[^a-z0-9]+"), "_")
            .trim('_')
            .take(48)
            .trim('_')
        val base = if (rawSlug.isEmpty()) {
            "identity_${UUID.randomUUID().toString().replace("-", "").take(8)}"
        } else {
            rawSlug
        }
        if (identities.keys.none { it.equals(base, ignoreCase = true) }) {
            return base
        }
        var suffix = 2
        while (identities.keys.any { it.equals("${base}_$suffix", ignoreCase = true) }) {
            suffix++
        }
        return "${base}_$suffix"
    }

    /**
     * Returns the [IdentityRecord] for [id], or `null` if unknown.
     */
    suspend fun getIdentity(id: String): IdentityRecord? = mutex.withLock {
        identities[id]
    }

    /**
     * Inserts or updates a dynamic identity record.
     *
     * @throws IllegalArgumentException if [record] id is invalid or exceeds storage limits.
     */
    suspend fun putIdentity(record: IdentityRecord) {
        require(ID_REGEX.matches(record.id)) {
            "Identity id must match [a-zA-Z0-9_-]{1,64}"
        }
        val encoded = ByteString(json.encodeToString(IdentityRecord.serializer(), record).encodeToByteArray())
        require(encoded.size <= MAX_IDENTITY_JSON_BYTES) {
            "Identity record exceeds maximum size of $MAX_IDENTITY_JSON_BYTES bytes"
        }
        mutex.withLock {
            if (identities.containsKey(record.id)) {
                table.update(key = record.id, data = encoded)
            } else {
                table.insert(key = record.id, data = encoded)
            }
            identities[record.id] = record
            clearImageCachesLocked(record.id)
        }
    }

    /**
     * Deletes a non-built-in identity record.
     *
     * @throws IllegalArgumentException if [id] is a built-in identity.
     * @throws IdentityNotFoundException if [id] does not exist.
     */
    suspend fun deleteIdentity(id: String) {
        mutex.withLock {
            val existing = identities[id] ?: throw IdentityNotFoundException("Identity '$id' not found")
            require(!existing.builtIn) { "Built-in identity '$id' cannot be deleted" }
            table.delete(key = id)
            identities.remove(id)
            clearImageCachesLocked(id)
        }
    }

    /**
     * Returns the exact raw portrait bytes and MIME type for [identityId] (preserving raw
     * JPEG2000 `.jp2` bytes verbatim without re-encoding).
     */
    suspend fun getPortraitRaw(identityId: String): Pair<ByteString, String>? =
        loadRawImage(
            identityId = identityId,
            cache = rawPortraitCache,
            base64Selector = { it.portraitBase64 },
            resourceSelector = { it.portraitResource },
            mimeSelector = { it.portraitMediaType },
        )

    /**
     * Returns browser-renderable preview bytes for [identityId]'s portrait (decoding JPEG2000
     * to PNG via `:multipaz-jpeg2000` while caching the result).
     */
    suspend fun getPortraitPreview(identityId: String): DecodedImagePreview? =
        loadImagePreview(
            identityId = identityId,
            cache = previewPortraitCache,
            rawLoader = { getPortraitRaw(identityId) },
        )

    /**
     * Returns the exact raw signature / usual mark bytes and MIME type for [identityId].
     */
    suspend fun getSignatureRaw(identityId: String): Pair<ByteString, String>? =
        loadRawImage(
            identityId = identityId,
            cache = rawSignatureCache,
            base64Selector = { it.signatureBase64 },
            resourceSelector = { it.signatureResource },
            mimeSelector = { it.signatureMediaType },
        )

    /**
     * Returns browser-renderable preview bytes for [identityId]'s signature / usual mark.
     */
    suspend fun getSignaturePreview(identityId: String): DecodedImagePreview? =
        loadImagePreview(
            identityId = identityId,
            cache = previewSignatureCache,
            rawLoader = { getSignatureRaw(identityId) },
        )

    private suspend fun loadRawImage(
        identityId: String,
        cache: MutableMap<String, Pair<ByteString, String>>,
        base64Selector: (IdentityRecord) -> String?,
        resourceSelector: (IdentityRecord) -> String?,
        mimeSelector: (IdentityRecord) -> String,
    ): Pair<ByteString, String>? {
        mutex.withLock {
            cache[identityId]?.let { return it }
            val record = identities[identityId] ?: return null
            val b64 = base64Selector(record)
            val resName = resourceSelector(record)
            val fallbackMime = mimeSelector(record)
            val loaded = when {
                b64 != null -> {
                    val bytes = b64.fromBase64()
                    val mime = detectSupportedImageMime(bytes.toByteArray()) ?: fallbackMime
                    bytes to mime
                }
                resName != null -> {
                    require(SAFE_RESOURCE_NAME.matches(resName)) { "Invalid image resource name" }
                    val stream = SystemOfRecordStore::class.java
                        .getResourceAsStream("$IDENTITIES_RESOURCE_DIR/$resName")
                        ?: return null
                    val raw = ByteString(stream.use { it.readAllBytes() })
                    val mime = detectSupportedImageMime(raw.toByteArray()) ?: fallbackMime
                    raw to mime
                }
                else -> return null
            }
            cache[identityId] = loaded
            return loaded
        }
    }

    private suspend fun loadImagePreview(
        identityId: String,
        cache: MutableMap<String, DecodedImagePreview>,
        rawLoader: suspend () -> Pair<ByteString, String>?,
    ): DecodedImagePreview? {
        mutex.withLock {
            cache[identityId]?.let { return it }
        }
        val (raw, mime) = rawLoader() ?: return null
        val preview = if (isJpeg2000Mime(mime)) {
            decodeJpeg2000Preview(raw)
        } else {
            DecodedImagePreview(mediaType = mime, bytes = raw)
        }
        mutex.withLock {
            cache[identityId] = preview
        }
        return preview
    }

    companion object {
        const val MAX_IMAGE_BYTES = 2 * 1024 * 1024
        const val MAX_CUSTOM_IDENTITIES = 200
        private const val MAX_PREVIEW_DIMENSION = 2048
        private const val MAX_IDENTITY_JSON_BYTES = 6 * 1024 * 1024
        private const val MAX_NAME_LENGTH = 128
        private const val MAX_FIELD_LENGTH = 256
        private const val MAX_NATIONALITIES = 10
        private const val IDENTITIES_RESOURCE_DIR = "/issuer/identities"
        private const val DEFAULT_IDENTITIES_RESOURCE = "$IDENTITIES_RESOURCE_DIR/default_identities.json"
        private val ID_REGEX = Regex("^[a-zA-Z0-9_-]{1,64}$")
        private val SAFE_RESOURCE_NAME = Regex("^[a-zA-Z0-9._-]{1,64}$")
        private val ALLOWED_SEX_CODES = setOf(0, 1, 2, 9)
        private val JP2_SIGNATURE = byteArrayOf(
            0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20, 0x0D, 0x0A, 0x87.toByte(), 0x0A,
        )
        private val J2K_SOC_SIGNATURE = byteArrayOf(0xFF.toByte(), 0x4F, 0xFF.toByte(), 0x51)

        private val json = Json { ignoreUnknownKeys = false }

        private val tableSpec = StorageTableSpec(
            name = "issuer_identities",
            supportPartitions = false,
            supportExpiration = false,
        )

        private fun requireOptionalText(label: String, value: String?): String? {
            val trimmed = value?.trim()?.takeIf { it.isNotEmpty() } ?: return null
            require(trimmed.length <= MAX_FIELD_LENGTH) {
                "$label must be at most $MAX_FIELD_LENGTH characters"
            }
            return trimmed
        }

        private fun validateAndNormalizeImage(label: String, rawBase64: String): Pair<String, String> {
            val maxB64Len = (MAX_IMAGE_BYTES * 4) / 3 + 16
            require(rawBase64.length <= maxB64Len) {
                "Image '$label' exceeds maximum size of $MAX_IMAGE_BYTES bytes"
            }
            val cleaned = rawBase64.filterNot { it.isWhitespace() }
            val bytes = try {
                cleaned.fromBase64()
            } catch (e: IllegalArgumentException) {
                throw IllegalArgumentException("Invalid base64 image data for '$label'", e)
            }
            require(bytes.size in 4..MAX_IMAGE_BYTES) {
                "Image '$label' must be between 4 and $MAX_IMAGE_BYTES bytes"
            }
            val mime = detectSupportedImageMime(bytes.toByteArray())
                ?: throw IllegalArgumentException(
                    "Unsupported image format for '$label' (expected JPEG, PNG, WebP, or JPEG2000 .jp2/.j2k)"
                )
            if (isJpeg2000Mime(mime)) {
                decodeJpeg2000Preview(bytes)
            }
            return bytes.toBase64() to mime
        }

        private fun buildValidatedCoreObject(req: UpsertIdentityRequestDto): JsonObject {
            val givenName = req.givenName.trim()
            val familyName = req.familyName.trim()
            require(givenName.length in 1..MAX_NAME_LENGTH) {
                "givenName must be between 1 and $MAX_NAME_LENGTH characters"
            }
            require(familyName.length in 1..MAX_NAME_LENGTH) {
                "familyName must be between 1 and $MAX_NAME_LENGTH characters"
            }
            val birthDateStr = req.birthDate.trim()
            try {
                LocalDate.parse(birthDateStr)
            } catch (_: IllegalArgumentException) {
                throw IllegalArgumentException("birthDate must be a valid ISO-8601 date (YYYY-MM-DD)")
            }
            val sex = req.sex
            if (sex != null) {
                require(sex in ALLOWED_SEX_CODES) {
                    "sex must be one of 0 (not known), 1 (male), 2 (female), or 9 (not applicable)"
                }
            }
            val portraitCaptureDate = req.portraitCaptureDate?.trim()?.takeIf { it.isNotEmpty() }
            if (portraitCaptureDate != null) {
                try {
                    LocalDate.parse(portraitCaptureDate)
                } catch (_: IllegalArgumentException) {
                    throw IllegalArgumentException("portraitCaptureDate must be a valid ISO-8601 date (YYYY-MM-DD)")
                }
            }
            val birthPlace = requireOptionalText("birthPlace", req.birthPlace)
            val utopiaIdNumber = requireOptionalText("utopiaIdNumber", req.utopiaIdNumber)
            val givenNameUnicode = requireOptionalText("givenNameUnicode", req.givenNameUnicode)
            val familyNameUnicode = requireOptionalText("familyNameUnicode", req.familyNameUnicode)

            val nationalities = req.nationality.map { it.trim() }.filter { it.isNotEmpty() }
            require(nationalities.size <= MAX_NATIONALITIES) {
                "At most $MAX_NATIONALITIES nationalities are supported"
            }
            for (nat in nationalities) {
                require(nat.length in 2..32) {
                    "Each nationality entry must be between 2 and 32 characters"
                }
            }

            val addressObj = req.address?.let { addr ->
                val street = requireOptionalText("address.street", addr.street)
                val houseNumber = requireOptionalText("address.houseNumber", addr.houseNumber)
                val unit = requireOptionalText("address.unit", addr.unit)
                val locality = requireOptionalText("address.locality", addr.locality)
                val region = requireOptionalText("address.region", addr.region)
                val postalCode = requireOptionalText("address.postalCode", addr.postalCode)
                val country = requireOptionalText("address.country", addr.country)
                val usCountyCode = requireOptionalText("address.usCountyCode", addr.usCountyCode)
                val explicitFormatted = requireOptionalText("address.formatted", addr.formatted)
                val formatted = explicitFormatted ?: run {
                    val streetLine = listOfNotNull(houseNumber, street).joinToString(" ")
                        .let { line -> if (unit != null) listOf(line, "Apt $unit").filter { it.isNotBlank() }.joinToString(", ") else line }
                    val cityStateZip = buildString {
                        if (locality != null) append(locality)
                        val regionZip = listOfNotNull(region, postalCode).joinToString(" ")
                        if (regionZip.isNotEmpty()) {
                            if (isNotEmpty()) append(", ")
                            append(regionZip)
                        }
                    }
                    listOf(streetLine, cityStateZip, country.orEmpty())
                        .filter { it.isNotBlank() }
                        .joinToString(", ")
                        .takeIf { it.isNotBlank() }
                }
                buildJsonObject {
                    formatted?.let { put("formatted", it) }
                    country?.let { put("country", it) }
                    region?.let { put("region", it) }
                    locality?.let { put("locality", it) }
                    postalCode?.let { put("postal_code", it) }
                    street?.let { put("street", it) }
                    houseNumber?.let { put("house_number", it) }
                    unit?.let { put("unit", it) }
                    usCountyCode?.let { put("us_county_code", it) }
                }.takeIf { it.isNotEmpty() }
            }

            return buildJsonObject {
                put("family_name", familyName)
                put("given_name", givenName)
                put("birth_date", birthDateStr)
                portraitCaptureDate?.let { put("portrait_capture_date", it) }
                sex?.let { put("sex", it) }
                birthPlace?.let { put("birth_place", it) }
                if (addressObj != null) {
                    put("address", addressObj)
                }
                if (nationalities.isNotEmpty()) {
                    put("nationality", buildJsonArray { nationalities.forEach { add(kotlinx.serialization.json.JsonPrimitive(it)) } })
                }
                utopiaIdNumber?.let { put("utopia_id_number", it) }
                givenNameUnicode?.let { put("given_name_unicode", it) }
                familyNameUnicode?.let { put("family_name_unicode", it) }
            }
        }

        /** Returns `true` if [mime] represents a JPEG2000 image container or codestream. */
        fun isJpeg2000Mime(mime: String): Boolean =
            mime.lowercase() in setOf("image/jp2", "image/j2k", "image/jpx", "image/jpm")

        /**
         * Detects a supported credential image MIME type from magic bytes (JPEG, PNG, WebP, JP2, J2K).
         * Returns `null` if the byte prefix does not match a supported safe image format.
         */
        fun detectSupportedImageMime(bytes: ByteArray): String? {
            if (bytes.size >= 3 &&
                (bytes[0].toInt() and 0xFF) == 0xFF &&
                (bytes[1].toInt() and 0xFF) == 0xD8 &&
                (bytes[2].toInt() and 0xFF) == 0xFF
            ) {
                return "image/jpeg"
            }
            if (bytes.size >= 8 &&
                (bytes[0].toInt() and 0xFF) == 0x89 &&
                (bytes[1].toInt() and 0xFF) == 0x50 &&
                (bytes[2].toInt() and 0xFF) == 0x4E &&
                (bytes[3].toInt() and 0xFF) == 0x47 &&
                (bytes[4].toInt() and 0xFF) == 0x0D &&
                (bytes[5].toInt() and 0xFF) == 0x0A &&
                (bytes[6].toInt() and 0xFF) == 0x1A &&
                (bytes[7].toInt() and 0xFF) == 0x0A
            ) {
                return "image/png"
            }
            if (bytes.size >= 12 &&
                bytes[0] == 'R'.code.toByte() &&
                bytes[1] == 'I'.code.toByte() &&
                bytes[2] == 'F'.code.toByte() &&
                bytes[3] == 'F'.code.toByte() &&
                bytes[8] == 'W'.code.toByte() &&
                bytes[9] == 'E'.code.toByte() &&
                bytes[10] == 'B'.code.toByte() &&
                bytes[11] == 'P'.code.toByte()
            ) {
                return "image/webp"
            }
            if (bytes.size >= JP2_SIGNATURE.size &&
                JP2_SIGNATURE.indices.all { bytes[it] == JP2_SIGNATURE[it] }
            ) {
                return "image/jp2"
            }
            if (bytes.size >= J2K_SOC_SIGNATURE.size &&
                J2K_SOC_SIGNATURE.indices.all { bytes[it] == J2K_SOC_SIGNATURE[it] }
            ) {
                return "image/j2k"
            }
            return null
        }

        /**
         * Decodes a JPEG2000 (`.jp2`/`.j2k`) image into a PNG preview using `:multipaz-jpeg2000`.
         *
         * @throws IllegalArgumentException if [rawBytes] is oversized, not JPEG2000, corrupt, or
         *   exceeds [MAX_PREVIEW_DIMENSION].
         */
        fun decodeJpeg2000Preview(rawBytes: ByteString): DecodedImagePreview {
            require(rawBytes.size in 4..MAX_IMAGE_BYTES) {
                "JPEG2000 image size must be between 4 and $MAX_IMAGE_BYTES bytes"
            }
            val mime = detectSupportedImageMime(rawBytes.toByteArray())
            require(mime != null && isJpeg2000Mime(mime)) {
                "Input bytes do not match a valid JPEG2000 (.jp2/.j2k) signature"
            }
            val image = try {
                decodeJpeg2000ToBufferedImage(rawBytes)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                throw IllegalArgumentException("Failed to decode JPEG2000 image: ${e.message}", e)
            } ?: throw IllegalArgumentException("Failed to decode JPEG2000 image")
            require(image.width in 1..MAX_PREVIEW_DIMENSION && image.height in 1..MAX_PREVIEW_DIMENSION) {
                "Decoded JPEG2000 dimensions (${image.width}x${image.height}) exceed preview limit"
            }
            val out = ByteArrayOutputStream()
            val ok = ImageIO.write(image, "png", out)
            require(ok) { "Failed to encode PNG preview for JPEG2000 image" }
            return DecodedImagePreview(mediaType = "image/png", bytes = ByteString(out.toByteArray()))
        }

        /**
         * Initializes a [SystemOfRecordStore] backed by [storage], seeding the 7 built-in personas
         * if absent.
         */
        suspend fun create(
            storage: Storage,
            clock: Clock = Clock.System,
        ): SystemOfRecordStore {
            val table = storage.getTable(tableSpec)
            val store = SystemOfRecordStore(table = table, clock = clock)
            store.loadAllAndSeed()
            return store
        }
    }
}

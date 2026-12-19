@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import kotlinx.datetime.DateTimeUnit
import kotlinx.datetime.LocalDate
import kotlinx.datetime.TimeZone
import kotlinx.datetime.plus
import kotlinx.datetime.toLocalDateTime
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.RawCbor
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.X509CertChain
import org.multipaz.device.AndroidKeystoreSecurityLevel
import org.multipaz.documenttype.DocumentAttributeType
import org.multipaz.documenttype.knowntypes.AgeVerification
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.mdoc.issuersigned.IssuerNamespaces
import org.multipaz.mdoc.issuersigned.buildIssuerNamespaces
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.provisioning.CredentialFormat
import org.multipaz.sdjwt.SdJwt
import org.multipaz.util.toBase64Url
import org.multipaz.utopia.knowntypes.DigitalPaymentCredential
import org.multipaz.utopia.knowntypes.DigitalPaymentCredentialSdJwt
import org.multipaz.utopia.knowntypes.Loyalty
import org.multipaz.utopia.knowntypes.UtopiaMovieTicket
import org.multipaz.utopia.knowntypes.UtopiaNaturalization
import kotlin.math.max
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant

/**
 * Minted wire credential payload produced by a [ToolsCredentialFactory].
 */
data class MintedCredentialResult(
    val credential: String,
    val creation: Instant,
    val expiration: Instant,
)

/**
 * Factory interface for each OpenID4VCI credential configuration served by `/issuer`.
 */
interface ToolsCredentialFactory {
    val configurationId: String
    val scope: String
    val format: CredentialFormat
    val docTypeOrVct: String
    val name: String
    val logoAsset: String
    val requireKeyAttestation: Boolean get() = true
    val acceptAndroidKeyAttestation: Boolean get() = false
    val keyMintSecurityLevel: AndroidKeystoreSecurityLevel
        get() = AndroidKeystoreSecurityLevel.TRUSTED_ENVIRONMENT
    val proofSigningAlgorithms: List<String> get() = DEFAULT_PROOF_SIGNING_ALGORITHMS
    val cryptographicBindingMethods: List<String>

    /** Whether this credential is keyless (no proof-of-possession or key binding). */
    val isKeyless: Boolean get() = cryptographicBindingMethods.isEmpty()

    /**
     * Builds the initial wire-exact [CredentialClaimsDraft] populated from [identity] (and optional
     * [instanceId]). When [identity] has no record for [scope], uses editable defaults and marks
     * [CredentialClaimsDraft.usingDefaultRecord] = `true` (Option A).
     */
    suspend fun buildDraft(
        identity: IdentityRecord,
        instanceId: String?,
        systemOfRecordStore: SystemOfRecordStore,
        now: Instant,
    ): CredentialClaimsDraft

    /**
     * Recomputes derived age claims inside [groups] when `derivedAgeAutoSync` is enabled.
     */
    fun recomputeDerivedAge(
        groups: Map<String, MutableMap<String, ClaimFieldDto>>,
        birthDate: LocalDate,
        now: Instant,
    ) {}

    /**
     * Mints a signed ISO mdoc (base64url `IssuerSigned`) or compact SD-JWT VC from a validated
     * [ResolvedCredentialDraft].
     */
    suspend fun mint(
        resolvedDraft: ResolvedCredentialDraft,
        signingKey: AsymmetricKey.X509CertifiedExplicit,
        issuerBaseUrl: String,
        authenticationKey: PublicKey?,
        now: Instant,
    ): MintedCredentialResult

    companion object {
        val DEFAULT_PROOF_SIGNING_ALGORITHMS = listOf(
            "ES256",
            "ES384",
            "ES512",
            "EdDSA",
            "RS256",
            "PS256",
            "ML-DSA-44",
            "ML-DSA-65",
            "ML-DSA-87",
        )
    }
}

private suspend fun buildIdentityPortraitField(
    fieldId: String,
    label: String,
    mandatory: Boolean,
    identity: IdentityRecord,
    systemOfRecordStore: SystemOfRecordStore,
): ClaimFieldDto {
    val raw = systemOfRecordStore.getPortraitRaw(identity.id)
    val imageValue = raw?.let { (bytes, mime) ->
        ImageFieldValueDto(
            mediaType = mime,
            byteSize = bytes.size,
            previewUrl = "/api/issuer/identities/${identity.id}/portrait",
            unmodifiedRef = "identity_portrait:${identity.id}",
        )
    }
    return ClaimFieldDto(
        id = fieldId,
        label = label,
        type = "image",
        mandatory = mandatory,
        included = mandatory || imageValue != null,
        imageValue = imageValue,
    )
}

private suspend fun buildIdentitySignatureField(
    fieldId: String,
    label: String,
    mandatory: Boolean,
    identity: IdentityRecord,
    systemOfRecordStore: SystemOfRecordStore,
): ClaimFieldDto {
    val raw = systemOfRecordStore.getSignatureRaw(identity.id)
    val imageValue = raw?.let { (bytes, mime) ->
        ImageFieldValueDto(
            mediaType = mime,
            byteSize = bytes.size,
            previewUrl = "/api/issuer/identities/${identity.id}/signature",
            unmodifiedRef = "identity_signature:${identity.id}",
        )
    }
    return ClaimFieldDto(
        id = fieldId,
        label = label,
        type = "image",
        mandatory = mandatory,
        included = imageValue != null,
        imageValue = imageValue,
    )
}

private fun pickRecordInstance(
    identity: IdentityRecord,
    scope: String,
    instanceId: String?,
): Triple<String?, JsonObject?, Boolean> {
    val map = identity.records[scope].orEmpty()
    if (map.isEmpty()) {
        return Triple(null, null, true)
    }
    if (instanceId != null && map.containsKey(instanceId)) {
        return Triple(instanceId, map.getValue(instanceId), false)
    }
    val first = map.entries.first()
    return Triple(first.key, first.value, false)
}

private suspend fun signMdocIssuerSigned(
    docType: String,
    issuerNamespaces: IssuerNamespaces,
    signingKey: AsymmetricKey.X509CertifiedExplicit,
    authenticationKey: PublicKey?,
    now: Instant,
): MintedCredentialResult {
    // Per ISO/IEC 18013-5 clauses 7.1 and 9.1.2.4, timestamps must not have fractional seconds.
    val timeSigned = Instant.fromEpochSeconds(now.epochSeconds, 0)
    val validFrom = timeSigned
    val validUntil = validFrom + 30.days

    val mso = MobileSecurityObject(
        version = "1.0",
        docType = docType,
        signedAt = timeSigned,
        validFrom = validFrom,
        validUntil = validUntil,
        expectedUpdate = null,
        digestAlgorithm = Algorithm.SHA256,
        valueDigests = issuerNamespaces.getValueDigests(Algorithm.SHA256),
        deviceKey = authenticationKey,
        revocationStatus = null,
    )
    val taggedEncodedMso = Cbor.encode(
        Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem())))
    )
    val signatureAlgorithm = (signingKey.publicKey as? EcPublicKey)?.curve?.defaultSigningAlgorithmFullySpecified
        ?: signingKey.algorithm.curve?.defaultSigningAlgorithmFullySpecified
        ?: signingKey.algorithm
    val algId = signatureAlgorithm.coseAlgorithmIdentifier
        ?: error("DS signing algorithm $signatureAlgorithm has no COSE algorithm identifier")
    val protectedHeaders = mapOf<CoseLabel, DataItem>(
        CoseNumberLabel(Cose.COSE_LABEL_ALG) to algId.toDataItem()
    )
    val dsOnlyChain = X509CertChain(listOf(signingKey.certChain.certificates.first()))
    val unprotectedHeaders = mapOf<CoseLabel, DataItem>(
        CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to dsOnlyChain.toDataItem()
    )
    val encodedIssuerAuth = Cbor.encode(
        Cose.coseSign1Sign(
            signingKey = signingKey,
            message = taggedEncodedMso,
            includeMessageInPayload = true,
            protectedHeaders = protectedHeaders,
            unprotectedHeaders = unprotectedHeaders,
        ).toDataItem()
    )
    val issuerSigned = buildCborMap {
        put("nameSpaces", issuerNamespaces.toDataItem())
        put("issuerAuth", RawCbor(encodedIssuerAuth))
    }
    return MintedCredentialResult(
        credential = Cbor.encode(issuerSigned).toBase64Url(),
        creation = validFrom,
        expiration = validUntil,
    )
}

private suspend fun signSdJwt(
    vct: String,
    claims: JsonObject,
    signingKey: AsymmetricKey.X509CertifiedExplicit,
    issuerBaseUrl: String,
    authenticationKey: PublicKey?,
    now: Instant,
): MintedCredentialResult {
    val validFrom = Instant.fromEpochSeconds(now.epochSeconds, 0)
    val validUntil = validFrom + 30.days
    val nonSdClaims = buildJsonObject {
        put("iss", issuerBaseUrl)
        put("vct", vct)
        put("iat", validFrom.epochSeconds)
        put("nbf", validFrom.epochSeconds)
        put("exp", validUntil.epochSeconds)
    }
    val sdJwt = SdJwt.create(
        issuerKey = signingKey,
        kbKey = authenticationKey,
        claims = claims,
        nonSdClaims = nonSdClaims,
    )
    return MintedCredentialResult(
        credential = sdJwt.compactSerialization,
        creation = validFrom,
        expiration = validUntil,
    )
}

private fun buildMdocNamespacesFromDraft(resolvedDraft: ResolvedCredentialDraft): IssuerNamespaces =
    buildIssuerNamespaces {
        for (group in resolvedDraft.base.groups) {
            val included = group.fields.filter { it.included }
            if (included.isEmpty()) continue
            addNamespace(group.id) {
                for (field in included) {
                    val dataItem = fieldToMdocDataItem(field, group.id, resolvedDraft.resolvedImages)
                    addDataElement(field.id, dataItem)
                }
            }
        }
    }

/** 1. ISO 18013-5 mDL (`mDL`). */
class MdlCredentialFactory : ToolsCredentialFactory {
    override val configurationId = "mDL"
    override val scope = "mDL"
    override val format = CredentialFormat.Mdoc(DrivingLicense.MDL_DOCTYPE)
    override val docTypeOrVct = DrivingLicense.MDL_DOCTYPE
    override val name = "Driver license"
    override val logoAsset = "card-mdl.jpg"
    override val cryptographicBindingMethods = listOf("cose_key")

    private val docType = DrivingLicense.getDocumentType()

    override suspend fun buildDraft(
        identity: IdentityRecord,
        instanceId: String?,
        systemOfRecordStore: SystemOfRecordStore,
        now: Instant,
    ): CredentialClaimsDraft {
        val (pickedId, mdlData, usingDefault) = pickRecordInstance(identity, scope, instanceId)
        val core = identity.core
        val address = core["address"] as? JsonObject
        val today = now.toLocalDateTime(TimeZone.UTC).date
        val dobStr = core.str("birth_date") ?: "1990-01-01"
        val dob = LocalDate.parse(dobStr)
        val mdlNs = docType.mdocDocumentType!!.namespaces.getValue(DrivingLicense.MDL_NAMESPACE)

        val defaultStreet = address?.let { addr ->
            val street = addr.str("street")
            if (!street.isNullOrBlank()) {
                buildString {
                    addr.str("house_number")?.takeIf { it.isNotBlank() }?.let { append(it).append(" ") }
                    append(street)
                    addr.str("unit")?.takeIf { it.isNotBlank() }?.let { append(" Apt ").append(it) }
                }
            } else null
        }

        val defaultValues = mutableMapOf<String, Any?>()
        defaultValues["family_name"] = core.str("family_name") ?: "Mustermann"
        defaultValues["given_name"] = core.str("given_name") ?: "Erika"
        defaultValues["birth_date"] = dobStr
        defaultValues["issue_date"] = mdlData?.str("issue_date") ?: today.toString()
        defaultValues["expiry_date"] = mdlData?.str("expiry_date") ?: today.plus(5, DateTimeUnit.YEAR).toString()
        defaultValues["issuing_country"] = mdlData?.str("issuing_country") ?: address?.str("country") ?: "US"
        defaultValues["issuing_authority"] = mdlData?.str("issuing_authority") ?: "Utopia Department of Motor Vehicles"
        defaultValues["document_number"] = mdlData?.str("document_number") ?: "DL-000001"
        defaultValues["un_distinguishing_sign"] = mdlData?.str("un_distinguishing_sign") ?: "USA"
        defaultValues["administrative_number"] = mdlData?.str("administrative_number")
        defaultValues["issuing_jurisdiction"] = mdlData?.str("issuing_jurisdiction")
        defaultValues["sex"] = core.intVal("sex")?.toString()
        defaultValues["height"] = mdlData?.intVal("height")?.toString()
        defaultValues["weight"] = mdlData?.intVal("weight")?.toString()
        defaultValues["eye_colour"] = mdlData?.str("eye_colour")
        defaultValues["hair_colour"] = mdlData?.str("hair_colour")
        defaultValues["birth_place"] = core.str("birth_place")
        defaultValues["portrait_capture_date"] = core.str("portrait_capture_date")
        defaultValues["resident_address"] = address?.str("formatted")
        defaultValues["resident_street"] = defaultStreet
        defaultValues["resident_city"] = address?.str("locality")
        defaultValues["resident_state"] = address?.str("region")
        defaultValues["resident_postal_code"] = address?.str("postal_code")
        defaultValues["resident_country"] = address?.str("country")
        defaultValues["given_name_national_character"] = core.str("given_name_unicode")
        defaultValues["family_name_national_character"] = core.str("family_name_unicode")
        defaultValues["nationality"] = core.strList("nationality")?.firstOrNull()
        defaultValues["organ_donor"] = mdlData?.intVal("organ_donor")?.toString()
        defaultValues["age_in_years"] = computeAgeYears(dob, now).toString()
        defaultValues["age_birth_year"] = dob.year.toString()
        defaultValues["age_over_18"] = computeAgeOver(dob, 18, now).toString()
        defaultValues["age_over_21"] = computeAgeOver(dob, 21, now).toString()

        val privRows = parseDrivingPrivilegesFromJson(mdlData?.get("driving_privileges") as? JsonArray)
            .ifEmpty {
                listOf(
                    DrivingPrivilegeRowDto(
                        vehicleCategoryCode = "B",
                        issueDate = defaultValues["issue_date"] as String,
                        expiryDate = defaultValues["expiry_date"] as String,
                    )
                )
            }

        val mdlFields = mutableListOf<ClaimFieldDto>()
        val derivedIds = setOf("age_in_years", "age_birth_year", "age_over_18", "age_over_21")
        val skipIds = setOf("biometric_template_face", "domestic_driving_privileges", "expiry_date_after_validuntil")

        for ((elemId, de) in mdlNs.dataElements) {
            if (elemId in skipIds) continue
            if (elemId.startsWith("age_over_") && elemId !in derivedIds) continue
            when (elemId) {
                "portrait" -> mdlFields.add(
                    buildIdentityPortraitField(
                        fieldId = "portrait",
                        label = de.attribute.displayName,
                        mandatory = true,
                        identity = identity,
                        systemOfRecordStore = systemOfRecordStore,
                    )
                )
                "signature_usual_mark" -> mdlFields.add(
                    buildIdentitySignatureField(
                        fieldId = "signature_usual_mark",
                        label = de.attribute.displayName,
                        mandatory = false,
                        identity = identity,
                        systemOfRecordStore = systemOfRecordStore,
                    )
                )
                "driving_privileges" -> mdlFields.add(
                    ClaimFieldDto(
                        id = elemId,
                        label = de.attribute.displayName,
                        type = "driving_privileges",
                        mandatory = true,
                        included = true,
                        drivingPrivileges = privRows,
                    )
                )
                else -> {
                    val (fieldType, options) = de.attribute.type.toFieldSpec()
                    val v = defaultValues[elemId] as? String
                    val isDerived = elemId in derivedIds
                    val mandatory = de.mandatory
                    val included = mandatory || isDerived || !v.isNullOrBlank()
                    val effectiveValue = when {
                        v != null -> v
                        fieldType == "boolean" -> "false"
                        else -> ""
                    }
                    mdlFields.add(
                        ClaimFieldDto(
                            id = elemId,
                            label = de.attribute.displayName,
                            type = fieldType,
                            mandatory = mandatory,
                            included = included,
                            derived = isDerived,
                            value = effectiveValue,
                            options = options,
                        )
                    )
                }
            }
        }

        val aamvaNs = docType.mdocDocumentType!!.namespaces[DrivingLicense.AAMVA_NAMESPACE]
        val groups = mutableListOf(
            ClaimNamespaceGroupDto(
                id = DrivingLicense.MDL_NAMESPACE,
                label = "Namespace: ${DrivingLicense.MDL_NAMESPACE}",
                fields = mdlFields,
            )
        )
        if (aamvaNs != null && (defaultValues["issuing_country"] == "US")) {
            val county = address?.str("us_county_code")
            val aamvaFields = listOfNotNull(
                aamvaNs.dataElements["resident_county"]?.let { de ->
                    ClaimFieldDto(
                        id = "resident_county",
                        label = de.attribute.displayName,
                        type = "string",
                        mandatory = false,
                        included = !county.isNullOrBlank(),
                        value = county.orEmpty(),
                    )
                },
                aamvaNs.dataElements["DHS_compliance"]?.let { de ->
                    val (ft, opts) = de.attribute.type.toFieldSpec()
                    ClaimFieldDto(
                        id = "DHS_compliance",
                        label = de.attribute.displayName,
                        type = ft,
                        mandatory = false,
                        included = true,
                        value = "F",
                        options = opts,
                    )
                },
                aamvaNs.dataElements["EDL_credential"]?.let { de ->
                    val (ft, opts) = de.attribute.type.toFieldSpec()
                    ClaimFieldDto(
                        id = "EDL_credential",
                        label = de.attribute.displayName,
                        type = ft,
                        mandatory = false,
                        included = false,
                        value = "1",
                        options = opts,
                    )
                },
            )
            groups.add(
                ClaimNamespaceGroupDto(
                    id = DrivingLicense.AAMVA_NAMESPACE,
                    label = "Namespace: ${DrivingLicense.AAMVA_NAMESPACE}",
                    fields = aamvaFields,
                )
            )
        }

        return CredentialClaimsDraft(
            configurationId = configurationId,
            format = format.formatId,
            docTypeOrVct = docTypeOrVct,
            identityId = identity.id,
            instanceId = pickedId,
            usingDefaultRecord = usingDefault,
            hasDerivedAgeFields = true,
            derivedAgeAutoSync = true,
            derivedAgeSourceBirthDate = dobStr,
            groups = groups,
        )
    }

    override fun recomputeDerivedAge(
        groups: Map<String, MutableMap<String, ClaimFieldDto>>,
        birthDate: LocalDate,
        now: Instant,
    ) {
        val ns = groups[DrivingLicense.MDL_NAMESPACE] ?: return
        ns["age_in_years"]?.let { ns["age_in_years"] = it.copy(value = computeAgeYears(birthDate, now).toString()) }
        ns["age_birth_year"]?.let { ns["age_birth_year"] = it.copy(value = birthDate.year.toString()) }
        ns["age_over_18"]?.let { ns["age_over_18"] = it.copy(value = computeAgeOver(birthDate, 18, now).toString()) }
        ns["age_over_21"]?.let { ns["age_over_21"] = it.copy(value = computeAgeOver(birthDate, 21, now).toString()) }
    }

    override suspend fun mint(
        resolvedDraft: ResolvedCredentialDraft,
        signingKey: AsymmetricKey.X509CertifiedExplicit,
        issuerBaseUrl: String,
        authenticationKey: PublicKey?,
        now: Instant,
    ): MintedCredentialResult {
        requireNotNull(authenticationKey) { "mDL requires a key-binding public key" }
        val namespaces = buildMdocNamespacesFromDraft(resolvedDraft)
        return signMdocIssuerSigned(docTypeOrVct, namespaces, signingKey, authenticationKey, now)
    }
}

/** 2. EU Personal ID ISO mdoc (`pid_mdoc`). */
class MdocPidCredentialFactory : ToolsCredentialFactory {
    override val configurationId = "pid_mdoc"
    override val scope = "core"
    override val format = CredentialFormat.Mdoc(EUPersonalID.EUPID_DOCTYPE)
    override val docTypeOrVct = EUPersonalID.EUPID_DOCTYPE
    override val name = "Personal ID"
    override val logoAsset = "card-pid.jpg"
    override val acceptAndroidKeyAttestation = true
    override val cryptographicBindingMethods = listOf("cose_key")

    private val docType = EUPersonalID.getDocumentType()

    override suspend fun buildDraft(
        identity: IdentityRecord,
        instanceId: String?,
        systemOfRecordStore: SystemOfRecordStore,
        now: Instant,
    ): CredentialClaimsDraft {
        val core = identity.core
        val address = core["address"] as? JsonObject
        val dobStr = core.str("birth_date") ?: "1990-01-01"
        val dob = LocalDate.parse(dobStr)
        val today = now.toLocalDateTime(TimeZone.UTC).date
        val pidNs = docType.mdocDocumentType!!.namespaces.getValue(EUPersonalID.EUPID_NAMESPACE)

        val defaults = mutableMapOf<String, String?>(
            "family_name" to (core.str("family_name") ?: "Mustermann"),
            "given_name" to (core.str("given_name") ?: "Erika"),
            "birth_date" to dobStr,
            "place_of_birth" to (core.str("birth_place") ?: "Sample City, ZZ"),
            "birth_place" to core.str("birth_place"),
            "personal_administrative_number" to core.str("utopia_id_number"),
            "resident_address" to address?.str("formatted"),
            "resident_country" to address?.str("country"),
            "resident_state" to address?.str("region"),
            "resident_city" to address?.str("locality"),
            "resident_postal_code" to address?.str("postal_code"),
            "resident_street" to address?.str("street"),
            "resident_house_number" to address?.str("house_number"),
            "sex" to core.intVal("sex")?.toString(),
            "nationality" to core.strList("nationality")?.firstOrNull(),
            "issuance_date" to today.toString(),
            "expiry_date" to today.plus(5, DateTimeUnit.YEAR).toString(),
            "issuing_authority" to "Utopia Central Registry",
            "issuing_country" to (address?.str("country") ?: "ZZ"),
            "document_number" to (core.str("utopia_id_number") ?: "PID-000001"),
            "age_in_years" to computeAgeYears(dob, now).toString(),
            "age_birth_year" to dob.year.toString(),
            "age_over_18" to computeAgeOver(dob, 18, now).toString(),
            "age_over_21" to computeAgeOver(dob, 21, now).toString(),
        )
        val derivedIds = setOf("age_in_years", "age_birth_year", "age_over_18", "age_over_21")

        val fields = mutableListOf<ClaimFieldDto>()
        for ((elemId, de) in pidNs.dataElements) {
            if (elemId == "portrait") {
                fields.add(
                    buildIdentityPortraitField(
                        fieldId = "portrait",
                        label = de.attribute.displayName,
                        mandatory = de.mandatory,
                        identity = identity,
                        systemOfRecordStore = systemOfRecordStore,
                    )
                )
            } else {
                val (fieldType, options) = de.attribute.type.toFieldSpec()
                val v = defaults[elemId]
                val isDerived = elemId in derivedIds
                val included = de.mandatory || isDerived || !v.isNullOrBlank()
                fields.add(
                    ClaimFieldDto(
                        id = elemId,
                        label = de.attribute.displayName,
                        type = fieldType,
                        mandatory = de.mandatory,
                        included = included,
                        derived = isDerived,
                        value = v ?: if (fieldType == "boolean") "false" else "",
                        options = options,
                    )
                )
            }
        }

        return CredentialClaimsDraft(
            configurationId = configurationId,
            format = format.formatId,
            docTypeOrVct = docTypeOrVct,
            identityId = identity.id,
            instanceId = null,
            usingDefaultRecord = false,
            hasDerivedAgeFields = true,
            derivedAgeAutoSync = true,
            derivedAgeSourceBirthDate = dobStr,
            groups = listOf(
                ClaimNamespaceGroupDto(
                    id = EUPersonalID.EUPID_NAMESPACE,
                    label = "Namespace: ${EUPersonalID.EUPID_NAMESPACE}",
                    fields = fields,
                )
            ),
        )
    }

    override fun recomputeDerivedAge(
        groups: Map<String, MutableMap<String, ClaimFieldDto>>,
        birthDate: LocalDate,
        now: Instant,
    ) {
        val ns = groups[EUPersonalID.EUPID_NAMESPACE] ?: return
        ns["age_in_years"]?.let { ns["age_in_years"] = it.copy(value = computeAgeYears(birthDate, now).toString()) }
        ns["age_birth_year"]?.let { ns["age_birth_year"] = it.copy(value = birthDate.year.toString()) }
        ns["age_over_18"]?.let { ns["age_over_18"] = it.copy(value = computeAgeOver(birthDate, 18, now).toString()) }
        ns["age_over_21"]?.let { ns["age_over_21"] = it.copy(value = computeAgeOver(birthDate, 21, now).toString()) }
    }

    override suspend fun mint(
        resolvedDraft: ResolvedCredentialDraft,
        signingKey: AsymmetricKey.X509CertifiedExplicit,
        issuerBaseUrl: String,
        authenticationKey: PublicKey?,
        now: Instant,
    ): MintedCredentialResult {
        requireNotNull(authenticationKey) { "pid_mdoc requires a key-binding public key" }
        return signMdocIssuerSigned(
            docTypeOrVct,
            buildMdocNamespacesFromDraft(resolvedDraft),
            signingKey,
            authenticationKey,
            now,
        )
    }
}

/** 3. EU Personal ID SD-JWT VC (`pid_sd_jwt`). */
class SdJwtPidCredentialFactory : ToolsCredentialFactory {
    override val configurationId = "pid_sd_jwt"
    override val scope = "core"
    override val format = CredentialFormat.SdJwt(EUPersonalID.EUPID_VCT)
    override val docTypeOrVct = EUPersonalID.EUPID_VCT
    override val name = "Personal ID"
    override val logoAsset = "card-pid.jpg"
    override val cryptographicBindingMethods = listOf("jwk")

    private val docType = EUPersonalID.getDocumentType()

    override suspend fun buildDraft(
        identity: IdentityRecord,
        instanceId: String?,
        systemOfRecordStore: SystemOfRecordStore,
        now: Instant,
    ): CredentialClaimsDraft {
        val core = identity.core
        val address = core["address"] as? JsonObject
        val dobStr = core.str("birth_date") ?: "1990-01-01"
        val dob = LocalDate.parse(dobStr)
        val today = now.toLocalDateTime(TimeZone.UTC).date
        val countryOptions = docType.jsonDocumentType?.claims?.get("address.country")?.type?.toFieldSpec()?.second
        val sexOptions = docType.jsonDocumentType?.claims?.get("sex")?.type?.toFieldSpec()?.second

        val topFields = listOf(
            ClaimFieldDto("family_name", "Family name", "string", true, true, value = core.str("family_name") ?: "Mustermann"),
            ClaimFieldDto("given_name", "Given name", "string", true, true, value = core.str("given_name") ?: "Erika"),
            ClaimFieldDto("birthdate", "Date of birth", "date", true, true, value = dobStr),
            buildIdentityPortraitField("picture", "Portrait (picture)", false, identity, systemOfRecordStore),
            ClaimFieldDto("birth_place", "Place of birth", "string", false, !core.str("birth_place").isNullOrBlank(), value = core.str("birth_place").orEmpty()),
            ClaimFieldDto(
                id = "nationalities",
                label = "Nationalities",
                type = "string_list",
                mandatory = false,
                included = !core.strList("nationality").isNullOrEmpty(),
                listValue = core.strList("nationality") ?: emptyList(),
            ),
            ClaimFieldDto("sex", "Sex", "int_enum", false, core.intVal("sex") != null, value = core.intVal("sex")?.toString().orEmpty(), options = sexOptions),
            ClaimFieldDto("personal_administrative_number", "Personal ID number", "string", false, !core.str("utopia_id_number").isNullOrBlank(), value = core.str("utopia_id_number").orEmpty()),
            ClaimFieldDto("date_of_issuance", "Date of issuance", "date", false, true, value = today.toString()),
            ClaimFieldDto("date_of_expiry", "Date of expiry", "date", false, true, value = today.plus(5, DateTimeUnit.YEAR).toString()),
            ClaimFieldDto("issuing_authority", "Issuing authority", "string", false, true, value = "Utopia Central Registry"),
            ClaimFieldDto("issuing_country", "Issuing country", "enum", false, true, value = address?.str("country") ?: "ZZ", options = countryOptions),
            ClaimFieldDto("age_in_years", "Age in years", "number", false, true, derived = true, value = computeAgeYears(dob, now).toString()),
            ClaimFieldDto("age_birth_year", "Birth year", "number", false, true, derived = true, value = dob.year.toString()),
            ClaimFieldDto("age_equal_or_over.18", "Age 18 or over", "boolean", false, true, derived = true, value = computeAgeOver(dob, 18, now).toString()),
            ClaimFieldDto("age_equal_or_over.21", "Age 21 or over", "boolean", false, true, derived = true, value = computeAgeOver(dob, 21, now).toString()),
        )

        val addrFields = listOf(
            ClaimFieldDto("formatted", "Formatted address", "string", false, !address?.str("formatted").isNullOrBlank(), value = address?.str("formatted").orEmpty()),
            ClaimFieldDto("street_address", "Street address", "string", false, !address?.str("street").isNullOrBlank(), value = address?.str("street").orEmpty()),
            ClaimFieldDto("house_number", "House number", "string", false, !address?.str("house_number").isNullOrBlank(), value = address?.str("house_number").orEmpty()),
            ClaimFieldDto("locality", "City / Locality", "string", false, !address?.str("locality").isNullOrBlank(), value = address?.str("locality").orEmpty()),
            ClaimFieldDto("region", "State / Region", "string", false, !address?.str("region").isNullOrBlank(), value = address?.str("region").orEmpty()),
            ClaimFieldDto("postal_code", "Postal code", "string", false, !address?.str("postal_code").isNullOrBlank(), value = address?.str("postal_code").orEmpty()),
            ClaimFieldDto("country", "Country", "enum", false, !address?.str("country").isNullOrBlank(), value = address?.str("country").orEmpty(), options = countryOptions),
        )

        return CredentialClaimsDraft(
            configurationId = configurationId,
            format = format.formatId,
            docTypeOrVct = docTypeOrVct,
            identityId = identity.id,
            instanceId = null,
            usingDefaultRecord = false,
            hasDerivedAgeFields = true,
            derivedAgeAutoSync = true,
            derivedAgeSourceBirthDate = dobStr,
            groups = listOf(
                ClaimNamespaceGroupDto("claims", "SD-JWT Claims", topFields),
                ClaimNamespaceGroupDto("address", "Address (address)", addrFields),
            ),
        )
    }

    override fun recomputeDerivedAge(
        groups: Map<String, MutableMap<String, ClaimFieldDto>>,
        birthDate: LocalDate,
        now: Instant,
    ) {
        val claims = groups["claims"] ?: return
        claims["age_in_years"]?.let { claims["age_in_years"] = it.copy(value = computeAgeYears(birthDate, now).toString()) }
        claims["age_birth_year"]?.let { claims["age_birth_year"] = it.copy(value = birthDate.year.toString()) }
        claims["age_equal_or_over.18"]?.let { claims["age_equal_or_over.18"] = it.copy(value = computeAgeOver(birthDate, 18, now).toString()) }
        claims["age_equal_or_over.21"]?.let { claims["age_equal_or_over.21"] = it.copy(value = computeAgeOver(birthDate, 21, now).toString()) }
    }

    override suspend fun mint(
        resolvedDraft: ResolvedCredentialDraft,
        signingKey: AsymmetricKey.X509CertifiedExplicit,
        issuerBaseUrl: String,
        authenticationKey: PublicKey?,
        now: Instant,
    ): MintedCredentialResult {
        requireNotNull(authenticationKey) { "pid_sd_jwt requires a key-binding public key" }
        val claimsGroup = resolvedDraft.base.groups.first { it.id == "claims" }.fields.filter { it.included }
        val addrGroup = resolvedDraft.base.groups.first { it.id == "address" }.fields.filter { it.included }
        val ageEqualOrOver = mutableMapOf<String, Boolean>()

        val claims = buildJsonObject {
            for (field in claimsGroup) {
                if (field.id.startsWith("age_equal_or_over.")) {
                    ageEqualOrOver[field.id.removePrefix("age_equal_or_over.")] = field.value == "true"
                    continue
                }
                when (field.type) {
                    "string", "date", "enum" -> put(field.id, field.value.orEmpty())
                    "number", "int_enum" -> field.value?.toLongOrNull()?.let { put(field.id, it) }
                    "boolean" -> put(field.id, field.value == "true")
                    "string_list" -> put(
                        field.id,
                        buildJsonArray { (field.listValue ?: emptyList()).forEach { add(it) } },
                    )
                    "image" -> {
                        val img = resolvedDraft.resolvedImages["claims" to field.id]!!
                        put(field.id, imageToDataUri(img.bytes, img.mediaType))
                    }
                }
            }
            if (ageEqualOrOver.isNotEmpty()) {
                put(
                    "age_equal_or_over",
                    buildJsonObject {
                        ageEqualOrOver.forEach { (k, v) -> put(k, v) }
                    },
                )
            }
            if (addrGroup.isNotEmpty()) {
                put(
                    "address",
                    buildJsonObject {
                        addrGroup.forEach { put(it.id, it.value.orEmpty()) }
                    },
                )
            }
        }
        return signSdJwt(docTypeOrVct, claims, signingKey, issuerBaseUrl, authenticationKey, now)
    }
}

/** 4. Age Verification ISO mdoc (`mDoc-AgeVerification`). */
class AgeVerificationCredentialFactory : ToolsCredentialFactory {
    override val configurationId = "mDoc-AgeVerification"
    override val scope = "core"
    override val format = CredentialFormat.Mdoc(AgeVerification.AV_DOCTYPE)
    override val docTypeOrVct = AgeVerification.AV_DOCTYPE
    override val name = "Age verification"
    override val logoAsset = "card-age-verification.jpg"
    override val cryptographicBindingMethods = listOf("cose_key")

    private val ageThresholds = listOf(13, 15, 16, 18, 21, 23, 25, 27, 28, 40, 60, 65, 67)

    override suspend fun buildDraft(
        identity: IdentityRecord,
        instanceId: String?,
        systemOfRecordStore: SystemOfRecordStore,
        now: Instant,
    ): CredentialClaimsDraft {
        val dobStr = identity.core.str("birth_date") ?: "1990-01-01"
        val dob = LocalDate.parse(dobStr)
        val fields = ageThresholds.map { age ->
            val key = "age_over_${age.toString().padStart(2, '0')}"
            ClaimFieldDto(
                id = key,
                label = "Age over $age",
                type = "boolean",
                mandatory = true,
                included = true,
                derived = true,
                value = computeAgeOverIsoInstant(dob, age, now).toString(),
            )
        }
        return CredentialClaimsDraft(
            configurationId = configurationId,
            format = format.formatId,
            docTypeOrVct = docTypeOrVct,
            identityId = identity.id,
            instanceId = null,
            usingDefaultRecord = false,
            hasDerivedAgeFields = true,
            derivedAgeAutoSync = true,
            derivedAgeSourceBirthDate = dobStr,
            groups = listOf(
                ClaimNamespaceGroupDto(
                    id = AgeVerification.AV_NAMESPACE,
                    label = "Namespace: ${AgeVerification.AV_NAMESPACE}",
                    fields = fields,
                )
            ),
        )
    }

    override fun recomputeDerivedAge(
        groups: Map<String, MutableMap<String, ClaimFieldDto>>,
        birthDate: LocalDate,
        now: Instant,
    ) {
        val ns = groups[AgeVerification.AV_NAMESPACE] ?: return
        for (age in ageThresholds) {
            val key = "age_over_${age.toString().padStart(2, '0')}"
            ns[key]?.let {
                ns[key] = it.copy(value = computeAgeOverIsoInstant(birthDate, age, now).toString())
            }
        }
    }

    override suspend fun mint(
        resolvedDraft: ResolvedCredentialDraft,
        signingKey: AsymmetricKey.X509CertifiedExplicit,
        issuerBaseUrl: String,
        authenticationKey: PublicKey?,
        now: Instant,
    ): MintedCredentialResult {
        requireNotNull(authenticationKey) { "mDoc-AgeVerification requires a key-binding public key" }
        return signMdocIssuerSigned(
            docTypeOrVct,
            buildMdocNamespacesFromDraft(resolvedDraft),
            signingKey,
            authenticationKey,
            now,
        )
    }
}

/** 5. Utopia Naturalization Certificate SD-JWT VC (`utopia_naturalization`). */
class UtopiaNaturalizationCredentialFactory : ToolsCredentialFactory {
    override val configurationId = "utopia_naturalization"
    override val scope = "naturalization"
    override val format = CredentialFormat.SdJwt(UtopiaNaturalization.VCT)
    override val docTypeOrVct = UtopiaNaturalization.VCT
    override val name = "Naturalization certificate"
    override val logoAsset = "naturalization.jpg"
    override val requireKeyAttestation = false
    override val cryptographicBindingMethods = listOf("jwk")

    override suspend fun buildDraft(
        identity: IdentityRecord,
        instanceId: String?,
        systemOfRecordStore: SystemOfRecordStore,
        now: Instant,
    ): CredentialClaimsDraft {
        val (pickedId, nzData, usingDefault) = pickRecordInstance(identity, scope, instanceId)
        val core = identity.core
        val today = now.toLocalDateTime(TimeZone.UTC).date
        val fields = listOf(
            ClaimFieldDto("family_name", "Family name", "string", true, true, value = core.str("family_name") ?: "Mustermann"),
            ClaimFieldDto("given_name", "Given name", "string", true, true, value = core.str("given_name") ?: "Erika"),
            ClaimFieldDto("birth_date", "Date of birth", "date", true, true, value = core.str("birth_date") ?: "1990-01-01"),
            ClaimFieldDto("naturalization_date", "Date of naturalization", "date", true, true, value = nzData?.str("naturalization_date") ?: today.toString()),
        )
        return CredentialClaimsDraft(
            configurationId = configurationId,
            format = format.formatId,
            docTypeOrVct = docTypeOrVct,
            identityId = identity.id,
            instanceId = pickedId,
            usingDefaultRecord = usingDefault,
            groups = listOf(ClaimNamespaceGroupDto("claims", "SD-JWT Claims", fields)),
        )
    }

    override suspend fun mint(
        resolvedDraft: ResolvedCredentialDraft,
        signingKey: AsymmetricKey.X509CertifiedExplicit,
        issuerBaseUrl: String,
        authenticationKey: PublicKey?,
        now: Instant,
    ): MintedCredentialResult {
        requireNotNull(authenticationKey) { "utopia_naturalization requires a key-binding public key" }
        val claims = buildJsonObject {
            for (field in resolvedDraft.base.groups.first().fields.filter { it.included }) {
                put(field.id, field.value.orEmpty())
            }
        }
        return signSdJwt(docTypeOrVct, claims, signingKey, issuerBaseUrl, authenticationKey, now)
    }
}

private val MOVIE_RATING_OPTIONS = listOf(
    EnumOptionDto("NR", "NR - Not Rated"),
    EnumOptionDto("G", "G – General Audiences"),
    EnumOptionDto("PG", "PG – Parental Guidance Suggested"),
    EnumOptionDto("PG-13", "PG-13 – Parents Strongly Cautioned"),
    EnumOptionDto("R", "R – Restricted"),
    EnumOptionDto("NC-17", "NC-17 – Adults Only"),
)

private fun buildMovieTicketFields(movieData: JsonObject?, now: Instant): List<ClaimFieldDto> {
    val defaultShow = "${now.toLocalDateTime(TimeZone.UTC).date}T19:30"
    return listOf(
        ClaimFieldDto("ticket_id", "Ticket number", "string", true, true, value = movieData?.str("ticket_id") ?: "TKT-100001"),
        ClaimFieldDto("cinema", "Cinema theater", "string", true, true, value = movieData?.str("cinema") ?: "Utopia Cinema"),
        ClaimFieldDto("movie", "Movie title", "string", true, true, value = movieData?.str("movie_title") ?: movieData?.str("movie") ?: "Utopia"),
        ClaimFieldDto("show_date_time", "Date and time of show", "datetime", true, true, value = movieData?.str("show_date_time") ?: defaultShow),
        ClaimFieldDto("movie_rating", "Age rating code", "enum", false, true, value = movieData?.str("movie_rating") ?: "PG-13", options = MOVIE_RATING_OPTIONS),
        ClaimFieldDto("theater_id", "Theater", "string", true, true, value = movieData?.str("theater_id") ?: "Screen 1"),
        ClaimFieldDto("seat_id", "Seat", "string", true, true, value = movieData?.str("seat_id") ?: "A1"),
        ClaimFieldDto("parking_option", "Prepaid parking", "boolean", false, true, value = (movieData?.boolVal("parking_option") ?: false).toString()),
    )
}

/** 6. Utopia Movie Ticket — Keyless ISO mdoc (`utopia_movie_ticket_mdoc`). */
class UtopiaMovieTicketMdocCredentialFactory : ToolsCredentialFactory {
    override val configurationId = "utopia_movie_ticket_mdoc"
    override val scope = "movie"
    override val format = CredentialFormat.Mdoc(UtopiaMovieTicket.MOVIE_TICKET_DOCTYPE)
    override val docTypeOrVct = UtopiaMovieTicket.MOVIE_TICKET_DOCTYPE
    override val name = "Movie ticket"
    override val logoAsset = "movie_ticket.jpg"
    override val requireKeyAttestation = false
    override val proofSigningAlgorithms = emptyList<String>()
    override val cryptographicBindingMethods = emptyList<String>()

    override suspend fun buildDraft(
        identity: IdentityRecord,
        instanceId: String?,
        systemOfRecordStore: SystemOfRecordStore,
        now: Instant,
    ): CredentialClaimsDraft {
        val (pickedId, movieData, usingDefault) = pickRecordInstance(identity, scope, instanceId)
        val fields = buildMovieTicketFields(movieData, now) + listOf(
            ClaimFieldDto("poster", "Movie poster", "image", false, false)
        )
        return CredentialClaimsDraft(
            configurationId = configurationId,
            format = format.formatId,
            docTypeOrVct = docTypeOrVct,
            identityId = identity.id,
            instanceId = pickedId,
            usingDefaultRecord = usingDefault,
            groups = listOf(
                ClaimNamespaceGroupDto(
                    id = UtopiaMovieTicket.MOVIE_TICKET_NAMESPACE,
                    label = "Namespace: ${UtopiaMovieTicket.MOVIE_TICKET_NAMESPACE}",
                    fields = fields,
                )
            ),
        )
    }

    override suspend fun mint(
        resolvedDraft: ResolvedCredentialDraft,
        signingKey: AsymmetricKey.X509CertifiedExplicit,
        issuerBaseUrl: String,
        authenticationKey: PublicKey?,
        now: Instant,
    ): MintedCredentialResult {
        return signMdocIssuerSigned(
            docType = docTypeOrVct,
            issuerNamespaces = buildMdocNamespacesFromDraft(resolvedDraft),
            signingKey = signingKey,
            authenticationKey = null,
            now = now,
        )
    }
}

/** 7. Utopia Movie Ticket — Keyless SD-JWT VC (`utopia_movie_ticket_sd_jwt`). */
class UtopiaMovieTicketSdJwtCredentialFactory : ToolsCredentialFactory {
    override val configurationId = "utopia_movie_ticket_sd_jwt"
    override val scope = "movie"
    override val format = CredentialFormat.SdJwt(UtopiaMovieTicket.MOVIE_TICKET_VCT)
    override val docTypeOrVct = UtopiaMovieTicket.MOVIE_TICKET_VCT
    override val name = "Movie ticket"
    override val logoAsset = "movie_ticket.jpg"
    override val requireKeyAttestation = false
    override val proofSigningAlgorithms = emptyList<String>()
    override val cryptographicBindingMethods = emptyList<String>()

    override suspend fun buildDraft(
        identity: IdentityRecord,
        instanceId: String?,
        systemOfRecordStore: SystemOfRecordStore,
        now: Instant,
    ): CredentialClaimsDraft {
        val (pickedId, movieData, usingDefault) = pickRecordInstance(identity, scope, instanceId)
        val fields = buildMovieTicketFields(movieData, now)
        return CredentialClaimsDraft(
            configurationId = configurationId,
            format = format.formatId,
            docTypeOrVct = docTypeOrVct,
            identityId = identity.id,
            instanceId = pickedId,
            usingDefaultRecord = usingDefault,
            groups = listOf(ClaimNamespaceGroupDto("claims", "SD-JWT Claims", fields)),
        )
    }

    override suspend fun mint(
        resolvedDraft: ResolvedCredentialDraft,
        signingKey: AsymmetricKey.X509CertifiedExplicit,
        issuerBaseUrl: String,
        authenticationKey: PublicKey?,
        now: Instant,
    ): MintedCredentialResult {
        val claims = buildJsonObject {
            for (field in resolvedDraft.base.groups.first().fields.filter { it.included }) {
                when (field.type) {
                    "boolean" -> put(field.id, field.value == "true")
                    else -> put(field.id, field.value.orEmpty())
                }
            }
        }
        return signSdJwt(docTypeOrVct, claims, signingKey, issuerBaseUrl, authenticationKey = null, now = now)
    }
}

/** 8. Utopia Wholesale Loyalty Card ISO mdoc (`utopia_wholesale`). */
class UtopiaLoyaltyCredentialFactory : ToolsCredentialFactory {
    override val configurationId = "utopia_wholesale"
    override val scope = "wholesale"
    override val format = CredentialFormat.Mdoc(Loyalty.LOYALTY_DOCTYPE)
    override val docTypeOrVct = Loyalty.LOYALTY_DOCTYPE
    override val name = "Wholesale card"
    override val logoAsset = "card_utopia_wholesale.jpg"
    override val requireKeyAttestation = false
    override val cryptographicBindingMethods = listOf("cose_key")

    override suspend fun buildDraft(
        identity: IdentityRecord,
        instanceId: String?,
        systemOfRecordStore: SystemOfRecordStore,
        now: Instant,
    ): CredentialClaimsDraft {
        val (pickedId, data, usingDefault) = pickRecordInstance(identity, scope, instanceId)
        val core = identity.core
        val today = now.toLocalDateTime(TimeZone.UTC).date
        val fields = listOf(
            ClaimFieldDto("family_name", "Family name", "string", true, true, value = core.str("family_name") ?: "Mustermann"),
            ClaimFieldDto("given_name", "Given name", "string", true, true, value = core.str("given_name") ?: "Erika"),
            buildIdentityPortraitField("portrait", "Photo of holder", true, identity, systemOfRecordStore),
            ClaimFieldDto("membership_number", "Membership ID", "string", false, true, value = data?.str("membership_number") ?: "UW-000001"),
            ClaimFieldDto("tier", "Tier", "string", false, true, value = data?.str("tier") ?: "basic"),
            ClaimFieldDto("issue_date", "Date of issue", "date", true, true, value = data?.str("issue_date") ?: today.toString()),
            ClaimFieldDto("expiry_date", "Date of expiry", "date", true, true, value = data?.str("expiry_date") ?: today.plus(3, DateTimeUnit.YEAR).toString()),
        )
        return CredentialClaimsDraft(
            configurationId = configurationId,
            format = format.formatId,
            docTypeOrVct = docTypeOrVct,
            identityId = identity.id,
            instanceId = pickedId,
            usingDefaultRecord = usingDefault,
            groups = listOf(
                ClaimNamespaceGroupDto(
                    id = Loyalty.LOYALTY_NAMESPACE,
                    label = "Namespace: ${Loyalty.LOYALTY_NAMESPACE}",
                    fields = fields,
                )
            ),
        )
    }

    override suspend fun mint(
        resolvedDraft: ResolvedCredentialDraft,
        signingKey: AsymmetricKey.X509CertifiedExplicit,
        issuerBaseUrl: String,
        authenticationKey: PublicKey?,
        now: Instant,
    ): MintedCredentialResult {
        requireNotNull(authenticationKey) { "utopia_wholesale requires a key-binding public key" }
        return signMdocIssuerSigned(
            docTypeOrVct,
            buildMdocNamespacesFromDraft(resolvedDraft),
            signingKey,
            authenticationKey,
            now,
        )
    }
}

/** 9. Digital Payment Credential ISO mdoc (`payment_sca_mdoc`). */
class PaymentScaMdocCredentialFactory : ToolsCredentialFactory {
    override val configurationId = "payment_sca_mdoc"
    override val scope = "payment"
    override val format = CredentialFormat.Mdoc(DigitalPaymentCredential.CARD_DOCTYPE)
    override val docTypeOrVct = DigitalPaymentCredential.CARD_DOCTYPE
    override val name = "Payment card"
    override val logoAsset = "card_payment_sca_v2.jpg"
    override val requireKeyAttestation = false
    override val cryptographicBindingMethods = listOf("cose_key")

    override suspend fun buildDraft(
        identity: IdentityRecord,
        instanceId: String?,
        systemOfRecordStore: SystemOfRecordStore,
        now: Instant,
    ): CredentialClaimsDraft {
        val (pickedId, data, usingDefault) = pickRecordInstance(identity, scope, instanceId)
        val today = now.toLocalDateTime(TimeZone.UTC).date
        val acct = data?.str("account_number")
        val masked = data?.str("masked_account_reference")
            ?: acct?.let { it.takeLast(4).padStart(it.length, '*') }
            ?: "************1234"
        val fields = listOf(
            ClaimFieldDto("issuer_name", "Issuer name", "string", true, true, value = data?.str("issuer_name") ?: "Bank of Utopia"),
            ClaimFieldDto("payment_instrument_id", "Payment instrument ID", "string", false, true, value = data?.str("payment_instrument_id") ?: acct ?: "pi-00001"),
            ClaimFieldDto("masked_account_reference", "Masked account reference", "string", true, true, value = masked),
            ClaimFieldDto("holder_name", "Holder name", "string", true, true, value = data?.str("holder_name") ?: identity.displayName),
            ClaimFieldDto("issue_date", "Issue date", "date", true, true, value = data?.str("issue_date") ?: today.toString()),
            ClaimFieldDto("expiry_date", "Expiry date", "date", true, true, value = data?.str("expiry_date") ?: today.plus(4, DateTimeUnit.YEAR).toString()),
        )
        return CredentialClaimsDraft(
            configurationId = configurationId,
            format = format.formatId,
            docTypeOrVct = docTypeOrVct,
            identityId = identity.id,
            instanceId = pickedId,
            usingDefaultRecord = usingDefault,
            groups = listOf(
                ClaimNamespaceGroupDto(
                    id = DigitalPaymentCredential.CARD_NAMESPACE,
                    label = "Namespace: ${DigitalPaymentCredential.CARD_NAMESPACE}",
                    fields = fields,
                )
            ),
        )
    }

    override suspend fun mint(
        resolvedDraft: ResolvedCredentialDraft,
        signingKey: AsymmetricKey.X509CertifiedExplicit,
        issuerBaseUrl: String,
        authenticationKey: PublicKey?,
        now: Instant,
    ): MintedCredentialResult {
        requireNotNull(authenticationKey) { "payment_sca_mdoc requires a key-binding public key" }
        return signMdocIssuerSigned(
            docTypeOrVct,
            buildMdocNamespacesFromDraft(resolvedDraft),
            signingKey,
            authenticationKey,
            now,
        )
    }
}

/** 10. EMVCo Digital Payment Credential SD-JWT VC (`payment_sca_sd_jwt`). */
class PaymentScaSdJwtCredentialFactory : ToolsCredentialFactory {
    override val configurationId = "payment_sca_sd_jwt"
    override val scope = "payment"
    override val format = CredentialFormat.SdJwt(DigitalPaymentCredentialSdJwt.CARD_VCT)
    override val docTypeOrVct = DigitalPaymentCredentialSdJwt.CARD_VCT
    override val name = "Payment card"
    override val logoAsset = "card_payment_sca_v2.jpg"
    override val requireKeyAttestation = true
    override val cryptographicBindingMethods = listOf("jwk")

    override suspend fun buildDraft(
        identity: IdentityRecord,
        instanceId: String?,
        systemOfRecordStore: SystemOfRecordStore,
        now: Instant,
    ): CredentialClaimsDraft {
        val (pickedId, data, usingDefault) = pickRecordInstance(identity, scope, instanceId)
        val acct = data?.str("account_number")
        val lastFour = acct?.let { it.substring(max(0, it.length - 4)) }
            ?: data?.str("masked_account_reference")?.takeLast(4)
            ?: "1234"
        val credId = data?.str("payment_instrument_id")?.let { "urn:multipaz:cred:$it" }
            ?: "urn:multipaz:cred:${identity.id}:${pickedId ?: "default"}"
        val fields = listOf(
            ClaimFieldDto("credential_id", "Credential ID", "string", true, true, value = credId),
            ClaimFieldDto("network", "Card network", "string", true, true, value = data?.str("network") ?: "multipaz"),
            ClaimFieldDto("last_four", "Last four digits", "string", true, true, value = lastFour),
        )
        return CredentialClaimsDraft(
            configurationId = configurationId,
            format = format.formatId,
            docTypeOrVct = docTypeOrVct,
            identityId = identity.id,
            instanceId = pickedId,
            usingDefaultRecord = usingDefault,
            groups = listOf(ClaimNamespaceGroupDto("claims", "SD-JWT Claims", fields)),
        )
    }

    override suspend fun mint(
        resolvedDraft: ResolvedCredentialDraft,
        signingKey: AsymmetricKey.X509CertifiedExplicit,
        issuerBaseUrl: String,
        authenticationKey: PublicKey?,
        now: Instant,
    ): MintedCredentialResult {
        requireNotNull(authenticationKey) { "payment_sca_sd_jwt requires a key-binding public key" }
        val claims = buildJsonObject {
            for (field in resolvedDraft.base.groups.first().fields.filter { it.included }) {
                put(field.id, field.value.orEmpty())
            }
        }
        return signSdJwt(docTypeOrVct, claims, signingKey, issuerBaseUrl, authenticationKey, now)
    }
}

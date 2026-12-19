@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.frontend.admin

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject
import org.multipaz.tools.frontend.issuer.IdentityInstanceSummaryDto

@Serializable
data class AdminStatusDto(
    val enabled: Boolean,
    val authenticated: Boolean,
    val expiresAtEpochSeconds: Long? = null,
)

@Serializable
data class AdminLoginRequestDto(
    val password: String,
)

@Serializable
data class AddWalletRequestDto(
    val name: String,
    val walletAttestationCertPem: String,
    val keyAttestationCertPem: String,
)

@Serializable
data class UpdateWalletRequestDto(
    val newName: String? = null,
    val walletAttestationCertPem: String,
    val keyAttestationCertPem: String,
)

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

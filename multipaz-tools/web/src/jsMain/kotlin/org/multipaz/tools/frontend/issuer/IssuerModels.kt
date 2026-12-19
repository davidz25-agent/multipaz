@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.frontend.issuer

import kotlinx.serialization.Serializable

@Serializable
data class IssuerCertSummaryDto(
    val subject: String,
    val issuer: String,
    val algorithm: String,
    val notBeforeEpochSeconds: Long,
    val notAfterEpochSeconds: Long,
    val sha256Fingerprint: String,
    val certPem: String,
)

@Serializable
data class WalletCertSummaryDto(
    val subject: String,
    val subjectCommonName: String,
    val issuer: String,
    val algorithm: String,
    val notBeforeEpochSeconds: Long,
    val notAfterEpochSeconds: Long,
    val sha256Fingerprint: String,
    val certPem: String,
)

@Serializable
data class TrustedWalletDto(
    val name: String,
    val walletAttestationCert: WalletCertSummaryDto,
    val keyAttestationCert: WalletCertSummaryDto,
    val createdAtEpochSeconds: Long,
    val updatedAtEpochSeconds: Long,
)

@Serializable
data class CredentialConfigSummaryDto(
    val configurationId: String,
    val scope: String,
    val name: String,
    val format: String,
    val docTypeOrVct: String,
    val logoUrl: String,
    val keyless: Boolean,
    val requireKeyAttestation: Boolean,
    val acceptAndroidKeyAttestation: Boolean,
    val proofTypes: List<String>,
    val proofSigningAlgorithms: List<String>,
    val cryptographicBindingMethods: List<String>,
)

@Serializable
data class IssuerInfoDto(
    val issuerUrl: String,
    val credentialIssuerMetadataUrl: String,
    val oauthAuthorizationServerMetadataUrl: String,
    val iacaPemUrl: String,
    val iacaDerUrl: String,
    val iaca: IssuerCertSummaryDto,
    val ds: IssuerCertSummaryDto,
    val wallets: List<TrustedWalletDto>,
    val walletOnboardingIssueUrl: String,
    val credentials: List<CredentialConfigSummaryDto>,
)

@Serializable
data class IdentityInstanceSummaryDto(
    val instanceId: String,
    val title: String,
)

@Serializable
data class IdentitySummaryDto(
    val id: String,
    val builtIn: Boolean,
    val displayName: String,
    val givenName: String,
    val familyName: String,
    val birthDate: String,
    val portraitUrl: String? = null,
    val portraitMediaType: String,
    val portraitByteSize: Int,
    val signatureUrl: String? = null,
    val signatureMediaType: String? = null,
    val signatureByteSize: Int = 0,
    val availableScopes: List<String>,
    val instancesByScope: Map<String, List<IdentityInstanceSummaryDto>>,
)

@Serializable
data class EnumOptionDto(
    val value: String,
    val label: String,
)

@Serializable
data class DrivingPrivilegeRowDto(
    val vehicleCategoryCode: String,
    val issueDate: String = "",
    val expiryDate: String = "",
)

@Serializable
data class ImageFieldValueDto(
    val mediaType: String,
    val byteSize: Int,
    val previewUrl: String? = null,
    val rawBase64: String? = null,
    val unmodifiedRef: String? = null,
)

@Serializable
data class ClaimFieldDto(
    val id: String,
    val label: String,
    val type: String,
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

@Serializable
data class ClaimNamespaceGroupDto(
    val id: String,
    val label: String,
    val fields: List<ClaimFieldDto>,
)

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

@Serializable
data class PreauthorizedOfferRequestDto(
    val configurationId: String,
    val identityId: String,
    val instanceId: String? = null,
    val txKind: String = "none",
    val txPrompt: String? = null,
    val urlScheme: String = "openid-credential-offer",
    val draft: CredentialClaimsDraft? = null,
)

@Serializable
data class PreauthorizedOfferResponseDto(
    val configurationId: String,
    val offerUri: String,
    val offerJson: String,
    val txCode: String? = null,
    val txPrompt: String? = null,
    val expiresAtEpochSeconds: Long,
)

@Serializable
data class AuthorizeSessionInfoDto(
    val requestUri: String,
    val configurationId: String,
    val credentialName: String,
    val format: String,
    val docTypeOrVct: String,
    val scope: String,
    val clientId: String,
    val walletName: String,
    val redirectHost: String,
    val expiresAtEpochSeconds: Long,
)

@Serializable
data class AuthorizeDecisionRequestDto(
    val requestUri: String,
    val approved: Boolean,
    val identityId: String? = null,
    val instanceId: String? = null,
    val draft: CredentialClaimsDraft? = null,
)

@Serializable
data class AuthorizeDecisionResponseDto(
    val redirectUrl: String,
)

@Serializable
data class ImagePreviewRequestDto(
    val rawBase64: String,
)

@Serializable
data class ImagePreviewResponseDto(
    val mediaType: String,
    val byteSize: Int,
    val previewDataUri: String,
)

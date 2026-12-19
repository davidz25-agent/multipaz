package org.multipaz.tools.server.issuer

/**
 * Ordered registry of all 10 OpenID4VCI credential configurations served at `/issuer`.
 */
class ToolsCredentialFactoryRegistry(
    val factories: List<ToolsCredentialFactory> = defaultFactories(),
) {
    val byId: Map<String, ToolsCredentialFactory> = factories.associateBy { it.configurationId }
    val supportedScopes: Set<String> = factories.map { it.scope }.toSet()

    companion object {
        fun defaultFactories(): List<ToolsCredentialFactory> = listOf(
            MdlCredentialFactory(),
            MdocPidCredentialFactory(),
            SdJwtPidCredentialFactory(),
            AgeVerificationCredentialFactory(),
            UtopiaNaturalizationCredentialFactory(),
            UtopiaMovieTicketMdocCredentialFactory(),
            UtopiaMovieTicketSdJwtCredentialFactory(),
            UtopiaLoyaltyCredentialFactory(),
            PaymentScaMdocCredentialFactory(),
            PaymentScaSdJwtCredentialFactory(),
        )
    }
}

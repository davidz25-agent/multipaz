@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsBytes
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.routing.routing
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Bstr
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.cose.CoseSign1
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.provisioning.CredentialFormat
import org.multipaz.sdjwt.SdJwt
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Clock

class CredentialFactoriesAndCustomizationTest {

    private val json = Json { ignoreUnknownKeys = true }

    private fun withIssuerEnv(
        block: suspend (
            keyService: IssuerKeyService,
            sor: SystemOfRecordStore,
            registry: ToolsCredentialFactoryRegistry,
            service: OpenId4VciService,
        ) -> Unit,
    ) = runTest {
        val dir = Files.createTempDirectory("multipaz-factory-test")
        val storage = openIssuerDatabase(dir.resolve("issuer.db").toString())
        val keys = IssuerKeyService.create(storage, issuerBaseUrl = "https://tools.multipaz.org/issuer")
        val wallets = TrustedWalletStore.create(storage)
        val sor = SystemOfRecordStore.create(storage)
        val sessions = IssuanceSessionStore.create(storage)
        val nonces = IssuerNonceStore()
        val registry = ToolsCredentialFactoryRegistry()
        val service = OpenId4VciService(
            issuerBaseUrl = "https://tools.multipaz.org/issuer",
            keyService = keys,
            walletStore = wallets,
            systemOfRecordStore = sor,
            sessionStore = sessions,
            nonceStore = nonces,
            registry = registry,
        )
        try {
            block(keys, sor, registry, service)
        } finally {
            keys.close()
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun allTenFactoriesMintValidVerifiableCredentials() = withIssuerEnv { keys, sor, registry, _ ->
        assertEquals(10, registry.factories.size)
        val erika = assertNotNull(sor.getIdentity("erika_mustermann"))
        val signingKey = keys.getDsSigningKey()
        val deviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val now = Clock.System.now()

        for (factory in registry.factories) {
            val baseDraft = factory.buildDraft(erika, instanceId = null, systemOfRecordStore = sor, now = now)
            val resolved = validateAndResolveDraft(
                baseDraft = baseDraft,
                submittedDraft = baseDraft,
                systemOfRecordStore = sor,
                now = now,
                recomputeDerivedAge = factory::recomputeDerivedAge,
            )
            val minted = factory.mint(
                resolvedDraft = resolved,
                signingKey = signingKey,
                issuerBaseUrl = "https://tools.multipaz.org/issuer",
                authenticationKey = if (factory.isKeyless) null else deviceKey,
                now = now,
            )
            assertTrue(minted.credential.isNotBlank(), "Empty credential for ${factory.configurationId}")

            when (factory.format) {
                is CredentialFormat.Mdoc -> {
                    val issuerSigned = Cbor.decode(minted.credential.fromBase64Url()) as CborMap
                    val issuerAuth = CoseSign1.fromDataItem(issuerSigned["issuerAuth"])
                    // Verify DS signature with DS public key and verify DS cert chains to IACA.
                    val dsChain = issuerAuth.unprotectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN)]!!.asX509CertChain
                    assertEquals(1, dsChain.certificates.size)
                    val dsCert = dsChain.certificates.first()
                    dsCert.verify(keys.iacaCert.publicKey)
                    Cose.coseSign1Check(
                        publicKey = dsCert.publicKey,
                        detachedData = null,
                        signature = issuerAuth,
                        signatureAlgorithm = Algorithm.ESP256,
                    )
                }
                is CredentialFormat.SdJwt -> {
                    val sdJwt = SdJwt.fromCompactSerialization(minted.credential)
                    val claims = sdJwt.verify(keys.getDsSigningKey().certChain.certificates.first().publicKey)
                    assertEquals(factory.docTypeOrVct, claims["vct"]?.jsonPrimitive?.content)
                }
            }
        }
    }

    @Test
    fun jayPegY2kPreservesRawJp2BytesAndDecodesPngPreview() = withIssuerEnv { keys, sor, registry, service ->
        val jay = assertNotNull(sor.getIdentity("jay_peg_y2k"))
        val (rawPortrait, rawMime) = assertNotNull(sor.getPortraitRaw("jay_peg_y2k"))
        assertEquals("image/jp2", rawMime)
        // JP2 signature box magic: 00 00 00 0c 6a 50 20 20 0d 0a 87 0a
        val jp2Magic = byteArrayOf(0x00, 0x00, 0x00, 0x0c, 0x6a, 0x50, 0x20, 0x20, 0x0d, 0x0a, 0x87.toByte(), 0x0a)
        assertTrue(rawPortrait.toByteArray().take(12).toByteArray().contentEquals(jp2Magic))

        val mdlFactory = assertNotNull(registry.byId["mDL"])
        val now = Clock.System.now()
        val draft = mdlFactory.buildDraft(jay, null, sor, now)
        val resolved = validateAndResolveDraft(draft, draft, sor, now, mdlFactory::recomputeDerivedAge)
        val deviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val minted = mdlFactory.mint(resolved, keys.getDsSigningKey(), "https://tools.multipaz.org/issuer", deviceKey, now)

        val issuerSigned = Cbor.decode(minted.credential.fromBase64Url()) as CborMap
        val namespaces = issuerSigned["nameSpaces"] as CborMap
        val mdlItems = namespaces["org.iso.18013.5.1"].asArray
        val portraitBytes = mdlItems
            .map { it.asTaggedEncodedCbor as CborMap }
            .first { it["elementIdentifier"].asTstr == "portrait" }["elementValue"].asBstr
        assertTrue(portraitBytes.toByteArray().take(12).toByteArray().contentEquals(jp2Magic), "Minted mDL portrait must stay raw JP2")

        testApplication {
            application {
                routing { configureIssuerEndpoints(service) }
            }
            // Portrait preview route decodes JP2 -> PNG for browser rendering.
            val previewResp = client.get("/api/issuer/identities/jay_peg_y2k/portrait")
            assertEquals(HttpStatusCode.OK, previewResp.status)
            assertEquals(ContentType.Image.PNG, previewResp.contentType()?.withoutParameters())
            val pngBytes = previewResp.bodyAsBytes()
            assertEquals(0x89.toByte(), pngBytes[0])
            assertEquals('P'.code.toByte(), pngBytes[1])
            assertEquals('N'.code.toByte(), pngBytes[2])
            assertEquals('G'.code.toByte(), pngBytes[3])

            // POST /api/issuer/preview-image decodes uploaded JP2.
            val apiPreview = client.post("/api/issuer/preview-image") {
                contentType(ContentType.Application.Json)
                setBody(buildJsonObject { put("rawBase64", rawPortrait.toBase64()) }.toString())
            }
            assertEquals(HttpStatusCode.OK, apiPreview.status)
            val parsed = json.parseToJsonElement(apiPreview.bodyAsText()).jsonObject
            assertEquals("image/jp2", parsed["mediaType"]!!.jsonPrimitive.content)
            assertTrue(parsed["previewDataUri"]!!.jsonPrimitive.content.startsWith("data:image/png;base64,"))

            // Invalid image bytes rejected with 400.
            val badPreview = client.post("/api/issuer/preview-image") {
                contentType(ContentType.Application.Json)
                setBody(buildJsonObject { put("rawBase64", byteArrayOf(1, 2, 3, 4, 5, 6).let { kotlinx.io.bytestring.ByteString(it).toBase64() }) }.toString())
            }
            assertEquals(HttpStatusCode.BadRequest, badPreview.status)
        }
    }

    @Test
    fun missingRecordFallbackDerivedAgeSyncAndValidation() = withIssuerEnv { keys, sor, registry, _ ->
        val jay = assertNotNull(sor.getIdentity("jay_peg_y2k"))
        val now = Clock.System.now()

        // Option A: Jay lacks a movie ticket record -> usingDefaultRecord = true with editable defaults.
        val movieFactory = assertNotNull(registry.byId["utopia_movie_ticket_mdoc"])
        val movieDraft = movieFactory.buildDraft(jay, null, sor, now)
        assertTrue(movieDraft.usingDefaultRecord)
        val movieResolved = validateAndResolveDraft(movieDraft, movieDraft, sor, now, movieFactory::recomputeDerivedAge)
        val movieMinted = movieFactory.mint(movieResolved, keys.getDsSigningKey(), "https://tools.multipaz.org/issuer", null, now)
        assertTrue(movieMinted.credential.isNotBlank())

        // Age Verification: auto-sync recomputes age_over_18=false for minor DOB; manual override preserves explicit value.
        val avFactory = assertNotNull(registry.byId["mDoc-AgeVerification"])
        val erika = assertNotNull(sor.getIdentity("erika_mustermann"))
        val avBase = avFactory.buildDraft(erika, null, sor, now)

        val autoSyncDraft = avBase.copy(
            derivedAgeAutoSync = true,
            derivedAgeSourceBirthDate = "2018-01-01",
        )
        val autoResolved = validateAndResolveDraft(avBase, autoSyncDraft, sor, now, avFactory::recomputeDerivedAge)
        val autoAge18 = autoResolved.base.groups.first().fields.first { it.id == "age_over_18" }.value
        assertEquals("false", autoAge18)

        val manualDraft = avBase.copy(
            derivedAgeAutoSync = false,
            groups = avBase.groups.map { g ->
                g.copy(fields = g.fields.map { f -> if (f.id == "age_over_18") f.copy(value = "false") else f })
            },
        )
        val manualResolved = validateAndResolveDraft(avBase, manualDraft, sor, now, avFactory::recomputeDerivedAge)
        val manualAge18 = manualResolved.base.groups.first().fields.first { it.id == "age_over_18" }.value
        assertEquals("false", manualAge18)

        // Unknown group/field rejected.
        val unknownGroupDraft = avBase.copy(
            groups = avBase.groups + ClaimNamespaceGroupDto("evil.ns", "Evil", emptyList())
        )
        assertFailsWith<IllegalArgumentException> {
            validateAndResolveDraft(avBase, unknownGroupDraft, sor, now, avFactory::recomputeDerivedAge)
        }

        // Max Mustermann has 2 payment instances.
        val max = assertNotNull(sor.getIdentity("max_mustermann"))
        assertEquals(2, max.records["payment"]?.size)

        // Synthetic age personas present.
        assertNotNull(sor.getIdentity("maya_chen"))
        assertNotNull(sor.getIdentity("liam_oconnor"))
        assertNotNull(sor.getIdentity("dorothy_vance"))
        assertNotNull(sor.getIdentity("phileas_foggbottom"))
        assertEquals(7, sor.listIdentitySummaries().size)

        // All 7 built-in identities have valid portraits and cursive signatures.
        assertEquals("dorothy_vance.jpg", sor.getIdentity("dorothy_vance")!!.portraitResource)
        assertEquals("liam_oconnor.jpg", sor.getIdentity("liam_oconnor")!!.portraitResource)
        assertEquals("maya_chen.jpg", sor.getIdentity("maya_chen")!!.portraitResource)
        assertEquals("red", sor.getIdentity("liam_oconnor")!!.records["mDL"]?.values?.first()?.get("hair_colour")?.jsonPrimitive?.content)
        for (summary in sor.listIdentitySummaries()) {
            assertNotNull(sor.getPortraitRaw(summary.id), "Missing portrait for ${summary.id}")
            val sigRaw = assertNotNull(sor.getSignatureRaw(summary.id), "Missing signature for ${summary.id}")
            assertEquals("image/jpeg", sigRaw.second)
            assertNotNull(sor.getSignaturePreview(summary.id))
            assertEquals("/api/issuer/identities/${summary.id}/signature", summary.signatureUrl)
        }

        // mDL draft includes signature_usual_mark and mints it as a CBOR Bstr inside org.iso.18013.5.1.
        val mdlFactory = assertNotNull(registry.byId["mDL"])
        val dorothy = assertNotNull(sor.getIdentity("dorothy_vance"))
        val mdlBase = mdlFactory.buildDraft(dorothy, null, sor, now)
        val sigField = mdlBase.groups.first().fields.first { it.id == "signature_usual_mark" }
        assertTrue(sigField.included)
        assertEquals("identity_signature:dorothy_vance", sigField.imageValue?.unmodifiedRef)
        val mdlResolved = validateAndResolveDraft(mdlBase, mdlBase, sor, now, mdlFactory::recomputeDerivedAge)
        val mdlDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val mdlMinted = mdlFactory.mint(mdlResolved, keys.getDsSigningKey(), "https://tools.multipaz.org/issuer", mdlDeviceKey, now)
        val issuerSigned = Cbor.decode(mdlMinted.credential.fromBase64Url()) as CborMap
        val nsItems = (issuerSigned["nameSpaces"] as CborMap)["org.iso.18013.5.1"] as org.multipaz.cbor.CborArray
        val hasSig = nsItems.items.any { item ->
            val decoded = Cbor.decode((item as org.multipaz.cbor.Tagged).taggedItem.asBstr) as CborMap
            decoded["elementIdentifier"].asTstr == "signature_usual_mark" &&
                decoded["elementValue"] is org.multipaz.cbor.Bstr &&
                decoded["elementValue"].asBstr.size > 0
        }
        assertTrue(hasSig, "Expected signature_usual_mark Bstr inside minted mDL")
    }
}

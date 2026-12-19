@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.HybridPublicKey
import org.multipaz.crypto.MlDsaPublicKey
import org.multipaz.crypto.RsaPublicKey
import org.multipaz.crypto.SignatureVerificationException
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509CertChainValidationException
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import org.multipaz.util.fromBase64
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Paths
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * Thrown when adding or renaming a wallet collides with an existing registered wallet name.
 */
class DuplicateWalletException(message: String) : IllegalStateException(message)

/**
 * Thrown when referencing a wallet name that is not registered.
 */
class WalletNotFoundException(message: String) : NoSuchElementException(message)

/**
 * Public certificate summary for a wallet attestation or key attestation X.509 certificate.
 */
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

/**
 * Public DTO representing one registered trusted wallet entry.
 */
@Serializable
data class TrustedWalletDto(
    val name: String,
    val walletAttestationCert: WalletCertSummaryDto,
    val keyAttestationCert: WalletCertSummaryDto,
    val createdAtEpochSeconds: Long,
    val updatedAtEpochSeconds: Long,
)

/**
 * Persisted wallet entry holding parsed certificates for fast chain verification.
 */
data class TrustedWalletRecord(
    val normalizedName: String,
    val displayName: String,
    val walletAttestationCert: X509Cert,
    val keyAttestationCert: X509Cert,
    val createdAtEpochSeconds: Long,
    val updatedAtEpochSeconds: Long,
) {
    /**
     * Converts this record into a public [TrustedWalletDto].
     */
    fun toDto(): TrustedWalletDto = TrustedWalletDto(
        name = displayName,
        walletAttestationCert = certSummary(walletAttestationCert),
        keyAttestationCert = certSummary(keyAttestationCert),
        createdAtEpochSeconds = createdAtEpochSeconds,
        updatedAtEpochSeconds = updatedAtEpochSeconds,
    )
}

@Serializable
private data class StoredWalletEntry(
    val name: String,
    val walletAttestationCertPem: String,
    val keyAttestationCertPem: String,
    val createdAtEpochSeconds: Long,
    val updatedAtEpochSeconds: Long,
)

@Serializable
private data class SeedWalletEntry(
    val name: String,
    val walletAttestationCertPem: String,
    val keyAttestationCertPem: String,
)

private fun certSummary(cert: X509Cert): WalletCertSummaryDto {
    val alg = when (val pub = cert.publicKey) {
        is EcPublicKey -> "EC ${pub.curve.jwkName}"
        is RsaPublicKey -> "RSA-${pub.modulus.size * 8}"
        is MlDsaPublicKey -> pub.algorithm.name
        is HybridPublicKey -> pub.algorithm.name
        else -> pub::class.simpleName ?: "Unknown"
    }
    val cn = cert.subject.commonName?.takeIf { it.isNotBlank() } ?: cert.subject.name
    return WalletCertSummaryDto(
        subject = cert.subject.name,
        subjectCommonName = cn,
        issuer = cert.issuer.name,
        algorithm = alg,
        notBeforeEpochSeconds = cert.validityNotBefore.epochSeconds,
        notAfterEpochSeconds = cert.validityNotAfter.epochSeconds,
        sha256Fingerprint = computeCertSha256Fingerprint(cert),
        certPem = cert.toPem(),
    )
}

/**
 * SQLite-backed store of trusted wallets indexed by wallet name.
 *
 * Each wallet entry requires both an X.509 wallet attestation certificate and an X.509 key
 * attestation certificate (bare JWKs are rejected). During OpenID4VCI credential issuance,
 * key attestation chains are verified against the **same** wallet that authenticated the session.
 */
class TrustedWalletStore private constructor(
    private val table: StorageTable,
    private val clock: Clock,
) {
    private val mutex = Mutex()
    private val records = linkedMapOf<String, TrustedWalletRecord>()

    private suspend fun loadAll() {
        val rows = table.enumerateWithData()
        val loaded = rows.map { (key, value) ->
            val stored = json.decodeFromString(StoredWalletEntry.serializer(), value.toByteArray().decodeToString())
            val walletCert = parseSingleX509Cert(stored.walletAttestationCertPem, "walletAttestationCert")
            val keyCert = parseSingleX509Cert(stored.keyAttestationCertPem, "keyAttestationCert")
            key to TrustedWalletRecord(
                normalizedName = key,
                displayName = stored.name,
                walletAttestationCert = walletCert,
                keyAttestationCert = keyCert,
                createdAtEpochSeconds = stored.createdAtEpochSeconds,
                updatedAtEpochSeconds = stored.updatedAtEpochSeconds,
            )
        }.sortedBy { it.second.displayName.lowercase() }
        records.clear()
        for ((k, v) in loaded) {
            records[k] = v
        }
    }

    /**
     * Returns all registered wallets sorted case-insensitively by display name.
     */
    suspend fun listWallets(): List<TrustedWalletDto> = mutex.withLock {
        records.values.sortedBy { it.displayName.lowercase() }.map { it.toDto() }
    }

    /**
     * Looks up a registered wallet by case-insensitive [name].
     */
    suspend fun getWallet(name: String): TrustedWalletRecord? = mutex.withLock {
        records[normalizeWalletName(name)]
    }

    /**
     * Registers a new wallet entry requiring both [walletCertPem] and [keyCertPem].
     *
     * @throws IllegalArgumentException if [name] or either certificate is invalid.
     * @throws DuplicateWalletException if a wallet with the same normalized name already exists.
     */
    suspend fun addWallet(
        name: String,
        walletCertPem: String,
        keyCertPem: String,
    ): TrustedWalletDto = mutex.withLock {
        val displayName = validateWalletName(name)
        val normalized = normalizeWalletName(displayName)
        if (records.containsKey(normalized)) {
            throw DuplicateWalletException("Wallet '$displayName' is already registered")
        }
        val walletCert = parseSingleX509Cert(walletCertPem, "walletAttestationCert")
        val keyCert = parseSingleX509Cert(keyCertPem, "keyAttestationCert")
        val nowSec = clock.now().epochSeconds
        val record = TrustedWalletRecord(
            normalizedName = normalized,
            displayName = displayName,
            walletAttestationCert = walletCert,
            keyAttestationCert = keyCert,
            createdAtEpochSeconds = nowSec,
            updatedAtEpochSeconds = nowSec,
        )
        persistRecord(record, isNew = true)
        records[normalized] = record
        record.toDto()
    }

    /**
     * Updates an existing wallet identified by [existingName], optionally renaming it to [newName].
     *
     * @throws WalletNotFoundException if [existingName] is not registered.
     * @throws DuplicateWalletException if [newName] conflicts with a different registered wallet.
     * @throws IllegalArgumentException if the name or either certificate is invalid.
     */
    suspend fun updateWallet(
        existingName: String,
        newName: String?,
        walletCertPem: String,
        keyCertPem: String,
    ): TrustedWalletDto = mutex.withLock {
        val oldKey = normalizeWalletName(existingName)
        val existing = records[oldKey]
            ?: throw WalletNotFoundException("Wallet '$existingName' not found")
        val displayName = if (newName != null && newName.isNotBlank()) validateWalletName(newName) else existing.displayName
        val newKey = normalizeWalletName(displayName)
        if (newKey != oldKey && records.containsKey(newKey)) {
            throw DuplicateWalletException("Wallet '$displayName' is already registered")
        }
        val walletCert = parseSingleX509Cert(walletCertPem, "walletAttestationCert")
        val keyCert = parseSingleX509Cert(keyCertPem, "keyAttestationCert")
        val nowSec = clock.now().epochSeconds
        val updated = TrustedWalletRecord(
            normalizedName = newKey,
            displayName = displayName,
            walletAttestationCert = walletCert,
            keyAttestationCert = keyCert,
            createdAtEpochSeconds = existing.createdAtEpochSeconds,
            updatedAtEpochSeconds = nowSec,
        )
        if (newKey != oldKey) {
            persistRecord(updated, isNew = true)
            table.delete(key = oldKey)
            records.remove(oldKey)
        } else {
            persistRecord(updated, isNew = false)
        }
        records[newKey] = updated
        updated.toDto()
    }

    /**
     * Removes the wallet identified by [name].
     *
     * @throws WalletNotFoundException if [name] is not registered.
     */
    suspend fun deleteWallet(name: String) = mutex.withLock {
        val key = normalizeWalletName(name)
        if (!records.containsKey(key)) {
            throw WalletNotFoundException("Wallet '$name' not found")
        }
        table.delete(key = key)
        records.remove(key)
    }

    /**
     * Verifies a wallet attestation JWT certificate [chain] against all registered wallets'
     * `walletAttestationCert`.
     *
     * @return the matching [TrustedWalletRecord], or `null` if no registered wallet matches.
     */
    suspend fun verifyWalletAttestationChain(
        chain: X509CertChain,
        atTime: Instant = clock.now(),
    ): TrustedWalletRecord? {
        val snapshot = mutex.withLock { records.values.toList() }
        for (record in snapshot) {
            if (matchesTrustedCertificate(chain, record.walletAttestationCert, atTime)) {
                return record
            }
        }
        return null
    }

    /**
     * Verifies a key attestation JWT certificate [chain] against the registered wallet identified
     * by [expectedWalletName].
     *
     * Fail-closed: if [expectedWalletName] is not registered or the chain does not validate to
     * that wallet's `keyAttestationCert`, returns `null`.
     */
    suspend fun verifyKeyAttestationChain(
        chain: X509CertChain,
        expectedWalletName: String,
        atTime: Instant = clock.now(),
    ): TrustedWalletRecord? {
        val key = normalizeWalletName(expectedWalletName)
        val record = mutex.withLock { records[key] } ?: return null
        return if (matchesTrustedCertificate(chain, record.keyAttestationCert, atTime)) record else null
    }

    private suspend fun persistRecord(record: TrustedWalletRecord, isNew: Boolean) {
        val encoded = json.encodeToString(
            StoredWalletEntry.serializer(),
            StoredWalletEntry(
                name = record.displayName,
                walletAttestationCertPem = record.walletAttestationCert.toPem(),
                keyAttestationCertPem = record.keyAttestationCert.toPem(),
                createdAtEpochSeconds = record.createdAtEpochSeconds,
                updatedAtEpochSeconds = record.updatedAtEpochSeconds,
            ),
        )
        val bytes = ByteString(encoded.encodeToByteArray())
        if (isNew) {
            table.insert(key = record.normalizedName, data = bytes)
        } else {
            table.update(key = record.normalizedName, data = bytes)
        }
    }

    companion object {
        private const val MAX_WALLET_NAME_LENGTH = 80
        private const val MAX_CERT_INPUT_CHARS = 32 * 1024
        internal const val ENV_WALLETS_FILE = "ISSUER_WALLETS_FILE"
        internal const val DEFAULT_WALLETS_FILE = "data/issuer_wallets.json"

        private val json = Json { ignoreUnknownKeys = false }

        private val tableSpec = StorageTableSpec(
            name = "issuer_trusted_wallets",
            supportPartitions = false,
            supportExpiration = false,
        )

        internal fun normalizeWalletName(name: String): String = name.trim().lowercase()

        internal fun validateWalletName(rawName: String): String {
            val trimmed = rawName.trim()
            require(trimmed.isNotEmpty() && trimmed.length <= MAX_WALLET_NAME_LENGTH) {
                "Wallet name must be between 1 and $MAX_WALLET_NAME_LENGTH characters"
            }
            require(trimmed.none { it.code < 0x20 || it.code == 0x7F }) {
                "Wallet name must not contain control characters"
            }
            return trimmed
        }

        /**
         * Parses and validates exactly one X.509 certificate encoded as a PEM block.
         *
         * Rejects private key material, multi-certificate bundles, oversized inputs, and
         * malformed certificates.
         *
         * @throws IllegalArgumentException if [rawPem] is not a single valid X.509 certificate.
         */
        suspend fun parseSingleX509Cert(rawPem: String, fieldName: String = "certificate"): X509Cert {
            require(rawPem.length <= MAX_CERT_INPUT_CHARS) {
                "$fieldName exceeds maximum allowed length"
            }
            val trimmed = rawPem.trim()
            require(trimmed.isNotEmpty()) { "$fieldName is required" }
            require(!trimmed.contains("PRIVATE KEY", ignoreCase = true)) {
                "$fieldName must not contain private key material"
            }
            val nonEmptyLines = trimmed.lines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }
            require(
                nonEmptyLines.size >= 3 &&
                    nonEmptyLines.first() == "-----BEGIN CERTIFICATE-----" &&
                    nonEmptyLines.last() == "-----END CERTIFICATE-----" &&
                    nonEmptyLines.subList(1, nonEmptyLines.size - 1).none {
                        it.startsWith("-----") || it.contains("-----BEGIN ") || it.contains("-----END ")
                    },
            ) {
                "$fieldName must contain exactly one PEM CERTIFICATE block"
            }
            return try {
                val cert = X509Cert.fromPem(trimmed)
                // Access publicKey eagerly to reject unsupported/malformed SubjectPublicKeyInfo.
                cert.publicKey
                require(cert.validityNotAfter >= cert.validityNotBefore) {
                    "validityNotAfter precedes validityNotBefore"
                }
                if (cert.subject == cert.issuer) {
                    cert.verify(cert.publicKey)
                }
                cert
            } catch (e: CancellationException) {
                throw e
            } catch (e: IllegalArgumentException) {
                throw e
            } catch (e: Exception) {
                throw IllegalArgumentException("Invalid X.509 certificate in $fieldName: ${e.message}", e)
            }
        }

        /**
         * Parses a single X.509 certificate from either PEM text or base64-encoded DER bytes.
         */
        suspend fun parsePemOrBase64DerCert(raw: String, fieldName: String): X509Cert {
            val trimmed = raw.trim()
            return if (trimmed.contains("-----BEGIN CERTIFICATE-----")) {
                parseSingleX509Cert(trimmed, fieldName)
            } else {
                require(trimmed.length <= MAX_CERT_INPUT_CHARS) { "$fieldName exceeds maximum allowed length" }
                require(!trimmed.contains("PRIVATE KEY", ignoreCase = true)) {
                    "$fieldName must not contain private key material"
                }
                val derBytes = try {
                    trimmed.filterNot { it.isWhitespace() }.fromBase64()
                } catch (e: IllegalArgumentException) {
                    throw IllegalArgumentException("Invalid $fieldName encoding (expected PEM certificate)", e)
                }
                val cert = try {
                    X509Cert(derBytes).also {
                        it.publicKey
                        require(it.validityNotAfter >= it.validityNotBefore) {
                            "validityNotAfter precedes validityNotBefore"
                        }
                        if (it.subject == it.issuer) {
                            it.verify(it.publicKey)
                        }
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: IllegalArgumentException) {
                    throw e
                } catch (e: Exception) {
                    throw IllegalArgumentException("Invalid X.509 certificate in $fieldName: ${e.message}", e)
                }
                cert
            }
        }

        private suspend fun matchesTrustedCertificate(
            chain: X509CertChain,
            trustedCert: X509Cert,
            atTime: Instant,
        ): Boolean {
            if (chain.certificates.isEmpty()) return false
            if (atTime < trustedCert.validityNotBefore || atTime > trustedCert.validityNotAfter) {
                return false
            }
            // Exact pinned leaf certificate match (for direct attestation signer cert registration).
            if (chain.certificates.size == 1 && chain.certificates.first().encoded == trustedCert.encoded) {
                val leaf = chain.certificates.first()
                if (atTime < leaf.validityNotBefore || atTime > leaf.validityNotAfter) {
                    return false
                }
                return try {
                    if (leaf.subject == leaf.issuer) {
                        leaf.verify(leaf.publicKey)
                    }
                    true
                } catch (e: CancellationException) {
                    throw e
                } catch (_: SignatureVerificationException) {
                    false
                } catch (_: IllegalArgumentException) {
                    false
                }
            }
            // Otherwise validate the presented chain up to trustedCert as a CA anchor.
            val combined = if (chain.certificates.last().encoded == trustedCert.encoded) {
                chain
            } else {
                X509CertChain(chain.certificates + trustedCert)
            }
            return try {
                combined.validate(validateAt = atTime)
                if (trustedCert.subject == trustedCert.issuer) {
                    trustedCert.verify(trustedCert.publicKey)
                }
                true
            } catch (e: CancellationException) {
                throw e
            } catch (_: X509CertChainValidationException) {
                false
            } catch (_: SignatureVerificationException) {
                false
            } catch (_: IllegalArgumentException) {
                false
            }
        }

        /**
         * Creates a [TrustedWalletStore] backed by [storage], optionally seeding initial wallets
         * from `ISSUER_WALLETS_FILE` or `data/issuer_wallets.json` when the table is empty.
         */
        suspend fun create(
            storage: Storage,
            clock: Clock = Clock.System,
            envProvider: (String) -> String? = System::getenv,
            defaultSeedFile: String = DEFAULT_WALLETS_FILE,
        ): TrustedWalletStore {
            val table = storage.getTable(tableSpec)
            val store = TrustedWalletStore(table = table, clock = clock)
            store.loadAll()
            if (store.records.isEmpty()) {
                val seedPath = envProvider(ENV_WALLETS_FILE)?.trim()?.takeIf { it.isNotEmpty() }
                    ?: defaultSeedFile.takeIf { Files.isRegularFile(Paths.get(it)) }
                if (seedPath != null) {
                    val path = Paths.get(seedPath)
                    if (!Files.isRegularFile(path)) {
                        throw IllegalStateException("$ENV_WALLETS_FILE does not exist: $seedPath")
                    }
                    val content = Files.readString(path, StandardCharsets.UTF_8)
                    val entries = json.decodeFromString(
                        kotlinx.serialization.builtins.ListSerializer(SeedWalletEntry.serializer()),
                        content,
                    )
                    for (entry in entries) {
                        store.addWallet(entry.name, entry.walletAttestationCertPem, entry.keyAttestationCertPem)
                    }
                }
            }
            return store
        }
    }
}

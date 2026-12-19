@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import kotlinx.io.files.Path
import kotlinx.io.files.SystemFileSystem
import kotlinx.serialization.Serializable
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Uint
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.Pkcs12
import org.multipaz.crypto.SecretKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.crypto.secureZero
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import org.multipaz.storage.jdbc.JdbcStorage
import org.multipaz.tools.server.TrustedIssuerEntryDto
import org.multipaz.util.fromBase64
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import org.multipaz.util.toHex
import java.nio.file.Files
import java.nio.file.Paths
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant

/**
 * Purpose tag embedded as authenticated associated data (AAD) in encrypted opaque tokens.
 */
enum class OpaqueCodeType(val tag: Byte) {
    PAR_CODE(1),
    AUTHORIZATION_CODE(2),
    PRE_AUTHORIZED_CODE(3),
    ACCESS_TOKEN(4),
    REFRESH_TOKEN(5),
    ADMIN_SESSION(6),
}

/**
 * Public certificate summary metadata returned to web clients.
 */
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

/**
 * Opens or creates the SQLite database used by the issuer and server admin services,
 * applying owner-only POSIX permissions (`0700` on a newly created parent directory,
 * `0600` on a newly created database file).
 */
fun openIssuerDatabase(
    dbPath: String = System.getenv("ISSUER_DB_PATH")?.trim()?.takeIf { it.isNotEmpty() } ?: "data/issuer.db",
): JdbcStorage {
    val path = Path(dbPath)
    val parent = path.parent
    val parentExisted = parent != null && SystemFileSystem.exists(parent)
    if (parent != null) {
        SystemFileSystem.createDirectories(parent)
        if (!parentExisted) {
            setPosixPermissionsQuietly(parent.toString(), "rwx------")
        }
    }
    val nioDbPath = Paths.get(dbPath)
    val dbExisted = Files.exists(nioDbPath)
    if (!dbExisted) {
        try {
            Files.createFile(
                nioDbPath,
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")),
            )
        } catch (_: UnsupportedOperationException) {
            // SQLite creates the file lazily on non-POSIX filesystems.
        }
    }
    val storage = JdbcStorage("jdbc:sqlite:$dbPath")
    if (!dbExisted) {
        setPosixPermissionsQuietly(dbPath, "rw-------")
    }
    return storage
}

private fun setPosixPermissionsQuietly(path: String, perms: String) {
    try {
        Files.setPosixFilePermissions(Paths.get(path), PosixFilePermissions.fromString(perms))
    } catch (_: UnsupportedOperationException) {
        // Non-POSIX filesystems do not support POSIX permission bits.
    }
}

internal fun computeCertSha256Fingerprint(cert: X509Cert): String =
    ByteString(MessageDigest.getInstance("SHA-256").digest(cert.encoded.toByteArray()))
        .toHex()
        .uppercase()
        .chunked(2)
        .joinToString(":")

/**
 * Manages the OpenID4VCI issuer's persistent IACA root certificate, rotating Document Signer (DS)
 * key pair, and AES-256-GCM symmetric secret used to protect opaque protocol tokens and admin
 * session cookies.
 *
 * Implements [AutoCloseable] to wipe secret and private key material on shutdown.
 */
class IssuerKeyService private constructor(
    private val keysTable: StorageTable,
    private val iacaSigningKey: AsymmetricKey.X509CertifiedExplicit,
    private val initialDsSigningKey: AsymmetricKey.X509CertifiedExplicit,
    private val secretKey: SecretKey,
    private val clock: Clock,
    private val random: Random,
) : AutoCloseable {
    private val dsMutex = Mutex()
    private var currentDsKey: AsymmetricKey.X509CertifiedExplicit = initialDsSigningKey

    /** The issuer's self-signed IACA root certificate. */
    val iacaCert: X509Cert = iacaSigningKey.certChain.certificates.first()

    /** Public summary metadata describing [iacaCert]. */
    val iacaSummary: IssuerCertSummaryDto = buildCertSummary(iacaCert, iacaSigningKey.algorithm.name)

    /**
     * Returns the current Document Signer key pair, rotating and persisting a new DS key if the
     * active DS certificate is within [DS_ROTATION_THRESHOLD] of expiration.
     */
    suspend fun getDsSigningKey(): AsymmetricKey.X509CertifiedExplicit = dsMutex.withLock {
        val now = clock.now()
        val dsCert = currentDsKey.certChain.certificates.first()
        if (dsCert.validityNotAfter - now > DS_ROTATION_THRESHOLD) {
            return@withLock currentDsKey
        }
        val rotated = generateAndPersistDsKey(
            keysTable = keysTable,
            iacaKey = iacaSigningKey,
            now = now,
            replaceExisting = true,
        )
        currentDsKey.privateKey.close()
        currentDsKey = rotated
        rotated
    }

    /**
     * Returns the current Document Signer certificate summary (leaf cert + metadata).
     */
    suspend fun getDsCertSummary(): IssuerCertSummaryDto {
        val dsKey = getDsSigningKey()
        return buildCertSummary(dsKey.certChain.certificates.first(), dsKey.algorithm.name)
    }

    /**
     * Returns a [TrustedIssuerEntryDto] for injecting this server's IACA root into
     * `TrustedIssuersService` so `/verifier` and `/verifier-openid4vp` trust credentials minted
     * by `/issuer` automatically.
     */
    fun toTrustedIssuerEntryDto(): TrustedIssuerEntryDto = TrustedIssuerEntryDto(
        displayName = "Multipaz Tools Issuer",
        displayIconUrl = null,
        privacyPolicyUrl = null,
        testOnly = false,
        certificate = iacaCert.toPem(),
    )

    /**
     * Encrypts [id] with AES-256-GCM bound to [type] and an expiration timestamp.
     *
     * @throws IllegalArgumentException if [id] UTF-8 encoding exceeds 255 bytes or [expiresIn] is non-positive.
     */
    suspend fun encryptOpaque(
        type: OpaqueCodeType,
        id: String,
        expiresIn: Duration,
    ): String {
        val idBytes = id.encodeToByteArray()
        require(idBytes.size <= 255) { "Opaque token id exceeds 255 bytes" }
        require(expiresIn > Duration.ZERO) { "Opaque token expiresIn must be positive" }
        val expiration = clock.now() + expiresIn
        val payload = ByteStringBuilder().apply {
            append(type.tag)
            append(idBytes.size.toByte())
            append(idBytes)
            append(Cbor.encode(Uint(expiration.epochSeconds.toULong())).toByteArray())
        }.toByteString()
        val iv = ByteString(random.nextBytes(GCM_IV_BYTES))
        val aad = ByteString(byteArrayOf(type.tag))
        val ciphertext = Crypto.encrypt(
            algorithm = Algorithm.A256GCM,
            key = secretKey,
            nonce = iv,
            messagePlaintext = payload,
            aad = aad,
        )
        return ByteStringBuilder(GCM_IV_BYTES + ciphertext.size).apply {
            append(iv.toByteArray())
            append(ciphertext.toByteArray())
        }.toByteString().toBase64Url()
    }

    /**
     * Decrypts and validates an opaque token produced by [encryptOpaque].
     *
     * @throws IllegalArgumentException if [code] is malformed, fails authentication, has the wrong
     *   [OpaqueCodeType], or is expired.
     */
    suspend fun decryptOpaque(
        expectedType: OpaqueCodeType,
        code: String,
    ): String {
        require(code.isNotBlank() && code.length <= MAX_OPAQUE_CODE_LENGTH) {
            "Malformed opaque token"
        }
        val combined = try {
            code.fromBase64Url()
        } catch (e: IllegalArgumentException) {
            throw IllegalArgumentException("Malformed opaque token encoding", e)
        }
        if (combined.size <= GCM_IV_BYTES + 16) {
            throw IllegalArgumentException("Opaque token too short")
        }
        val iv = combined.substring(0, GCM_IV_BYTES)
        val ciphertext = combined.substring(GCM_IV_BYTES, combined.size)
        val aad = ByteString(byteArrayOf(expectedType.tag))
        val plaintext = try {
            Crypto.decrypt(
                algorithm = Algorithm.A256GCM,
                key = secretKey,
                nonce = iv,
                messageCiphertext = ciphertext,
                aad = aad,
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            throw IllegalArgumentException("Invalid opaque token", e)
        }
        val buf = plaintext.toByteArray()
        if (buf.size < 3) {
            throw IllegalArgumentException("Truncated opaque token payload")
        }
        if (buf[0] != expectedType.tag) {
            throw IllegalArgumentException("Unexpected opaque token type")
        }
        val idLen = buf[1].toInt() and 0xFF
        if (2 + idLen >= buf.size) {
            throw IllegalArgumentException("Corrupt opaque token length")
        }
        val (endOffset, expItem) = try {
            Cbor.decode(plaintext, 2 + idLen)
        } catch (e: IllegalArgumentException) {
            throw IllegalArgumentException("Corrupt opaque token expiration", e)
        }
        if (endOffset != buf.size || expItem !is Uint) {
            throw IllegalArgumentException("Corrupt opaque token trailer")
        }
        val nowEpoch = clock.now().epochSeconds
        if (expItem.value.toLong() < nowEpoch || expItem.value < 0UL) {
            throw IllegalArgumentException("Opaque token expired")
        }
        return buf.copyOfRange(2, 2 + idLen).decodeToString()
    }

    override fun close() {
        currentDsKey.privateKey.close()
        iacaSigningKey.privateKey.close()
        secretKey.close()
    }

    companion object {
        private const val KEY_IACA = "iaca_pkcs12"
        private const val KEY_DS = "ds_pkcs12"
        private const val KEY_SECRET = "opaque_secret_v1"
        private const val GCM_IV_BYTES = 12
        private const val SECRET_KEY_BYTES = 32
        private const val MAX_OPAQUE_CODE_LENGTH = 1024

        private val IACA_BACKDATE = 1.days
        private val IACA_TTL = 3650.days
        private val DS_BACKDATE = 1.days
        private val DS_TTL = 365.days
        private val DS_ROTATION_THRESHOLD = 30.days

        private val keysTableSpec = StorageTableSpec(
            name = "issuer_keys",
            supportPartitions = false,
            supportExpiration = false,
        )

        private fun buildCertSummary(cert: X509Cert, algorithm: String): IssuerCertSummaryDto =
            IssuerCertSummaryDto(
                subject = cert.subject.name,
                issuer = cert.issuer.name,
                algorithm = algorithm,
                notBeforeEpochSeconds = cert.validityNotBefore.epochSeconds,
                notAfterEpochSeconds = cert.validityNotAfter.epochSeconds,
                sha256Fingerprint = computeCertSha256Fingerprint(cert),
                certPem = cert.toPem(),
            )

        private fun resolveIssuerBaseUrl(envProvider: (String) -> String?): String {
            val raw = envProvider("ISSUER_BASE_URL")?.trim()?.takeIf { it.isNotEmpty() }
                ?: "https://tools.multipaz.org/issuer"
            return raw.trimEnd('/')
        }

        private suspend fun loadOrCreateIacaKey(
            keysTable: StorageTable,
            issuerBaseUrl: String,
            clock: Clock,
            envProvider: (String) -> String?,
        ): AsymmetricKey.X509CertifiedExplicit {
            val envPkcs12 = envProvider("ISSUER_IACA_PKCS12")?.trim()?.takeIf { it.isNotEmpty() }
            val envPassphrase = envProvider("ISSUER_IACA_PASSPHRASE")
            val pkcs12 = if (envPkcs12 != null) {
                val der = envPkcs12.fromBase64()
                Pkcs12.fromDer(der, passphrase = envPassphrase)
            } else {
                val existing = keysTable.get(KEY_IACA)
                if (existing != null) {
                    Pkcs12.fromDer(existing, passphrase = null)
                } else {
                    val now = clock.now()
                    val privKey = Crypto.createEcPrivateKey(EcCurve.P384)
                    val cert = MdocUtil.generateIacaCertificate(
                        iacaKey = AsymmetricKey.anonymous(privKey, Algorithm.ESP384),
                        subject = X500Name.fromName("CN=Multipaz Tools Issuer IACA,O=Multipaz,C=US"),
                        serial = ASN1Integer.fromRandom(128),
                        validFrom = now - IACA_BACKDATE,
                        validUntil = now + IACA_TTL,
                        issuerAltNameUrl = issuerBaseUrl,
                    )
                    val created = Pkcs12(privKey, X509CertChain(listOf(cert)))
                    keysTable.insert(key = KEY_IACA, data = created.toDer(passphrase = null))
                    created
                }
            }
            val iacaCert = pkcs12.certChain.certificates.first()
            try {
                require(iacaCert.basicConstraints?.first == true) {
                    "Issuer IACA certificate must have BasicConstraints cA=true"
                }
                require(X509KeyUsage.KEY_CERT_SIGN in iacaCert.keyUsage) {
                    "Issuer IACA certificate must include KEY_CERT_SIGN key usage"
                }
                pkcs12.certChain.validate(validateAt = clock.now())
                if (iacaCert.subject == iacaCert.issuer) {
                    iacaCert.verify(iacaCert.publicKey)
                }
            } catch (e: CancellationException) {
                pkcs12.privateKey.close()
                throw e
            } catch (e: Exception) {
                pkcs12.privateKey.close()
                throw IllegalArgumentException("Invalid issuer IACA certificate: ${e.message}", e)
            }
            val privKey = pkcs12.privateKey as? EcPrivateKey ?: run {
                pkcs12.privateKey.close()
                throw IllegalArgumentException("Issuer IACA private key must be an EC key")
            }
            val alg = privKey.curve.defaultSigningAlgorithmFullySpecified
            if (alg == Algorithm.UNSET) {
                pkcs12.privateKey.close()
                throw IllegalArgumentException("Issuer IACA key curve ${privKey.curve} does not support signing")
            }
            return AsymmetricKey.X509CertifiedExplicit(
                certChain = pkcs12.certChain,
                privateKey = privKey,
                algorithm = alg,
            )
        }

        private suspend fun generateAndPersistDsKey(
            keysTable: StorageTable,
            iacaKey: AsymmetricKey.X509CertifiedExplicit,
            now: Instant,
            replaceExisting: Boolean,
        ): AsymmetricKey.X509CertifiedExplicit {
            val privKey = Crypto.createEcPrivateKey(EcCurve.P256)
            val dsCert = MdocUtil.generateDsCertificate(
                iacaKey = iacaKey,
                dsKey = privKey.publicKey,
                subject = X500Name.fromName("CN=Multipaz Tools Issuer DS,O=Multipaz,C=US"),
                serial = ASN1Integer.fromRandom(128),
                validFrom = now - DS_BACKDATE,
                validUntil = now + DS_TTL,
            )
            val chain = X509CertChain(listOf(dsCert, iacaKey.certChain.certificates.first()))
            val encoded = Pkcs12(privKey, chain).toDer(passphrase = null)
            if (replaceExisting) {
                keysTable.update(key = KEY_DS, data = encoded)
            } else {
                keysTable.insert(key = KEY_DS, data = encoded)
            }
            return AsymmetricKey.X509CertifiedExplicit(
                certChain = chain,
                privateKey = privKey,
                algorithm = Algorithm.ESP256,
            )
        }

        private suspend fun loadOrCreateDsKey(
            keysTable: StorageTable,
            iacaKey: AsymmetricKey.X509CertifiedExplicit,
            clock: Clock,
        ): AsymmetricKey.X509CertifiedExplicit {
            val now = clock.now()
            val existing = keysTable.get(KEY_DS)
            if (existing != null) {
                val decoded = Pkcs12.fromDer(existing, passphrase = null)
                val dsCert = decoded.certChain.certificates.first()
                val matchesIaca = decoded.certChain.certificates.size >= 2 &&
                    decoded.certChain.certificates.last() == iacaKey.certChain.certificates.first()
                val stillFresh = matchesIaca &&
                    now >= dsCert.validityNotBefore &&
                    (dsCert.validityNotAfter - now) > DS_ROTATION_THRESHOLD
                if (stillFresh) {
                    val ecPriv = decoded.privateKey as? EcPrivateKey ?: run {
                        decoded.privateKey.close()
                        throw IllegalArgumentException("Stored DS private key must be an EC key")
                    }
                    val alg = ecPriv.curve.defaultSigningAlgorithmFullySpecified
                    if (alg == Algorithm.UNSET) {
                        decoded.privateKey.close()
                        throw IllegalArgumentException("Stored DS key curve ${ecPriv.curve} does not support signing")
                    }
                    return AsymmetricKey.X509CertifiedExplicit(
                        certChain = decoded.certChain,
                        privateKey = ecPriv,
                        algorithm = alg,
                    )
                }
                decoded.privateKey.close()
                return generateAndPersistDsKey(keysTable, iacaKey, now, replaceExisting = true)
            }
            return generateAndPersistDsKey(keysTable, iacaKey, now, replaceExisting = false)
        }

        private suspend fun loadOrCreateSecretKey(
            keysTable: StorageTable,
            envProvider: (String) -> String?,
            random: Random,
        ): SecretKey {
            val envSecret = envProvider("ISSUER_SECRET_KEY")?.trim()?.takeIf { it.isNotEmpty() }
            if (envSecret != null) {
                val raw = envSecret.fromBase64Url().toByteArray()
                return try {
                    require(raw.size == SECRET_KEY_BYTES) {
                        "ISSUER_SECRET_KEY must decode to exactly $SECRET_KEY_BYTES bytes"
                    }
                    SecretKey(raw)
                } finally {
                    raw.secureZero()
                }
            }
            val existing = keysTable.get(KEY_SECRET)
            if (existing != null) {
                val raw = existing.toByteArray()
                return try {
                    require(raw.size == SECRET_KEY_BYTES) {
                        "Stored issuer secret key must be $SECRET_KEY_BYTES bytes"
                    }
                    SecretKey(raw)
                } finally {
                    raw.secureZero()
                }
            }
            val raw = random.nextBytes(SECRET_KEY_BYTES)
            return try {
                keysTable.insert(key = KEY_SECRET, data = ByteString(raw))
                SecretKey(raw)
            } finally {
                raw.secureZero()
            }
        }

        /**
         * Initializes an [IssuerKeyService] backed by [storage].
         */
        suspend fun create(
            storage: Storage,
            issuerBaseUrl: String = resolveIssuerBaseUrl(System::getenv),
            clock: Clock = Clock.System,
            random: Random = Crypto.secureRandom,
            envProvider: (String) -> String? = System::getenv,
        ): IssuerKeyService {
            val keysTable = storage.getTable(keysTableSpec)
            val iacaKey = loadOrCreateIacaKey(keysTable, issuerBaseUrl, clock, envProvider)
            val dsKey = try {
                loadOrCreateDsKey(keysTable, iacaKey, clock)
            } catch (e: CancellationException) {
                iacaKey.privateKey.close()
                throw e
            } catch (e: Exception) {
                iacaKey.privateKey.close()
                throw e
            }
            val secretKey = try {
                loadOrCreateSecretKey(keysTable, envProvider, random)
            } catch (e: CancellationException) {
                dsKey.privateKey.close()
                iacaKey.privateKey.close()
                throw e
            } catch (e: Exception) {
                dsKey.privateKey.close()
                iacaKey.privateKey.close()
                throw e
            }
            return IssuerKeyService(
                keysTable = keysTable,
                iacaSigningKey = iacaKey,
                initialDsSigningKey = dsKey,
                secretKey = secretKey,
                clock = clock,
                random = random,
            )
        }
    }
}

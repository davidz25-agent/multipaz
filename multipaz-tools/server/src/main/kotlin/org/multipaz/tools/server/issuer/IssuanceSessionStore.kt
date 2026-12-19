@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.multipaz.crypto.Crypto
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import org.multipaz.util.toBase64Url
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * Serialized state for an OpenID4VCI issuance session (Authorization Code or Pre-authorized).
 *
 * Security bindings enforced across steps:
 * - [walletName] locks the session to the exact registered wallet that authenticated at PAR (or
 *   initial pre-authorized `/token`), and `/credential` validates `key-attestation+jwt` against
 *   that **same** wallet's `keyAttestationCert`.
 * - [clientAttestationJwk] pins the wallet's ephemeral attestation PoP key.
 * - [dpopJwk] pins the wallet's DPoP key across PAR, `/token`, and `/credential`.
 * - [authorizationCodeUsed] and [preAuthorizedCodeUsed] enforce single-use codes.
 * - [txCodeFailedAttempts] locks out pre-authorized codes after [MAX_TX_CODE_ATTEMPTS] failures.
 */
@Serializable
data class IssuanceSession(
    val id: String,
    val flowType: String, // "authorization_code" or "pre_authorized"
    val configurationId: String,
    val scope: String,
    val clientId: String? = null,
    val walletName: String? = null,
    val clientAttestationJwk: String? = null,
    val dpopJwk: String? = null,
    val redirectUri: String? = null,
    val codeChallengeBase64Url: String? = null,
    val clientState: String? = null,
    val identityId: String? = null,
    val instanceId: String? = null,
    val authorizedAtEpochSeconds: Long? = null,
    val authorizationCodeUsed: Boolean = false,
    val preAuthorizedCodeUsed: Boolean = false,
    val txCodeNumeric: Boolean? = null,
    val txCodeLength: Int? = null,
    val txCodeDescription: String? = null,
    val txCodeHashBase64Url: String? = null,
    val txCodeFailedAttempts: Int = 0,
    val customDraft: CredentialClaimsDraft? = null,
    val expiresAtEpochSeconds: Long,
) {
    companion object {
        const val FLOW_AUTH_CODE = "authorization_code"
        const val FLOW_PRE_AUTHORIZED = "pre_authorized"
        const val MAX_TX_CODE_ATTEMPTS = 5
    }
}

/**
 * SQLite-backed store of active OpenID4VCI [IssuanceSession] records with bounded per-flow
 * counts, total byte caps, and a lightweight in-memory index so creation never performs full-table
 * heap scans and pre-authorized offer floods cannot evict active authenticated PAR sessions.
 */
class IssuanceSessionStore private constructor(
    private val table: StorageTable,
    private val clock: Clock,
    private val random: Random,
    private val maxAuthCodeSessions: Int,
    private val maxPreAuthSessions: Int,
    private val maxAuthCodeTotalBytes: Long,
    private val maxPreAuthTotalBytes: Long,
    private val index: MutableMap<String, SessionMeta>,
) {
    private val mutex = Mutex()

    /**
     * Generates a fresh session ID, persists [builder] with expiration, and returns the saved session.
     *
     * Eviction is strictly isolated per `flowType`: unauthenticated pre-authorized offers can only
     * evict the oldest pre-authorized offers, never active authenticated Authorization Code / PAR
     * sessions.
     */
    suspend fun createSession(builder: (sessionId: String) -> IssuanceSession): IssuanceSession = mutex.withLock {
        val nowEpoch = clock.now().epochSeconds
        pruneExpiredLocked(nowEpoch)
        val id = ByteString(random.nextBytes(18)).toBase64Url()
        val session = builder(id)
        val bytes = ByteString(json.encodeToString(IssuanceSession.serializer(), session).encodeToByteArray())
        enforceBucketCapacityLocked(
            flowType = session.flowType,
            incomingBytes = bytes.size,
            excludingId = null,
        )
        table.insert(
            key = id,
            data = bytes,
            expiration = Instant.fromEpochSeconds(session.expiresAtEpochSeconds + 30),
        )
        index[id] = SessionMeta(
            expiresAtEpochSeconds = session.expiresAtEpochSeconds,
            sizeBytes = bytes.size,
            flowType = session.flowType,
        )
        session
    }

    /**
     * Retrieves a non-expired session by [id], or `null` if unknown/expired.
     */
    suspend fun getSession(id: String): IssuanceSession? = mutex.withLock {
        val meta = index[id]
        val nowEpoch = clock.now().epochSeconds
        if (meta != null && meta.expiresAtEpochSeconds <= nowEpoch) {
            index.remove(id)
            table.delete(id)
            return@withLock null
        }
        val raw = table.get(id) ?: run {
            index.remove(id)
            return@withLock null
        }
        val session = json.decodeFromString(IssuanceSession.serializer(), raw.toByteArray().decodeToString())
        if (session.expiresAtEpochSeconds <= nowEpoch) {
            index.remove(id)
            table.delete(id)
            return@withLock null
        }
        session
    }

    /**
     * Atomically updates an existing session using [transform], returning the updated value or
     * `null` if the session is missing or expired.
     */
    suspend fun updateSession(
        id: String,
        transform: (IssuanceSession) -> IssuanceSession,
    ): IssuanceSession? = mutex.withLock {
        val nowEpoch = clock.now().epochSeconds
        val meta = index[id]
        if (meta != null && meta.expiresAtEpochSeconds <= nowEpoch) {
            index.remove(id)
            table.delete(id)
            return@withLock null
        }
        val raw = table.get(id) ?: run {
            index.remove(id)
            return@withLock null
        }
        val current = json.decodeFromString(IssuanceSession.serializer(), raw.toByteArray().decodeToString())
        if (current.expiresAtEpochSeconds <= nowEpoch) {
            index.remove(id)
            table.delete(id)
            return@withLock null
        }
        val updated = transform(current)
        val bytes = ByteString(json.encodeToString(IssuanceSession.serializer(), updated).encodeToByteArray())
        enforceBucketCapacityLocked(
            flowType = updated.flowType,
            incomingBytes = bytes.size,
            excludingId = id,
        )
        table.update(
            key = id,
            data = bytes,
            expiration = Instant.fromEpochSeconds(updated.expiresAtEpochSeconds + 30),
        )
        index[id] = SessionMeta(
            expiresAtEpochSeconds = updated.expiresAtEpochSeconds,
            sizeBytes = bytes.size,
            flowType = updated.flowType,
        )
        updated
    }

    private suspend fun pruneExpiredLocked(nowEpoch: Long) {
        val expiredIds = index.entries
            .filter { it.value.expiresAtEpochSeconds <= nowEpoch }
            .map { it.key }
        for (id in expiredIds) {
            index.remove(id)
            table.delete(id)
        }
    }

    private suspend fun enforceBucketCapacityLocked(
        flowType: String,
        incomingBytes: Int,
        excludingId: String?,
    ) {
        val maxCount = if (flowType == IssuanceSession.FLOW_PRE_AUTHORIZED) {
            maxPreAuthSessions
        } else {
            maxAuthCodeSessions
        }
        val maxBytes = if (flowType == IssuanceSession.FLOW_PRE_AUTHORIZED) {
            maxPreAuthTotalBytes
        } else {
            maxAuthCodeTotalBytes
        }
        require(incomingBytes.toLong() <= maxBytes) {
            "Issuance session payload exceeds maximum allowed size"
        }
        val bucketEntries = index.entries
            .filter { it.key != excludingId && it.value.flowType == flowType }
            .sortedBy { it.value.expiresAtEpochSeconds }
            .toMutableList()
        var currentCount = bucketEntries.size
        var currentBytes = bucketEntries.sumOf { it.value.sizeBytes.toLong() }
        var idx = 0
        while (idx < bucketEntries.size &&
            (currentCount >= maxCount || currentBytes + incomingBytes > maxBytes)
        ) {
            val victim = bucketEntries[idx++]
            index.remove(victim.key)
            table.delete(victim.key)
            currentCount--
            currentBytes -= victim.value.sizeBytes.toLong()
        }
    }

    private data class SessionMeta(
        val expiresAtEpochSeconds: Long,
        val sizeBytes: Int,
        val flowType: String,
    )

    companion object {
        const val DEFAULT_MAX_AUTH_CODE_SESSIONS = 2_000
        const val DEFAULT_MAX_PRE_AUTH_SESSIONS = 500
        const val DEFAULT_MAX_AUTH_CODE_TOTAL_BYTES = 64L * 1024L * 1024L
        const val DEFAULT_MAX_PRE_AUTH_TOTAL_BYTES = 48L * 1024L * 1024L

        private val json = Json { ignoreUnknownKeys = false }

        private val tableSpec = StorageTableSpec(
            name = "issuer_sessions",
            supportPartitions = false,
            supportExpiration = true,
        )

        suspend fun create(
            storage: Storage,
            clock: Clock = Clock.System,
            random: Random = Crypto.secureRandom,
            maxAuthCodeSessions: Int = DEFAULT_MAX_AUTH_CODE_SESSIONS,
            maxPreAuthSessions: Int = DEFAULT_MAX_PRE_AUTH_SESSIONS,
            maxAuthCodeTotalBytes: Long = DEFAULT_MAX_AUTH_CODE_TOTAL_BYTES,
            maxPreAuthTotalBytes: Long = DEFAULT_MAX_PRE_AUTH_TOTAL_BYTES,
        ): IssuanceSessionStore {
            val table = storage.getTable(tableSpec)
            val nowEpoch = clock.now().epochSeconds
            val initialIndex = mutableMapOf<String, SessionMeta>()
            for ((id, raw) in table.enumerateWithData()) {
                val session = try {
                    json.decodeFromString(IssuanceSession.serializer(), raw.toByteArray().decodeToString())
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    table.delete(id)
                    continue
                }
                if (session.expiresAtEpochSeconds <= nowEpoch) {
                    table.delete(id)
                } else {
                    initialIndex[id] = SessionMeta(
                        expiresAtEpochSeconds = session.expiresAtEpochSeconds,
                        sizeBytes = raw.size,
                        flowType = session.flowType,
                    )
                }
            }
            return IssuanceSessionStore(
                table = table,
                clock = clock,
                random = random,
                maxAuthCodeSessions = maxAuthCodeSessions,
                maxPreAuthSessions = maxPreAuthSessions,
                maxAuthCodeTotalBytes = maxAuthCodeTotalBytes,
                maxPreAuthTotalBytes = maxPreAuthTotalBytes,
                index = initialIndex,
            )
        }
    }
}

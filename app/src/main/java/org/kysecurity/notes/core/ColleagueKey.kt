package org.kysecurity.notes.core

import java.util.Base64

/**
 * A pinned colleague key as Settings shows it. Fingerprints and the safety number are computed
 * here from the keys, never taken from the server. [changedTo] is a key the server showed instead
 * of the pin; nothing is trusted from it until the user confirms it.
 */
data class ColleagueKey(
    val userId: String,
    val pinned: String,
    val pinnedPrint: String,
    val verified: Boolean,
    val safetyNumber: String?,
    val changedTo: String?,
    val changedPrint: String?,
    /** Not trusted yet: this person sealed a key for a notebook on this phone. [changedTo] is their key. */
    val isNew: Boolean = false,
) {
    companion object {
        const val UNREADABLE = "unreadable key"

        fun rows(trust: TrustState, ownPublicKey: ByteArray): List<ColleagueKey> =
            trust.pinnedStewards.entries.sortedBy { it.key }.map { (uid, pinned) ->
                val pinnedBytes = decode(pinned)
                val changed = trust.keyChanges[uid]
                ColleagueKey(
                    userId = uid,
                    pinned = pinned,
                    pinnedPrint = pinnedBytes?.let(SafetyNumber::fingerprint) ?: UNREADABLE,
                    verified = trust.verifiedStewards[uid] == pinned && changed == null,
                    safetyNumber = pinnedBytes?.let { runCatching { SafetyNumber.forKeys(ownPublicKey, it).digits() }.getOrNull() },
                    changedTo = changed,
                    changedPrint = changed?.let { c -> decode(c)?.let(SafetyNumber::fingerprint) ?: UNREADABLE },
                )
            } + trust.containers.values.flatMap { it.newStewards.toList() }.distinct().sortedBy { it.first }.map { (uid, key) ->
                val bytes = decode(key)
                val print = bytes?.let(SafetyNumber::fingerprint) ?: UNREADABLE
                ColleagueKey(
                    userId = uid,
                    pinned = key,
                    pinnedPrint = print,
                    verified = false,
                    safetyNumber = bytes?.let { runCatching { SafetyNumber.forKeys(ownPublicKey, it).digits() }.getOrNull() },
                    changedTo = key,
                    changedPrint = print,
                    isNew = true,
                )
            }

        private fun decode(b64: String): ByteArray? = runCatching { Base64.getDecoder().decode(b64) }.getOrNull()

        /** Web's displayName for a user ID alone: control and bidi characters removed, at most 64 characters. */
        fun displayId(userId: String): String {
            val chars = userId.replace(UNSAFE, " ").replace(Regex("\\s+"), " ").trim().codePoints().toArray()
            return if (chars.size > 64) String(chars, 0, 63) + "…" else String(chars, 0, chars.size)
        }

        private val UNSAFE = Regex("[\\u0000-\\u001f\\u007f-\\u009f\\u061c\\u200b-\\u200f\\u2028-\\u202e\\u2066-\\u2069\\ufeff]")

        /** Notes web's wording for the key-change prompt (pins.ts retrustMessage), without a server name. */
        fun retrustMessage(row: ColleagueKey): String {
            val who = displayId(row.userId)
            if (row.isNew) {
                return "Trust the encryption key of $who?\n\nFingerprint: ${row.changedPrint}\n\n" +
                    "The server names $who as an owner or administrator of a notebook on this phone, and they shared a key for it. " +
                    "Until you trust it, this device opens nothing that key sealed, and edits may wait. " +
                    "Compare the fingerprint with $who in person (their Settings shows it) before trusting it."
            }
            return "Trust the new encryption key of $who?\n\nNew: ${row.changedPrint}\nWas: ${row.pinnedPrint}\n\n" +
                "A password reset or account recovery changes it; so would a server substituting its own key. " +
                "Until you trust it, this device opens nothing that key sealed and saves nothing to notebooks it rotated. " +
                "Compare the new fingerprint with $who in person (their Settings shows it) before trusting it."
        }

        /** Notes web's wording for Mark as verified (PinnedKeys.tsx). */
        fun verifyMessage(row: ColleagueKey): String {
            val who = displayId(row.userId)
            return "Mark $who as verified?\n\nSafety number: ${row.safetyNumber}\n\n" +
                "Only if $who read you exactly this number, in person or on a call you trust. " +
                "Their Settings → Colleague keys shows it for you."
        }
    }
}

/** Where Settings and the key-change prompt read and change colleague keys. */
interface ColleagueKeySource {
    suspend fun rows(): List<ColleagueKey>

    /** False when the key changed meanwhile or could not be read; nothing is stored then. */
    suspend fun markVerified(row: ColleagueKey): Boolean

    suspend fun trustNewKey(row: ColleagueKey): Boolean
}

/** Try demo: sample colleagues in memory (verified, key changed, not verified). No network, no disk. */
class DemoColleagueKeys : ColleagueKeySource {
    private val own = ByteArray(32) { 1 }
    private val trust = TrustState().apply {
        val b64 = Base64.getEncoder()
        pinnedStewards[ADA] = b64.encodeToString(ByteArray(32) { 2 })
        verifiedStewards[ADA] = pinnedStewards.getValue(ADA)
        pinnedStewards[BEN] = b64.encodeToString(ByteArray(32) { 3 })
        keyChanges[BEN] = b64.encodeToString(ByteArray(32) { 4 })
        pinnedStewards[CY] = b64.encodeToString(ByteArray(32) { 5 })
    }

    override suspend fun rows(): List<ColleagueKey> = synchronized(trust) { ColleagueKey.rows(trust, own) }

    override suspend fun markVerified(row: ColleagueKey): Boolean = synchronized(trust) {
        if (trust.pinnedStewards[row.userId] != row.pinned || row.userId in trust.keyChanges) return false
        trust.verifiedStewards[row.userId] = row.pinned
        true
    }

    override suspend fun trustNewKey(row: ColleagueKey): Boolean = synchronized(trust) {
        val next = trust.keyChanges[row.userId]?.takeIf { it == row.changedTo } ?: return false
        trust.pinnedStewards[row.userId] = next
        trust.keyChanges.remove(row.userId)
        trust.verifiedStewards.remove(row.userId)
        true
    }

    companion object {
        const val ADA = "usr_demoada000000000000000000"
        const val BEN = "usr_demoben000000000000000000"
        const val CY = "usr_democy0000000000000000000"
    }
}

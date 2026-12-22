package org.kysecurity.notes.core

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets
import java.nio.file.StandardOpenOption

/** Replaces [target] in one step, on disk before this returns. On failure the old file is untouched. */
fun writeDurably(target: File, bytes: ByteArray) {
    val dir = target.parentFile ?: throw IOException("No directory for ${target.name}.")
    dir.mkdirs()
    val tmp = File(dir, "${target.name}.tmp")
    try {
        FileOutputStream(tmp).use { out ->
            out.write(bytes)
            out.fd.sync()
        }
        if (!tmp.renameTo(target)) throw IOException("Could not replace ${target.name}.")
    } finally {
        tmp.delete()
    }
    runCatching { FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) } }
}

/** Deletes [file] if present; false if it is still there. */
fun deleteFully(file: File): Boolean = file.delete() || !file.exists()

/** One account's sign-in on this device. [hosted] accounts also own the cached keyring subkey. */
data class WipeTarget(val origin: String, val userId: String, val deviceId: String, val hosted: Boolean)

/**
 * The durable list of accounts whose local data must go. A wipe is recorded before anything is
 * deleted and forgotten only after [erase] confirms every file is gone, so one that fails or is
 * cut short runs again: on the next start, sign-out or sign-in.
 */
class AccountWiper(private val journal: File, private val erase: (WipeTarget) -> Boolean) {
    /** Throws if the wipe could not be recorded; then the caller must delete nothing. */
    @Synchronized
    fun record(target: WipeTarget) = write((read() + target).distinct())

    /** True if this sign-in is due for deletion and must not be restored. */
    @Synchronized
    fun covers(origin: String, userId: String, deviceId: String): Boolean = try {
        read().any { it.origin == origin && it.userId == userId && it.deviceId == deviceId }
    } catch (_: Exception) {
        true
    }

    /**
     * Runs every recorded wipe. [eraseSubkey] is asked only if a hosted account is among them.
     * Returns false while anything is left.
     */
    @Synchronized
    fun finish(eraseSubkey: () -> Boolean): Boolean {
        val pending = try {
            read()
        } catch (_: Exception) {
            return false
        }
        if (pending.isEmpty()) return true
        val subkeyGone = pending.none { it.hosted } || runCatching(eraseSubkey).getOrDefault(false)
        val left = pending.filterNot { t ->
            runCatching { erase(t) }.getOrDefault(false) && (!t.hosted || subkeyGone)
        }
        if (left != pending && runCatching { write(left) }.isFailure) return false
        return left.isEmpty()
    }

    private fun read(): List<WipeTarget> {
        if (!journal.exists()) return emptyList()
        val arr = JSONArray(String(journal.readBytes(), StandardCharsets.UTF_8))
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            WipeTarget(o.getString("origin"), o.getString("userId"), o.getString("deviceId"), o.getBoolean("hosted"))
        }
    }

    private fun write(targets: List<WipeTarget>) {
        val arr = JSONArray()
        for (t in targets) {
            arr.put(
                JSONObject().put("origin", t.origin).put("userId", t.userId)
                    .put("deviceId", t.deviceId).put("hosted", t.hosted),
            )
        }
        writeDurably(journal, arr.toString().toByteArray(StandardCharsets.UTF_8))
    }
}

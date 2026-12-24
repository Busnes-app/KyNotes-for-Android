package org.kysecurity.notes.core

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets
import java.nio.file.StandardOpenOption

/**
 * Replaces [target] in one step, on disk before this returns. Throws if that is not certain: the
 * old file is then untouched, unless only [syncDir] failed.
 */
fun writeDurably(target: File, bytes: ByteArray, syncDir: (File) -> Unit = ::syncDirectory) {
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
    syncOrThrow(dir, syncDir)
}

private fun syncOrThrow(dir: File, syncDir: (File) -> Unit) {
    try {
        syncDir(dir)
    } catch (e: IOException) {
        // Some file systems can't sync a directory at all (EINVAL, ENOTSUP). A change in it is then as
        // durable as it gets there. Anything else is a real I/O error.
        val message = e.message.orEmpty()
        if (UNSUPPORTED.none { message.contains(it, ignoreCase = true) }) throw e
    }
}

private val UNSUPPORTED = listOf("Invalid argument", "not supported")

private fun syncDirectory(dir: File) = FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) }

/** Deletes [file] if present; false if it is still there. */
fun deleteFully(file: File): Boolean = file.delete() || !file.exists()

/** [deleteFully], also for the copy an interrupted write of [file] may have left. */
fun deleteWithTemp(file: File): Boolean =
    listOf(file, File(file.parentFile, "${file.name}.tmp")).map(::deleteFully).all { it }

/** [deleteWithTemp], certain to last a power loss. */
fun deleteDurably(file: File, syncDir: (File) -> Unit = ::syncDirectory): Boolean =
    deleteWithTemp(file) && runCatching { file.parentFile?.let { syncOrThrow(it, syncDir) } }.isSuccess

/** One account's sign-in on this device. [hosted] accounts also own the cached keyring subkey. */
data class WipeTarget(val origin: String, val userId: String, val deviceId: String, val hosted: Boolean) {
    companion object {
        /** All accounts' data. Only the person asks for this, when the saved session can't say whose it is. */
        val EVERYTHING = WipeTarget("*", "*", "*", hosted = true)
    }
}

/**
 * The durable list of accounts whose local data must go. A wipe is recorded before anything is
 * deleted and forgotten only after [erase] confirms every file is gone and the directories it
 * [touched] are synced, so one that fails or is cut short runs again: on the next start, sign-out
 * or sign-in.
 */
class AccountWiper(
    private val journal: File,
    private val touched: List<File> = emptyList(),
    private val syncDir: (File) -> Unit = ::syncDirectory,
    private val erase: (WipeTarget) -> Boolean,
) {
    /**
     * Throws if the wipe could not be recorded; then the caller must delete nothing. If it can be
     * neither confirmed nor taken back, it stands: [finish] deletes nothing and returns false until
     * the entry is certainly on disk.
     */
    @Synchronized
    fun record(target: WipeTarget) {
        val before = read()
        try {
            write((before + target).distinct())
        } catch (e: Exception) {
            // Only the directory sync may have failed. Take the entry back, or the next start would
            // run a wipe the caller was told is not happening.
            if (runCatching { write(before) }.isSuccess) throw e
            runCatching { write((before + target).distinct()) }
            if (runCatching { target in read() }.getOrDefault(false)) return
            throw e
        }
    }

    /** The list exists but is damaged. Nothing can be deleted or signed in until the app's storage is cleared. */
    val unreadable: Boolean
        @Synchronized get() = runCatching { read() }.exceptionOrNull() is JSONException

    /** Every wipe on the list, or null while it can't be read. */
    val recorded: List<WipeTarget>?
        @Synchronized get() = runCatching { read() }.getOrNull()

    /** True if this sign-in is due for deletion and must not be restored. */
    @Synchronized
    fun covers(origin: String, userId: String, deviceId: String): Boolean = try {
        read().any { it == WipeTarget.EVERYTHING || (it.origin == origin && it.userId == userId && it.deviceId == deviceId) }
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
        if (!synced(listOfNotNull(journal.parentFile))) return false
        val subkeyGone = pending.none { it.hosted } || runCatching(eraseSubkey).getOrDefault(false)
        val left = pending.filterNot { t ->
            runCatching { erase(t) }.getOrDefault(false) && (!t.hosted || subkeyGone)
        }
        if (left != pending && (!synced(touched) || runCatching { write(left) }.isFailure)) return false
        return left.isEmpty()
    }

    private fun synced(dirs: List<File>): Boolean =
        dirs.filter { it.exists() }.all { runCatching { syncOrThrow(it, syncDir) }.isSuccess }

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
        writeDurably(journal, arr.toString().toByteArray(StandardCharsets.UTF_8), syncDir)
    }
}

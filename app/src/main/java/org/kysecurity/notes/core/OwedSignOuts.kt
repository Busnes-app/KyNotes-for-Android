package org.kysecurity.notes.core

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets
import javax.crypto.AEADBadTagException

/** What the server needs to end the access of a phone that signed out, and nothing else. */
data class OwedSignOut(
    val origin: String,
    val pin: String?,
    val deviceId: String,
    /** Empty once the app gave up: only the note to the person is left. */
    val deviceSecret: String,
    val sinceMs: Long = 0,
    /** Since when the server says that it doesn't know this phone. */
    val unknownSinceMs: Long? = null,
) {
    val gaveUp: Boolean get() = deviceSecret.isEmpty()
}

enum class SignOutAnswer {
    /** The server ended the access, or had ended it before. */
    ENDED,

    /** The server accepts no such phone. It also says so for a while after too many failed tries. */
    UNKNOWN,
    RETRY,
}

/** For the signed-out screen. */
data class SignOutNotice(val origin: String, val gaveUp: Boolean)

/** The list on disk, sealed. [load] throws while it can't be read. */
class OwedSignOutFile(
    private val file: File,
    private val seal: (ByteArray, ByteArray) -> ByteArray,
    private val open: (ByteArray, ByteArray) -> ByteArray,
    private val neverOpens: (Exception) -> Boolean,
) {
    fun load(): List<OwedSignOut> {
        if (!file.exists()) return emptyList()
        return try {
            val raw = open(file.readBytes(), AAD)
            val arr = try {
                JSONArray(String(raw, StandardCharsets.UTF_8))
            } finally {
                raw.fill(0)
            }
            (0 until arr.length()).map { i ->
                val o = arr.getJSONObject(i)
                OwedSignOut(
                    origin = o.getString("origin"),
                    pin = o.optString("pin", "").ifBlank { null },
                    deviceId = o.getString("deviceId"),
                    deviceSecret = o.getString("deviceSecret"),
                    sinceMs = o.getLong("sinceMs"),
                    unknownSinceMs = if (o.has("unknownSinceMs")) o.getLong("unknownSinceMs") else null,
                )
            }
        } catch (e: Exception) {
            if (!neverOpens(e) && e !is AEADBadTagException && e !is JSONException) throw e
            // Nobody can read it any more, so the person has to end that access.
            listOf(OwedSignOut(origin = "", pin = null, deviceId = "", deviceSecret = ""))
        }
    }

    fun save(entries: List<OwedSignOut>) {
        if (entries.isEmpty()) {
            check(deleteDurably(file)) { "Could not delete ${file.name}." }
            return
        }
        val arr = JSONArray()
        for (e in entries) {
            arr.put(
                JSONObject().put("origin", e.origin).put("pin", e.pin ?: "").put("deviceId", e.deviceId)
                    .put("deviceSecret", e.deviceSecret).put("sinceMs", e.sinceMs).put("unknownSinceMs", e.unknownSinceMs),
            )
        }
        val raw = arr.toString().toByteArray(StandardCharsets.UTF_8)
        try {
            writeDurably(file, seal(raw, AAD))
        } finally {
            raw.fill(0)
        }
    }

    private companion object {
        val AAD = "org.kysecurity.notes/owed-sign-outs/v1".toByteArray(StandardCharsets.UTF_8)
    }
}

/**
 * Tells servers about sign-outs until they confirm. Everything else of the account is already gone;
 * nothing here ever opens an account again. After [LIMIT_MS] it stops and says so.
 *
 * If the list can't be saved, the sign-out goes on all the same and is tried while the app runs.
 */
class OwedSignOuts(
    private val load: () -> List<OwedSignOut>,
    private val save: (List<OwedSignOut>) -> Unit,
    private val send: (OwedSignOut) -> SignOutAnswer,
    private val scope: CoroutineScope,
    private val dispatcher: CoroutineDispatcher,
    private val now: () -> Long = System::currentTimeMillis,
) {
    private var entries = emptyList<OwedSignOut>()
    private var loaded = false
    private var failed = emptySet<String>()
    private var job: Job? = null
    private val _notice = MutableStateFlow<SignOutNotice?>(null)

    /** Set once a try has failed, until the server confirms or, after giving up, the person dismisses it. */
    val notice: StateFlow<SignOutNotice?> = _notice

    fun add(owed: OwedSignOut) {
        if (owed.deviceId.isEmpty() || owed.deviceSecret.isEmpty()) return
        change { list -> if (list.any { it.isSame(owed) }) list else list + owed.copy(sinceMs = now()) }
        retry()
    }

    /** Tries now, then again and again with growing pauses while the app runs. */
    @Synchronized
    fun retry() {
        job?.cancel()
        job = scope.launch(dispatcher) {
            var step = 0
            while (tryAll()) {
                delay(PAUSES_MS[minOf(step++, PAUSES_MS.lastIndex)])
            }
        }
    }

    fun dismiss() = change { list -> list.filterNot { it.gaveUp } }

    /** False once nothing is left to tell. */
    private fun tryAll(): Boolean {
        change { it }
        for (owed in synchronized(this) { entries }.filterNot { it.gaveUp }) {
            val answer = runCatching { send(owed) }.getOrDefault(SignOutAnswer.RETRY)
            val time = now()
            synchronized(this) { failed = if (answer == SignOutAnswer.ENDED) failed - owed.deviceId else failed + owed.deviceId }
            change { list -> list.mapNotNull { if (it.isSame(owed)) it.after(answer, time) else it } }
        }
        return synchronized(this) { !loaded || entries.any { !it.gaveUp } }
    }

    private fun OwedSignOut.after(answer: SignOutAnswer, time: Long): OwedSignOut? {
        // A clock set back starts the wait again; it never makes it endless.
        val since = minOf(sinceMs, time)
        val unknown = unknownSinceMs?.let { minOf(it, time) } ?: time.takeIf { answer == SignOutAnswer.UNKNOWN }
        return when {
            answer == SignOutAnswer.ENDED -> null
            answer == SignOutAnswer.UNKNOWN && unknown != null && time - unknown >= UNKNOWN_MS -> null
            time - since >= LIMIT_MS -> OwedSignOut(origin, pin = null, deviceId = deviceId, deviceSecret = "", sinceMs = since)
            else -> copy(sinceMs = since, unknownSinceMs = unknown)
        }
    }

    private fun OwedSignOut.isSame(other: OwedSignOut) = origin == other.origin && deviceId == other.deviceId

    @Synchronized
    private fun change(edit: (List<OwedSignOut>) -> List<OwedSignOut>) {
        val before = entries
        if (!loaded) {
            runCatching(load).onSuccess { saved ->
                entries = saved + entries.filter { e -> saved.none { it.isSame(e) } }
                loaded = true
            }
        }
        entries = edit(entries)
        // An unreadable list is never written over.
        if (loaded && entries != before) runCatching { save(entries) }
        _notice.value = (entries.firstOrNull { it.gaveUp } ?: entries.firstOrNull { it.deviceId in failed })
            ?.let { SignOutNotice(it.origin, it.gaveUp) }
    }

    companion object {
        const val LIMIT_MS = 90L * 24 * 60 * 60 * 1000

        /** Longer than the server's lock after failed tries, which answers the same. */
        const val UNKNOWN_MS = 24L * 60 * 60 * 1000
        private val PAUSES_MS = longArrayOf(5_000, 30_000, 2 * 60_000, 10 * 60_000, 60 * 60_000)
    }
}

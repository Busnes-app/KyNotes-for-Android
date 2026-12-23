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
    /** How long it has been tried, counted from one try to the next. */
    val waitedMs: Long = 0,
    /** The phone's clock at the last try. */
    val lastMs: Long = 0,
    /** By the server's own clock: since when it says that it doesn't know this phone. */
    val unknownSinceMs: Long? = null,
) {
    val gaveUp: Boolean get() = deviceSecret.isEmpty()
}

sealed interface SignOutAnswer {
    /** The server ended the access, or had ended it before. */
    data object Ended : SignOutAnswer

    /**
     * The server accepts no such phone. It also says so for a while after too many failed tries.
     * [serverMs] is the server's clock, or null if it didn't say.
     */
    data class Unknown(val serverMs: Long?) : SignOutAnswer
    data object Retry : SignOutAnswer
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
                    waitedMs = o.getLong("waitedMs"),
                    lastMs = o.getLong("lastMs"),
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
                    .put("deviceSecret", e.deviceSecret).put("waitedMs", e.waitedMs)
                    .put("lastMs", e.lastMs).put("unknownSinceMs", e.unknownSinceMs),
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
 * If the list can't be saved, the sign-out goes on all the same, and every later try saves it again.
 *
 * No single jump of the phone's clock decides anything: a try adds at most [MAX_STEP_MS] to the wait.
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

    /** What the file holds. Null until it was read; until then it is never written over. */
    private var onDisk: List<OwedSignOut>? = null
    private var failed = emptySet<String>()
    private var job: Job? = null
    private val _notice = MutableStateFlow<SignOutNotice?>(null)

    /** Set once a try has failed, until the server confirms or, after giving up, the person dismisses it. */
    val notice: StateFlow<SignOutNotice?> = _notice

    fun add(owed: OwedSignOut) {
        if (owed.deviceId.isEmpty() || owed.deviceSecret.isEmpty()) return
        change { list -> if (list.any { it.isSame(owed) }) list else list + owed.copy(waitedMs = 0, lastMs = now()) }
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

    /** False once nothing is left to tell or to save. */
    private fun tryAll(): Boolean {
        change { it }
        for (owed in synchronized(this) { entries }.filterNot { it.gaveUp }) {
            val answer = runCatching { send(owed) }.getOrDefault(SignOutAnswer.Retry)
            val time = now()
            synchronized(this) { failed = if (answer == SignOutAnswer.Ended) failed - owed.deviceId else failed + owed.deviceId }
            change { list -> list.mapNotNull { if (it.isSame(owed)) it.after(answer, time) else it } }
        }
        return synchronized(this) { entries != onDisk || entries.any { !it.gaveUp } }
    }

    private fun OwedSignOut.after(answer: SignOutAnswer, time: Long): OwedSignOut? {
        val waited = waitedMs + (time - lastMs).coerceIn(0, MAX_STEP_MS)
        val server = (answer as? SignOutAnswer.Unknown)?.serverMs
        val unknown = listOfNotNull(unknownSinceMs, server).minOrNull()
        return when {
            answer == SignOutAnswer.Ended -> null
            server != null && unknown != null && server - unknown >= UNKNOWN_MS -> null
            waited >= LIMIT_MS -> OwedSignOut(origin, pin = null, deviceId = deviceId, deviceSecret = "")
            else -> copy(waitedMs = waited, lastMs = time, unknownSinceMs = unknown)
        }
    }

    private fun OwedSignOut.isSame(other: OwedSignOut) = origin == other.origin && deviceId == other.deviceId

    @Synchronized
    private fun change(edit: (List<OwedSignOut>) -> List<OwedSignOut>) {
        if (onDisk == null) {
            runCatching(load).onSuccess { saved ->
                entries = saved + entries.filter { e -> saved.none { it.isSame(e) } }
                onDisk = saved
            }
        }
        entries = edit(entries)
        if (onDisk != null && onDisk != entries) runCatching { save(entries) }.onSuccess { onDisk = entries }
        _notice.value = (entries.firstOrNull { it.gaveUp } ?: entries.firstOrNull { it.deviceId in failed })
            ?.let { SignOutNotice(it.origin, it.gaveUp) }
    }

    companion object {
        const val LIMIT_MS = 90L * 24 * 60 * 60 * 1000

        /** Longer than the server's lock after failed tries, which answers the same. */
        const val UNKNOWN_MS = 24L * 60 * 60 * 1000

        const val MAX_STEP_MS = 24L * 60 * 60 * 1000
        private val PAUSES_MS = longArrayOf(5_000, 30_000, 2 * 60_000, 10 * 60_000, 60 * 60_000)
    }
}

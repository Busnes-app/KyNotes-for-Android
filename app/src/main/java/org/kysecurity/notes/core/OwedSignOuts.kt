package org.kysecurity.notes.core

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlin.coroutines.CoroutineContext
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import org.kysecurity.notes.core.keyring.lifecycle.PhoneTime
import org.kysecurity.notes.core.keyring.lifecycle.SignOutNotSavedException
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
    /** The last try, by the clock nobody can set: since the phone started, and which start that was. */
    val lastElapsedMs: Long = 0,
    val lastBoot: Int = -1,
    val doubt: SignOutDoubt? = null,
    /** False until the wipe is recorded. Until then the phone is signed in and nothing may be sent. */
    val started: Boolean = true,
) {
    val gaveUp: Boolean get() = deviceSecret.isEmpty()
}

/** The first of the answers that count only once the server has given them for a day and no other in between. */
data class SignOutDoubt(
    /** The server lacks the route; otherwise it doesn't know the phone. */
    val noRoute: Boolean,
    val serverMs: Long,
    /** [OwedSignOut.waitedMs] at that answer. */
    val waitedMs: Long,
)

sealed interface SignOutAnswer {
    /** The server ended the access, or had ended it before. */
    data object Ended : SignOutAnswer

    /**
     * The server accepts no such phone. It also says so for a while after too many failed tries.
     * [serverMs] is the server's clock, or null if it didn't say.
     */
    data class Unknown(val serverMs: Long?) : SignOutAnswer

    /** The server has no such route, or something in between answers for it. Never a confirmation. */
    data class NoRoute(val serverMs: Long?) : SignOutAnswer
    data object Retry : SignOutAnswer
}

/** What shows whether a sign-out that was cut short went through. */
data class SignOutTraces(
    /** Null while the list of wipes can't be read. */
    val wipes: List<WipeTarget>?,
    /** Origin and device of the saved session. Null if there is none, or [sessionUnread]. */
    val signedIn: Pair<String, String>?,
    /** There is a saved session, but it can't be read. */
    val sessionUnread: Boolean,
)

/** Whether the sign-out behind an entry that was saved but not started went through. Null if [traces] can't tell. */
fun signOutWentThrough(owed: OwedSignOut, traces: SignOutTraces): Boolean? = when {
    traces.wipes.orEmpty().any { it.origin == owed.origin && it.deviceId == owed.deviceId } -> true
    // The session is gone: its wipe has finished, or a newer sign-in took its place.
    !traces.sessionUnread && traces.signedIn != owed.origin to owed.deviceId -> true
    traces.wipes == null || traces.sessionUnread -> null
    else -> false
}

/**
 * Decides from what this start of the app found before it changed anything ([atStart]). Only if that
 * can't tell, it reads again, both parts: a sign-in made since then may have replaced the old session.
 */
fun signOutSettler(atStart: SignOutTraces, readAgain: () -> SignOutTraces): (OwedSignOut) -> Boolean? =
    { owed -> signOutWentThrough(owed, atStart) ?: signOutWentThrough(owed, readAgain()) }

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
                    lastElapsedMs = o.getLong("lastElapsedMs"),
                    lastBoot = o.getInt("lastBoot"),
                    doubt = o.optJSONObject("doubt")?.let {
                        SignOutDoubt(it.getBoolean("noRoute"), it.getLong("serverMs"), it.getLong("waitedMs"))
                    },
                    started = o.getBoolean("started"),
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
                    .put("lastElapsedMs", e.lastElapsedMs).put("lastBoot", e.lastBoot)
                    .put("started", e.started)
                    .put(
                        "doubt",
                        e.doubt?.let { JSONObject().put("noRoute", it.noRoute).put("serverMs", it.serverMs).put("waitedMs", it.waitedMs) },
                    ),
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
 * Tells servers about sign-outs until they confirm. Nothing here ever opens an account again. After
 * [LIMIT_MS] it stops and says so.
 *
 * The person's own sign-out goes through [signOut] and starts only once its entry is saved. [add] is
 * for a sign-in that ended before it was ever saved: it goes on even if the list can't be saved, and
 * every later try saves it again.
 *
 * The wait is counted on the clock nobody can set. That may count too little, never too much.
 */
class OwedSignOuts(
    private val load: () -> List<OwedSignOut>,
    private val save: (List<OwedSignOut>) -> Unit,
    private val send: (OwedSignOut) -> SignOutAnswer,
    private val scope: CoroutineScope,
    dispatcher: CoroutineDispatcher,
    private val now: () -> PhoneTime,
    /** [signOutSettler], for what an earlier run left. Asked on every try until it knows. */
    private val wentThrough: (OwedSignOut) -> Boolean?,
) {
    /** One try at a time: a cancelled one may still wait for its answer. */
    private val inTurn = dispatcher.limitedParallelism(1)
    private var entries = emptyList<OwedSignOut>()

    /** Until the file was read it is never written over. */
    private var loaded = false

    /** What the file holds. Null while that isn't certain: a save that failed may still have replaced it. */
    private var onDisk: List<OwedSignOut>? = null
    private var failed = emptySet<String>()

    /** Sign-outs of this run whose wipe isn't recorded yet. Only [signOut] decides about them. */
    private var underWay = emptyList<OwedSignOut>()
    private var job: Job? = null
    private val _notice = MutableStateFlow<SignOutNotice?>(null)

    /** Set once a try has failed, until the server confirms or, after giving up, the person dismisses it. */
    val notice: StateFlow<SignOutNotice?> = _notice

    fun add(owed: OwedSignOut) {
        if (owed.deviceId.isEmpty() || owed.deviceSecret.isEmpty()) return
        change { list -> if (list.any { it.isSame(owed) }) list else list + owed.copy(waitedMs = 0, doubt = null).triedAt(now()) }
        retry()
    }

    /**
     * Saves [owed], then runs [recordWipe], and only then lets the server hear of it. Throws
     * [SignOutNotSavedException] or what [recordWipe] threw; the entry is then taken back, and the
     * phone is still signed in. A stop in between is settled from the next start on ([wentThrough]).
     */
    fun signOut(owed: OwedSignOut, recordWipe: () -> Unit) {
        if (owed.deviceId.isEmpty() || owed.deviceSecret.isEmpty()) return recordWipe()
        val saved = synchronized(this) {
            underWay = underWay + owed
            change { list -> list.filterNot { it.isSame(owed) } + owed.copy(started = false).triedAt(now()) }
            onDisk == entries
        }
        try {
            if (!saved) throw SignOutNotSavedException()
            recordWipe()
        } catch (e: Exception) {
            synchronized(this) {
                underWay = underWay - owed
                change { list -> list.filterNot { it.isSame(owed) } }
            }
            retry() // until that is saved too
            throw e
        }
        synchronized(this) {
            underWay = underWay - owed
            change { list -> list.map { if (it.isSame(owed)) it.copy(started = true).triedAt(now()) else it } }
        }
        retry()
    }

    /** Tries now, then again and again with growing pauses while the app runs. */
    @Synchronized
    fun retry() {
        job?.cancel()
        job = scope.launch(inTurn) {
            var step = 0
            while (tryAll(coroutineContext)) {
                delay(PAUSES_MS[minOf(step++, PAUSES_MS.lastIndex)])
            }
        }
    }

    fun dismiss() {
        change { list -> list.filterNot { it.gaveUp } }
        // Or the note is back at the next start.
        if (synchronized(this) { entries != onDisk }) retry()
    }

    /** False once nothing is left to tell, to settle or to save. */
    private fun tryAll(context: CoroutineContext): Boolean {
        change { list -> list.mapNotNull(::settled) }
        for (owed in synchronized(this) { entries }.filter { it.pending }) {
            context.ensureActive()
            val answer = runCatching { send(owed) }.getOrDefault(SignOutAnswer.Retry)
            synchronized(this) { failed = if (answer == SignOutAnswer.Ended) failed - owed.deviceId else failed + owed.deviceId }
            // An answer that came counts, also if a newer try waits for this one to end.
            change { list ->
                val time = now()
                list.mapNotNull { if (it.isSame(owed)) it.after(answer, time) else it }
            }
        }
        return synchronized(this) { entries != onDisk || entries.any { !it.gaveUp } }
    }

    /** Null if the phone is still signed in: that sign-out never started. */
    private fun settled(owed: OwedSignOut): OwedSignOut? {
        if (owed.started || underWay.any { it.isSame(owed) }) return owed
        return when (wentThrough(owed)) {
            true -> owed.copy(started = true)
            false -> null
            null -> owed
        }
    }

    private val OwedSignOut.pending: Boolean get() = started && !gaveUp

    private fun OwedSignOut.triedAt(time: PhoneTime) = copy(lastElapsedMs = time.elapsedMs, lastBoot = time.boot)

    /** The time since the last try that is certain. A negative boot isn't known, so it proves no restart. */
    private fun OwedSignOut.sinceLastTry(time: PhoneTime): Long {
        val bootsKnown = time.boot >= 0 && lastBoot >= 0
        return when {
            bootsKnown && time.boot != lastBoot -> time.elapsedMs
            time.elapsedMs >= lastElapsedMs -> time.elapsedMs - lastElapsedMs
            // The same start can't have run for less time than before: nothing is certain.
            bootsKnown -> 0
            else -> time.elapsedMs
        }
    }

    private fun OwedSignOut.after(answer: SignOutAnswer, time: PhoneTime): OwedSignOut? {
        val waited = waitedMs + sinceLastTry(time)
        val noRoute = answer is SignOutAnswer.NoRoute
        val server = (answer as? SignOutAnswer.Unknown)?.serverMs ?: (answer as? SignOutAnswer.NoRoute)?.serverMs
        val same = doubt?.takeIf { it.noRoute == noRoute }
        val since = when {
            // No answer or an outage breaks the series: two locks a day apart would look like one long one.
            answer == SignOutAnswer.Retry -> null
            // The same answer without the time proves nothing new. Another kind starts again.
            server == null -> same
            else -> same?.takeIf { server >= it.serverMs } ?: SignOutDoubt(noRoute, server, waited)
        }
        val lasted = server != null && since != null && server - since.serverMs >= DOUBT_MS && waited - since.waitedMs >= DOUBT_MS
        return when {
            answer == SignOutAnswer.Ended || (lasted && !noRoute) -> null
            lasted || waited >= LIMIT_MS -> OwedSignOut(origin, pin = null, deviceId = deviceId, deviceSecret = "")
            else -> copy(waitedMs = waited, doubt = since).triedAt(time)
        }
    }

    private fun OwedSignOut.isSame(other: OwedSignOut) = origin == other.origin && deviceId == other.deviceId

    @Synchronized
    private fun change(edit: (List<OwedSignOut>) -> List<OwedSignOut>) {
        if (!loaded) {
            runCatching(load).onSuccess { saved ->
                entries = saved + entries.filter { e -> saved.none { it.isSame(e) } }
                onDisk = saved
                loaded = true
            }
        }
        entries = edit(entries)
        if (loaded && onDisk != entries) {
            onDisk = null
            runCatching { save(entries) }.onSuccess { onDisk = entries }
        }
        _notice.value = (entries.firstOrNull { it.gaveUp } ?: entries.firstOrNull { it.deviceId in failed })
            ?.let { SignOutNotice(it.origin, it.gaveUp) }
    }

    companion object {
        const val LIMIT_MS = 90L * 24 * 60 * 60 * 1000

        /**
         * How long a [SignOutDoubt] must last, by the server's `Date` and by our own wait, since either
         * can be wrong alone. Longer than the server's lock after failed tries, which answers the same.
         */
        const val DOUBT_MS = 24L * 60 * 60 * 1000
        private val PAUSES_MS = longArrayOf(5_000, 30_000, 2 * 60_000, 10 * 60_000, 60 * 60_000)
    }
}

package org.kysecurity.notes

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import org.kysecurity.notes.storage.AuthMode
import org.kysecurity.notes.storage.StoredAccount

/** Accounts whose access the server can end for this phone, and which the app erases then. */
internal fun StoredAccount.isRemovable(): Boolean = hostedKeyring || authMode == AuthMode.PAIRED_DEVICE

/**
 * Asks about every hour whether this phone still has access, so a removed one is erased although nobody
 * opens the app. Android decides the moment, and waits longer for an app that is rarely used.
 */
class AccessCheckJob : JobService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var running: Job? = null

    override fun onStartJob(params: JobParameters): Boolean {
        val app = application as KyNotesApp
        running = scope.launch {
            withTimeoutOrNull(LIMIT_MS) { app.confirmAccess() }
            jobFinished(params, false)
            app.keepAccessChecks()
        }
        return true
    }

    /** The next hour asks again; an erase under way goes on by itself. */
    override fun onStopJob(params: JobParameters): Boolean {
        running?.cancel()
        return false
    }

    companion object {
        internal const val JOB_ID = 3001
        internal const val EVERY_MS = 60 * 60 * 1000L
        private const val LIMIT_MS = 60_000L

        fun keep(context: Context, wanted: Boolean) {
            val jobs = context.getSystemService(JobScheduler::class.java) ?: return
            val waiting = jobs.getPendingJob(JOB_ID) != null
            if (wanted == waiting) return
            if (!wanted) return jobs.cancel(JOB_ID)
            val job = JobInfo.Builder(JOB_ID, ComponentName(context, AccessCheckJob::class.java))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setPeriodic(EVERY_MS)
                .setPersisted(true)
                .build()
            runCatching { jobs.schedule(job) }
        }
    }
}

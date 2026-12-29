package org.kysecurity.notes

import android.app.job.JobScheduler
import android.content.Intent
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** Android accepts the hourly check, keeps the one that waits, and forgets it when nothing can be erased. */
@RunWith(AndroidJUnit4::class)
class AccessCheckJobDeviceTest {
    private val app = ApplicationProvider.getApplicationContext<KyNotesApp>()
    private val jobs = app.getSystemService(JobScheduler::class.java)

    @Test
    fun theCheckWaitsOnlyWhileItIsWanted() {
        try {
            AccessCheckJob.keep(app) { true }
            val job = jobs.getPendingJob(AccessCheckJob.JOB_ID)
            assertNotNull(job)
            assertEquals(AccessCheckJob.EVERY_MS, job!!.intervalMillis)
            assertTrue("also after a restart of the phone", job.isPersisted)
            AccessCheckJob.keep(app) { true }
            assertEquals(1, jobs.allPendingJobs.count { it.id == AccessCheckJob.JOB_ID })
            AccessCheckJob.keep(app) { false }
            assertNull(jobs.getPendingJob(AccessCheckJob.JOB_ID))
        } finally {
            app.keepAccessChecks()
        }
    }

    /** Somebody who found nothing to erase must not take away the check of an account saved meanwhile. */
    @Test
    fun aCheckAskedForMeanwhileIsNeverTakenAway() {
        try {
            AccessCheckJob.keep(app) { true }
            val asked = CountDownLatch(1)
            val slow = thread { AccessCheckJob.keep(app) { asked.countDown(); Thread.sleep(500); false } }
            assertTrue(asked.await(5, TimeUnit.SECONDS))
            // Looks while it is asked: Android may run the new job at once, and with no account it takes itself away.
            var olderIsDone = false
            AccessCheckJob.keep(app) { olderIsDone = jobs.getPendingJob(AccessCheckJob.JOB_ID) == null; true }
            slow.join()
            assertTrue("the older answer was acted on first", olderIsDone)
        } finally {
            app.keepAccessChecks()
        }
    }

    private val updated = Intent(Intent.ACTION_MY_PACKAGE_REPLACED).setPackage(app.packageName)

    @Test
    fun anUpdateReachesTheAppAndNobodyElseCanSendIt() {
        val found = app.packageManager.queryBroadcastReceivers(updated, 0).map { it.activityInfo }
            .single { it.name == UpdatedReceiver::class.java.name }
        assertFalse(found.exported)
    }

    /** A list of wipes that can't be read counts as one that isn't finished, in the demo too. */
    @Test
    fun afterAnUpdateTheCheckWaitsForWhatIsLeftAlsoInTheDemo() {
        val wipes = File(app.noBackupFilesDir, "pending_wipes.json")
        val before = wipes.takeIf { it.exists() }?.readBytes()
        try {
            app.preferencesStore.setRemovedNotice(true)
            app.enterDemo()
            assertFalse("told once", app.preferencesStore.removedNotice.value)
            wipes.writeText("damaged")
            AccessCheckJob.keep(app) { false }
            UpdatedReceiver().onReceive(app, updated)
            for (i in 1..50) if (jobs.getPendingJob(AccessCheckJob.JOB_ID) == null) Thread.sleep(100)
            assertNotNull(jobs.getPendingJob(AccessCheckJob.JOB_ID))
        } finally {
            if (before == null) wipes.delete() else wipes.writeBytes(before)
            app.signInController.signOut()
            app.keepAccessChecks()
        }
    }
}

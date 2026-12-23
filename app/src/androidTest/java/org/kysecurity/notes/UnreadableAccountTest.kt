package org.kysecurity.notes

import android.view.accessibility.AccessibilityNodeInfo
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.notes.core.keyring.KeyringSubkeyScope
import org.kysecurity.notes.keyring.toStoredAccount
import org.kysecurity.notes.storage.KeyringSubkeyStore
import java.io.File

/** The sign-in screen while the saved account can't be opened, with the app's real files and Keystore. */
@RunWith(AndroidJUnit4::class)
class UnreadableAccountTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = ApplicationProvider.getApplicationContext<KyNotesApp>()
    private val session = File(app.filesDir, "kynotes_session.sealed")
    private val notes = File(app.filesDir, "kynotes_cache/cache_test.sealed")
    private val retry = app.getString(R.string.keyring_try_again)
    private val remove = app.getString(R.string.unreadable_remove)
    private lateinit var backup: KyNotesApp.TestHarnessBackup
    private lateinit var saved: ByteArray

    @Before
    fun setUp() {
        val scope = KeyringSubkeyScope("https://id.example.test", "org-1", "sub-1", "kynotes", "version-1", 1)
        app.sessionStore.save(hostedSession("https://127.0.0.1:1", "dev-1", "secret-1", scope).toStoredAccount())
        saved = session.readBytes()
        session.writeText("damaged")
        notes.parentFile!!.mkdirs()
        notes.writeText("notes")
        backup = app.installTestHarness(app.authApi, KeyringSubkeyStore(app, requireDeviceLockProvider = { false }), restored = null)
    }

    @After
    fun tearDown() {
        app.restoreTestHarness(backup)
        app.sessionStore.clear()
        notes.delete()
    }

    @Test
    fun tryingAgainOpensTheAccountOnceItCanBeRead() {
        ActivityScenario.launch(MainActivity::class.java).use {
            click(retry)
            await(SignInController.STILL_UNREADABLE)
            assertNull("there is no way to sign in", find(app.getString(R.string.signin_try_demo)))
            assertTrue(session.exists() && notes.exists())

            session.writeBytes(saved)
            click(retry)
            awaitGone(remove)
            assertEquals("usr-dev-1", app.signInController.account.value?.userId)
            assertTrue(session.exists() && notes.exists())

            // Signing out asks first, also on the lock screen.
            click(app.getString(R.string.action_sign_out))
            await(app.getString(R.string.signout_confirm_body))
            click(app.getString(R.string.keys_not_now))
            awaitGone(app.getString(R.string.signout_confirm_body))
            assertEquals("usr-dev-1", app.signInController.account.value?.userId)
            assertTrue(session.exists() && notes.exists())
        }
    }

    @Test
    fun theOldDataGoesOnlyAfterTheWarning() {
        ActivityScenario.launch(MainActivity::class.java).use {
            click(remove)
            await(app.getString(R.string.unreadable_confirm_body))
            click(app.getString(R.string.keys_not_now))
            awaitGone(app.getString(R.string.unreadable_confirm_body))
            assertTrue(session.exists() && notes.exists())

            click(remove)
            click(app.getString(R.string.unreadable_confirm))
            await(app.getString(R.string.signin_try_demo))
            waitUntil("nothing is left") { !session.exists() && !notes.exists() }
            assertFalse(app.signInController.unreadable.value)
        }
    }

    // Walks the tree: findAccessibilityNodeInfosByText does not search Compose's virtual nodes.
    // Only what is on screen is in it, so on a small screen this looks through the whole page.
    private fun find(text: String): AccessibilityNodeInfo? {
        root()?.let { walk(it) { node -> node.text?.toString() == text } }?.let { return it }
        while (scroll(AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD)) Unit
        do {
            root()?.let { walk(it) { node -> node.text?.toString() == text } }?.let { return it }
        } while (scroll(AccessibilityNodeInfo.ACTION_SCROLL_FORWARD))
        return null
    }

    private fun root(): AccessibilityNodeInfo? = instrumentation.uiAutomation.rootInActiveWindow

    /** Scrolls the page once; false at its end. */
    private fun scroll(action: Int): Boolean {
        val page = root()?.let { walk(it) { node -> node.isScrollable && node.actionList.any { a -> a.id == action } } }
        val moved = page?.performAction(action) == true
        if (moved) {
            instrumentation.waitForIdleSync()
            Thread.sleep(300)
        }
        return moved
    }

    private fun walk(node: AccessibilityNodeInfo, matches: (AccessibilityNodeInfo) -> Boolean): AccessibilityNodeInfo? {
        if (matches(node)) return node
        for (i in 0 until node.childCount) node.getChild(i)?.let { child -> walk(child, matches)?.let { return it } }
        return null
    }

    private fun waitUntil(what: String, done: () -> Boolean) {
        repeat(100) {
            instrumentation.waitForIdleSync()
            if (done()) return
            Thread.sleep(100)
        }
        error("$what: never happened")
    }

    private fun await(text: String) = waitUntil("'$text' appears") { find(text) != null }

    private fun awaitGone(text: String) = waitUntil("'$text' goes") { find(text) == null }

    private fun click(text: String) = waitUntil("click '$text'") {
        var node = find(text)
        while (node != null && !node.isClickable) node = node.parent
        node != null && node.isEnabled && node.performAction(AccessibilityNodeInfo.ACTION_CLICK)
    }
}

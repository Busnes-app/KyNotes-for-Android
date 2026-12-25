package org.kysecurity.notes

import android.os.Bundle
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
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.notes.storage.AuthMode

/** The phone's own Back in an open note saves it and returns to the list, like the arrow. Runs in the offline demo. */
@RunWith(AndroidJUnit4::class)
class BackFromNoteTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app get() = ApplicationProvider.getApplicationContext<KyNotesApp>()

    @After
    fun leaveDemo() {
        if (app.signInController.account.value != null) app.signInController.signOut()
        app.clearDemoDrafts()
    }

    @Test
    fun backSavesTheNoteAndShowsTheListAgain() {
        // Not signOut() here: without an account it goes on in the background and would end the demo below.
        assertNull("another test left an account behind", app.signInController.account.value)
        app.clearDemoDrafts()
        app.signInController.enterDemo()
        assertEquals(AuthMode.DEMO, app.signInController.account.value?.authMode)
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            click(await("Welcome to ${BuildConfig.BRAND_NAME}"))
            await("Saved (v1)")
            val title = checkNotNull(find { it.isEditable && it.text?.contains("Welcome to") == true }) { "no title field" }
            title.performAction(
                AccessibilityNodeInfo.ACTION_SET_TEXT,
                Bundle().apply { putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, "Changed on the phone") },
            )
            await(UNSAVED)

            scenario.onActivity { it.onBackPressedDispatcher.onBackPressed() }

            await(app.getString(R.string.nav_notebooks))
            await(app.getString(R.string.notes_new_page))
            await("Changed on the phone")
            assertNull("Back must save the note", find { shows(it, UNSAVED) })
            scenario.onActivity { assertFalse("Back must not close the app", it.isFinishing) }

            click(await("Changed on the phone"))
            await("Saved (v2)")
        }
    }

    private val UNSAVED get() = app.getString(R.string.notes_unsaved)

    private fun shows(node: AccessibilityNodeInfo, text: String) =
        node.text?.contains(text) == true || node.contentDescription?.contains(text) == true

    private fun click(node: AccessibilityNodeInfo) {
        var target: AccessibilityNodeInfo? = node
        while (target != null && !target.isClickable) target = target.parent
        assertTrue("nothing to tap", checkNotNull(target).performAction(AccessibilityNodeInfo.ACTION_CLICK))
    }

    private fun find(matches: (AccessibilityNodeInfo) -> Boolean): AccessibilityNodeInfo? {
        fun walk(node: AccessibilityNodeInfo): AccessibilityNodeInfo? {
            if (matches(node)) return node
            for (i in 0 until node.childCount) node.getChild(i)?.let { child -> walk(child)?.let { return it } }
            return null
        }
        return instrumentation.uiAutomation.rootInActiveWindow?.let(::walk)
    }

    private fun await(text: String): AccessibilityNodeInfo {
        repeat(100) {
            instrumentation.waitForIdleSync()
            find { shows(it, text) }?.let { return it }
            Thread.sleep(100)
        }
        val shown = mutableListOf<CharSequence>()
        find { node -> (node.text ?: node.contentDescription)?.let { shown += it }; false }
        error("'$text' never appeared. On the screen: $shown")
    }
}

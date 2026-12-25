package org.kysecurity.notes

import android.content.pm.ActivityInfo
import android.os.Bundle
import android.view.accessibility.AccessibilityNodeInfo
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.notes.ScreenReader.await
import org.kysecurity.notes.ScreenReader.click
import org.kysecurity.notes.ScreenReader.find
import org.kysecurity.notes.ScreenReader.shows
import org.kysecurity.notes.storage.AuthMode

/** The phone's own Back in an open note saves it and returns to the list, like the arrow. Runs in the offline demo. */
@RunWith(AndroidJUnit4::class)
class BackFromNoteTest {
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
            typeTitle("Changed on the phone")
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

    /** Turned sideways, list and note are side by side, and Settings can be opened from an open note. */
    @Test
    fun settingsLeaveTheOpenNoteAsItIs() {
        assertNull("another test left an account behind", app.signInController.account.value)
        app.clearDemoDrafts()
        app.signInController.enterDemo()
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            // Opened and read upright: sideways, a small screen has no room left for the list's rows.
            click(await("Welcome to ${BuildConfig.BRAND_NAME}"))
            await("Saved (v1)")
            typeTitle("Typed before Settings")
            await(UNSAVED)
            scenario.onActivity { it.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_LANDSCAPE }
            await(app.getString(R.string.notes_pages_header, 1)) // the list is beside the note now

            click(await(app.getString(R.string.action_settings)))
            await(app.getString(R.string.settings_account))
            scenario.onActivity { it.onBackPressedDispatcher.onBackPressed() }
            await(app.getString(R.string.notes_pages_header, 1))
            scenario.onActivity { it.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_PORTRAIT }

            await(UNSAVED)
            val title = checkNotNull(find { it.isEditable && shows(it, "Typed before Settings") }) { "the note was closed" }
            assertFalse("still open for typing", title.text.isNullOrEmpty())
            assertNull("nothing was saved meanwhile", find { shows(it, "Saved (v2)") })
        }
    }

    private fun typeTitle(text: String) {
        val title = checkNotNull(find { it.isEditable && it.text?.contains("Welcome to") == true }) { "no title field" }
        title.performAction(
            AccessibilityNodeInfo.ACTION_SET_TEXT,
            Bundle().apply { putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text) },
        )
    }

    private val UNSAVED get() = app.getString(R.string.notes_unsaved)
}

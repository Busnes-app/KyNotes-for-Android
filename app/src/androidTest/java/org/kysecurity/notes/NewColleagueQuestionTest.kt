package org.kysecurity.notes

import androidx.activity.compose.setContent
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.notes.ScreenReader.await
import org.kysecurity.notes.ScreenReader.click
import org.kysecurity.notes.ScreenReader.find
import org.kysecurity.notes.ScreenReader.shows
import org.kysecurity.notes.core.ColleagueKey
import org.kysecurity.notes.core.ContainerTrustFloor
import org.kysecurity.notes.core.SafetyNumber
import org.kysecurity.notes.core.TrustState
import org.kysecurity.notes.ui.KeyChangeDialog
import java.util.Base64

/** The question whether a new colleague's key is trusted, as it is drawn: who, which key, what it means, and both answers. */
@RunWith(AndroidJUnit4::class)
class NewColleagueQuestionTest {
    private val app get() = ApplicationProvider.getApplicationContext<KyNotesApp>()
    private val colleague = "usr_01h0000000000000000000077"
    private val key = ByteArray(32) { (it * 7 + 3).toByte() }

    @Test
    fun theQuestionNamesTheColleagueAndTheKeyAndTrustsOnlyWhenAskedTo() {
        val trust = TrustState(
            containers = linkedMapOf(
                "cnt_01h0000000000000000000001" to ContainerTrustFloor(newStewards = mapOf(colleague to Base64.getEncoder().encodeToString(key))),
            ),
        )
        val row = ColleagueKey.rows(trust, ByteArray(32) { 1 }).single()
        val answers = mutableListOf<String>()
        var asking by mutableStateOf(true)
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                activity.setContent {
                    if (asking) {
                        KeyChangeDialog(
                            row = row,
                            onTrust = { answers += "trust"; asking = false },
                            onDismiss = { answers += "not now"; asking = false },
                        )
                    }
                }
            }
            await(app.getString(R.string.keys_new_title))
            val question = await("Trust the encryption key of $colleague?").text.toString()
            assertNotNull("the fingerprint of the key itself", question.takeIf { SafetyNumber.fingerprint(key) in it })
            assertNotNull("what happens without it", question.takeIf { "Until you trust it, this device opens nothing that key sealed" in it })
            assertNotNull("how to check it", question.takeIf { "Compare the fingerprint with $colleague in person" in it })
            assertNull("not the question about a changed key", find { shows(it, app.getString(R.string.keys_changed_title)) })

            click(await(app.getString(R.string.keys_not_now)))
            awaitGone()
            scenario.onActivity { assertEquals(listOf("not now"), answers); asking = true }
            click(await(app.getString(R.string.keys_trust_new)))
            awaitGone()
            scenario.onActivity { assertEquals(listOf("not now", "trust"), answers) }
        }
    }

    private fun awaitGone() {
        repeat(100) {
            if (find { shows(it, app.getString(R.string.keys_new_title)) } == null) return
            Thread.sleep(100)
        }
        error("the question stayed open")
    }
}

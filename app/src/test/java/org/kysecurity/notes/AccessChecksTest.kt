package org.kysecurity.notes

import org.junit.Assert.assertEquals
import org.junit.Test
import org.kysecurity.notes.core.WipeTarget
import org.kysecurity.notes.storage.AuthMode
import org.kysecurity.notes.storage.StoredAccount

/** The hourly check waits as long as anything on the phone may have to be erased, whatever account is open. */
class AccessChecksTest {
    private fun account(mode: AuthMode, hosted: Boolean = false) = StoredAccount(
        origin = "https://notes.example", pin = null, authMode = mode, userId = "u", username = "u", role = "member",
        sessionCookie = "", csrfToken = "", deviceId = "d", deviceSecret = "", deviceFingerprint = "",
        devicePrivateKeyB64 = "", hostedKeyring = hosted,
    )

    @Test
    fun eachReasonIsEnoughWhateverAccountIsOpen() {
        val wipe = WipeTarget("https://notes.example", "u", "d", hosted = true)
        val others = listOf(null, account(AuthMode.DEMO), account(AuthMode.SESSION))
        for (open in others) {
            val name = open?.authMode.toString()
            assertEquals(name, false, needsAccessChecks(open, { false }, { emptyList() }))
            assertEquals("$name, a wipe", true, needsAccessChecks(open, { false }, { listOf(wipe) }))
            assertEquals("$name, a list that can't be read", true, needsAccessChecks(open, { false }, { null }))
            assertEquals("$name, a session that can't be read", true, needsAccessChecks(open, { true }, { emptyList() }))
        }
        for (open in listOf(account(AuthMode.PAIRED_DEVICE), account(AuthMode.SESSION, hosted = true))) {
            assertEquals(true, needsAccessChecks(open, { false }, { emptyList() }))
        }
    }
}

package org.kysecurity.notes

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.notes.core.AccountWiper
import org.kysecurity.notes.core.IdentityCrypto
import org.kysecurity.notes.core.WipeTarget
import org.kysecurity.notes.core.writeDurably
import org.kysecurity.notes.storage.HeldIdentity
import org.kysecurity.notes.storage.IdentityVault
import org.kysecurity.notes.storage.KeystoreCipher
import java.io.File

/** Sign-out stops if its wipe cannot be recorded durably, so that must work on a real Android file system. */
@RunWith(AndroidJUnit4::class)
class DurableWriteAndroidTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun aWipeIsRecordedAndFinished() {
        val file = File(context.noBackupFilesDir, "durable-test.json")
        try {
            writeDurably(file, byteArrayOf(1))
            writeDurably(file, byteArrayOf(2, 3))
            assertArrayEquals(byteArrayOf(2, 3), file.readBytes())
            file.delete()
            val wiper = AccountWiper(file) { true }
            wiper.record(WipeTarget("https://a.example.test", "usr-a", "dev-a", hosted = false))
            assertTrue(wiper.finish { true })
        } finally {
            file.delete()
        }
    }

    @Test
    fun theRealKeystoreTellsAccountsAndAMissingKeyApart() {
        val alias = "org.kysecurity.notes.test.clear"
        val cipher = KeystoreCipher(alias)
        val file = File(context.noBackupFilesDir, "identity-test.sealed")
        val vault = IdentityVault(file, cipher::seal, cipher::open)
        try {
            HeldIdentity("usr-b", "dev-b", "org", IdentityCrypto.generatePqIdentity()).use(vault::save)
            assertTrue(vault.clearFor("usr-a"))
            assertTrue("another account's key stays", file.exists())
            cipher.deleteKey()
            assertTrue(vault.clearFor("usr-b"))
            assertTrue("no key can open it any more", !file.exists())
        } finally {
            file.delete()
            cipher.deleteKey()
        }
    }
}

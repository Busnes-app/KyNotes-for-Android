package org.kysecurity.notes

import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.accessibility.AccessibilityNodeInfo
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.notes.core.AuthApi
import org.kysecurity.notes.storage.KeyringSubkeyStore
import java.util.concurrent.CopyOnWriteArrayList

/** No screen leads to pairing, and a server whose sign-in would need it is told apart. */
@RunWith(AndroidJUnit4::class)
class PairingNotOfferedTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = ApplicationProvider.getApplicationContext<KyNotesApp>()
    private val server = LoopbackHttpsServer.bind()
    private val asked = CopyOnWriteArrayList<String>()
    private lateinit var backup: KyNotesApp.TestHarnessBackup

    @Before
    fun setUp() {
        Thread(::serve).apply { isDaemon = true }.start()
        backup = app.installTestHarness(
            AuthApi(server.tls),
            KeyringSubkeyStore(app, requireDeviceLockProvider = { false }),
            restored = null,
        )
    }

    @After
    fun tearDown() {
        app.restoreTestHarness(backup)
        server.close()
    }

    @Test
    fun noScreenOffersPairing() {
        ActivityScenario.launch(MainActivity::class.java).use {
            await(app.getString(if (BuildConfig.DEFAULT_HOSTED) R.string.signin_try_demo else R.string.signin_continue))
            assertNothingAboutPairing()
        }
        @Suppress("DEPRECATION") // Its successor needs Android 13; the app runs from 12 on.
        val asksFor = app.packageManager.getPackageInfo(app.packageName, PackageManager.GET_PERMISSIONS).requestedPermissions.orEmpty().toList()
        assertFalse("$asksFor", android.Manifest.permission.CAMERA in asksFor)
    }

    /** The real button for the real hosted server. A test build isn't verified for it, so no browser opens here;
     *  the rest of this sign-in runs in KeyringLockGateInstrumentedTest. */
    @Test
    fun theHostedSignInIsItsOwnAndNotPairing() {
        if (!BuildConfig.DEFAULT_HOSTED) return
        ActivityScenario.launch(MainActivity::class.java).use {
            click(app.getString(R.string.signin_with_account, BuildConfig.ACCOUNT_BRAND_NAME))
            await(app.getString(R.string.keyring_unverified_build_title))
            assertNothingAboutPairing()
            assertFalse(app.getString(R.string.signin_sso_unavailable, BuildConfig.BRAND_NAME) in texts())
        }
    }

    @Test
    fun aSelfHostedServerWithSingleSignOnIsExplained() {
        if (BuildConfig.DEFAULT_HOSTED) return // has no address entry
        ActivityScenario.launch(MainActivity::class.java).use {
            await(app.getString(R.string.signin_continue))
            type(0, server.origin)
            type(1, "someone@example.test")
            click(app.getString(R.string.signin_continue))
            await(app.getString(R.string.signin_sso_unavailable, BuildConfig.BRAND_NAME))
            assertNothingAboutPairing()
            assertFalse(app.getString(R.string.signin_open_sso_only) in texts())
            assertEquals("POST /api/v1/auth/sign-in-route", asked.first())

            type(1, "someone") // another account may have a password
            await(app.getString(R.string.signin_continue))
        }
    }

    private fun assertNothingAboutPairing() {
        val shown = texts()
        assertEquals("$shown", emptyList<String>(), shown.filter { Regex("pair|\\bQR\\b|scan|code", RegexOption.IGNORE_CASE).containsMatchIn(it) })
    }

    private fun serve() {
        while (true) {
            val socket = runCatching { server.serverSocket.accept() }.getOrNull() ?: return
            runCatching {
                socket.use { s ->
                    val reader = s.getInputStream().bufferedReader()
                    val request = reader.readLine() ?: return@use
                    asked += request.substringBeforeLast(' ')
                    var length = 0
                    while (true) {
                        val line = reader.readLine().orEmpty()
                        if (line.isEmpty()) break
                        if (line.startsWith("content-length:", ignoreCase = true)) length = line.substringAfter(':').trim().toInt()
                    }
                    repeat(length) { reader.read() }
                    val (status, body) = if ("sign-in-route" in request) "200 OK" to """{"kind":"sso"}""" else "404 Not Found" to "{}"
                    s.getOutputStream().write(
                        "HTTP/1.1 $status\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n$body".toByteArray(),
                    )
                }
            }
        }
    }

    private fun nodes(): List<AccessibilityNodeInfo> = with(instrumentation.uiAutomation) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) clearCache() else serviceInfo = serviceInfo // clears it too
        val found = mutableListOf<AccessibilityNodeInfo>()
        fun add(node: AccessibilityNodeInfo) {
            found += node
            for (i in 0 until node.childCount) node.getChild(i)?.let(::add)
        }
        rootInActiveWindow?.let(::add)
        found
    }

    private fun texts() = nodes().mapNotNull { it.text?.toString() }

    private fun waitUntil(what: String, done: () -> Boolean) {
        repeat(100) {
            instrumentation.waitForIdleSync()
            if (done()) return
            Thread.sleep(100)
        }
        error("$what: never happened. On screen: ${texts()}")
    }

    private fun await(text: String) = waitUntil("'$text' appears") { text in texts() }

    private fun type(field: Int, text: String) = waitUntil("field $field takes text") {
        val value = Bundle().apply { putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text) }
        nodes().filter { it.isEditable }.getOrNull(field)?.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, value) == true
    }

    private fun click(text: String) = waitUntil("click '$text'") {
        var node = nodes().firstOrNull { it.text?.toString() == text }
        while (node != null && !node.isClickable) node = node.parent
        node != null && node.isEnabled && node.performAction(AccessibilityNodeInfo.ACTION_CLICK)
    }
}

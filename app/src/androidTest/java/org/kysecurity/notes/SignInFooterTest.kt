package org.kysecurity.notes

import android.graphics.Rect
import android.os.ParcelFileDescriptor
import android.view.accessibility.AccessibilityNodeInfo
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.notes.ui.LegalFooterMetrics

/**
 * The signed-out screen as drawn, read through its accessibility tree: the operator line in one
 * row at the bottom (wrapping cleanly without clipping only if 8sp still overflows at the largest
 * system font), legal links above it (EULA on Krotri builds only), and address entry only on Ky builds.
 */
@RunWith(AndroidJUnit4::class)
class SignInFooterTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val krotri = BuildConfig.BRAND_PROFILE == "krotri"

    @Test
    fun signInScreenFooterAndAddressEntry() {
        ApplicationProvider.getApplicationContext<KyNotesApp>().signInController.signOut()
        LegalFooterMetrics.lastOperatorOverflowed.set(true)
        LegalFooterMetrics.lastOperatorLineCount.set(0)
        LegalFooterMetrics.lastOperatorSplitProtectedPhrase.set(true)
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val line = awaitNode(BuildConfig.OPERATOR_LINE)
            val screen = Rect().also { checkNotNull(instrumentation.uiAutomation.rootInActiveWindow).getBoundsInScreen(it) }
            var navBar = 0
            scenario.onActivity { a ->
                navBar = androidx.core.view.ViewCompat.getRootWindowInsets(a.window.decorView)
                    ?.getInsets(androidx.core.view.WindowInsetsCompat.Type.navigationBars())?.bottom ?: 0
            }
            val density = instrumentation.targetContext.resources.displayMetrics.density
            val row = bounds(line)
            assertFalse("operator line must not overflow or clip", LegalFooterMetrics.lastOperatorOverflowed.get())
            assertFalse("Ky Technologies must stay on one line", LegalFooterMetrics.lastOperatorSplitProtectedPhrase.get())
            assertTrue("operator line should stay on one line at default font", LegalFooterMetrics.lastOperatorLineCount.get() == 1)
            assertTrue("operator line is taller than one 20dp row: $row", row.height() <= 20 * density + 1)
            assertTrue("operator line is wider than the screen: $row", row.left >= screen.left && row.right <= screen.right)
            // Footer padding: 12dp under the row, then the navigation bar.
            val bottomGap = screen.bottom - navBar - row.bottom
            assertTrue("operator line is not pinned to the bottom (gap $bottomGap px)", bottomGap <= 16 * density)

            val eula = find("EULA")
            val privacy = find("Privacy Policy")
            val address = find(instrumentation.targetContext.getString(R.string.signin_server_label))
            if (krotri) {
                assertNotNull(eula)
                assertNotNull(privacy)
                assertTrue("links sit above the operator line", bounds(eula!!).bottom <= row.top && bounds(privacy!!).bottom <= row.top)
                assertNull("Krotri builds never ask for a server address", address)
            } else {
                assertNull(eula)
                assertNotNull(privacy)
                assertTrue("privacy link sits above the operator line", bounds(privacy!!).bottom <= row.top)
                assertNotNull("Ky builds open on server address entry", address)
            }
        }
    }

    @Test
    fun operatorLineNeverClipsAtLargestSystemFont() {
        val originalScale = shell("settings get system font_scale").trim().takeIf { it.toFloatOrNull() != null } ?: "1.0"
        val originalFloat = originalScale.toFloat()
        try {
            shell("settings put system font_scale 2.0")
            awaitFontScale(2.0f)
            ApplicationProvider.getApplicationContext<KyNotesApp>().signInController.signOut()
            LegalFooterMetrics.lastOperatorOverflowed.set(true)
            LegalFooterMetrics.lastOperatorLineCount.set(0)
            LegalFooterMetrics.lastOperatorSplitProtectedPhrase.set(true)
            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                val line = awaitNode(BuildConfig.OPERATOR_LINE)
                val screen = Rect().also { checkNotNull(instrumentation.uiAutomation.rootInActiveWindow).getBoundsInScreen(it) }
                var navBar = 0
                scenario.onActivity { a ->
                    navBar = androidx.core.view.ViewCompat.getRootWindowInsets(a.window.decorView)
                        ?.getInsets(androidx.core.view.WindowInsetsCompat.Type.navigationBars())?.bottom ?: 0
                }
                val density = instrumentation.targetContext.resources.displayMetrics.density
                val row = bounds(line)
                assertTrue(
                    "font_scale=2.0 did not apply: ${instrumentation.targetContext.resources.configuration.fontScale}",
                    instrumentation.targetContext.resources.configuration.fontScale >= 1.9f,
                )
                assertFalse("operator line clipped or overflowed at font_scale=2.0", LegalFooterMetrics.lastOperatorOverflowed.get())
                assertFalse(
                    "Ky Technologies split across lines at font_scale=2.0",
                    LegalFooterMetrics.lastOperatorSplitProtectedPhrase.get(),
                )
                assertTrue("operator line did not render any lines at font_scale=2.0", LegalFooterMetrics.lastOperatorLineCount.get() >= 1)
                assertTrue("operator line exceeds screen width at font_scale=2.0: $row vs $screen", row.left >= screen.left && row.right <= screen.right)
                assertTrue("operator line intrudes into nav bar at font_scale=2.0: $row", row.bottom <= screen.bottom - navBar + 1)
                val bottomGap = screen.bottom - navBar - row.bottom
                assertTrue("operator line not pinned to bottom at font_scale=2.0 (gap $bottomGap px)", bottomGap <= 20 * density)
                if (krotri) {
                    val eula = find("EULA")
                    val privacy = find("Privacy Policy")
                    assertNotNull(eula)
                    assertNotNull(privacy)
                    assertTrue("links sit above operator line at font_scale=2.0", bounds(eula!!).bottom <= row.top && bounds(privacy!!).bottom <= row.top)
                }
            }
        } finally {
            shell("settings put system font_scale $originalScale")
            awaitFontScale(originalFloat)
        }
    }

    private fun awaitFontScale(target: Float) {
        repeat(30) {
            if (kotlin.math.abs(instrumentation.targetContext.resources.configuration.fontScale - target) < 0.05f) return
            Thread.sleep(100)
        }
    }

    private fun shell(cmd: String): String {
        val pfd: ParcelFileDescriptor = instrumentation.uiAutomation.executeShellCommand(cmd)
        return ParcelFileDescriptor.AutoCloseInputStream(pfd).bufferedReader().use { it.readText() }
    }

    private fun bounds(node: AccessibilityNodeInfo) = Rect().also { node.getBoundsInScreen(it) }

    // Walks the tree: findAccessibilityNodeInfosByText does not search Compose's virtual nodes.
    private fun find(text: String): AccessibilityNodeInfo? = instrumentation.uiAutomation.rootInActiveWindow?.let { walk(it, text) }

    private fun walk(node: AccessibilityNodeInfo, text: String): AccessibilityNodeInfo? {
        if (node.text?.toString() == text) return node
        for (i in 0 until node.childCount) node.getChild(i)?.let { child -> walk(child, text)?.let { return it } }
        return null
    }

    private fun awaitNode(text: String): AccessibilityNodeInfo {
        repeat(50) {
            instrumentation.waitForIdleSync()
            find(text)?.let { return it }
            Thread.sleep(100)
        }
        error("'$text' never appeared")
    }
}

package org.kysecurity.notes.ui

import android.graphics.Bitmap
import android.view.WindowInsets
import android.view.accessibility.AccessibilityNodeInfo
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.notes.BuildConfig
import org.kysecurity.notes.MainActivity
import java.io.File
import java.io.FileOutputStream

/**
 * Screenshot & layout test for the Krotri / Ky sign-in screen:
 * 1. Krotri (Play) flavour hides server address entry and decorative mode pills.
 * 2. Operator line matches [BuildConfig.OPERATOR_LINE] verbatim, stays on a single scaled line
 *    with zero overflow, and is pinned to the bottom above the system navigation inset.
 * 3. EULA and Privacy Policy links sit on one row directly above the operator line.
 * 4. Headline respects status-bar and display-cutout insets.
 */
@RunWith(AndroidJUnit4::class)
class SignInScreenLayoutTest {
    @Test
    fun krotriSignInScreenMatchesLayoutContractAndCapturesScreenshot() {
        SignInLayoutMetrics.clear()
        val instrumentation = InstrumentationRegistry.getInstrumentation()

        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            var safeLeft = 0
            var safeTop = 0
            var safeRight = 0
            var navBottom = 0
            var windowWidth = 0
            var windowHeight = 0
            var density = 1f

            val deadline = System.currentTimeMillis() + 5_000L
            while (System.currentTimeMillis() < deadline) {
                scenario.onActivity { activity ->
                    val decor = activity.window.decorView
                    windowWidth = decor.width
                    windowHeight = decor.height
                    density = activity.resources.displayMetrics.density
                    val topInsets = decor.rootWindowInsets?.getInsets(
                        WindowInsets.Type.statusBars() or WindowInsets.Type.displayCutout(),
                    )
                    val bottomInsets = decor.rootWindowInsets?.getInsets(
                        WindowInsets.Type.navigationBars() or WindowInsets.Type.displayCutout(),
                    )
                    if (topInsets != null) {
                        safeLeft = topInsets.left
                        safeTop = topInsets.top
                        safeRight = topInsets.right
                    }
                    if (bottomInsets != null) {
                        navBottom = bottomInsets.bottom
                    }
                }
                val snap = SignInLayoutMetrics.snapshot()
                val ready = snap.headlineBounds != null &&
                    snap.operatorBounds != null &&
                    snap.operatorLineCount > 0 &&
                    (!BuildConfig.DEFAULT_HOSTED || (snap.eulaBounds != null && snap.privacyBounds != null))
                if (ready) break
                Thread.sleep(100)
            }

            val snap = SignInLayoutMetrics.snapshot()
            assertTrue("Expected non-zero window size", windowWidth > 0 && windowHeight > 0)

            // 1. Headline respects status bar and display cutout.
            val headline = requireNotNull(snap.headlineBounds) { "Missing headline bounds" }
            assertTrue(
                "Headline top (${headline.top}) intrudes into status bar/cutout ($safeTop)",
                headline.top >= safeTop.toFloat(),
            )

            // 2. Krotri flavour never asks for a server address and has no decorative pills.
            if (BuildConfig.DEFAULT_HOSTED) {
                assertFalse("Krotri flavour must not display a server address field", snap.hasServerAddressField)
                val root = instrumentation.uiAutomation.rootInActiveWindow
                if (root != null) {
                    assertFalse(
                        "Krotri flavour must not show Server URL input",
                        containsText(root, "Server URL"),
                    )
                    assertFalse(
                        "Sign-in screen must not show decorative Self-hosted pill",
                        containsText(root, "Self-hosted"),
                    )
                    assertFalse(
                        "Sign-in screen must not show decorative Pair device pill",
                        containsText(root, "Pair device"),
                    )
                }
            }

            // 3. Operator line: verbatim brand profile line, single line, zero overflow, pinned to bottom.
            assertEquals(BuildConfig.OPERATOR_LINE, snap.operatorLineText)
            assertEquals("Operator line must stay on one line", 1, snap.operatorLineCount)
            assertFalse("Operator line must not overflow horizontally", snap.operatorOverflowWidth)
            assertFalse("Operator line must not overflow vertically", snap.operatorOverflowHeight)
            assertFalse("Operator line must not have visual overflow", snap.operatorVisualOverflow)

            val opBounds = requireNotNull(snap.operatorBounds) { "Missing operator line bounds" }
            assertTrue(
                "Operator line left (${opBounds.left}) clipped past safe left ($safeLeft)",
                opBounds.left >= safeLeft.toFloat(),
            )
            assertTrue(
                "Operator line right (${opBounds.right}) clipped past safe right (${windowWidth - safeRight})",
                opBounds.right <= (windowWidth - safeRight).toFloat() + 1f,
            )
            val maxBottom = (windowHeight - navBottom).toFloat() + 1f
            assertTrue(
                "Operator line bottom (${opBounds.bottom}) intrudes into navigation bar ($maxBottom)",
                opBounds.bottom <= maxBottom,
            )
            val pinnedThreshold = (windowHeight - navBottom).toFloat() - (48f * density)
            assertTrue(
                "Operator line bottom (${opBounds.bottom}) should be pinned near bottom (>= $pinnedThreshold)",
                opBounds.bottom >= pinnedThreshold,
            )

            // 4. Directly above operator line: EULA and Privacy Policy links on one row.
            if (BuildConfig.DEFAULT_HOSTED) {
                val eula = requireNotNull(snap.eulaBounds) { "Missing EULA link bounds" }
                val privacy = requireNotNull(snap.privacyBounds) { "Missing Privacy Policy link bounds" }
                assertTrue(
                    "EULA (${eula.bottom}) must sit directly above operator line (${opBounds.top})",
                    eula.bottom <= opBounds.top + 1f,
                )
                assertTrue(
                    "Privacy Policy (${privacy.bottom}) must sit directly above operator line (${opBounds.top})",
                    privacy.bottom <= opBounds.top + 1f,
                )
                assertTrue(
                    "EULA and Privacy Policy must be on the same horizontal row ($eula vs $privacy)",
                    kotlin.math.abs(eula.center.y - privacy.center.y) <= (12f * density),
                )
                assertTrue(
                    "EULA (${eula.right}) and Privacy Policy (${privacy.left}) must not overlap",
                    eula.right <= privacy.left + 1f,
                )
            }

            // 5. Screenshot capture verification (available when ALLOW_SCREENSHOTS=true).
            if (BuildConfig.ALLOW_SCREENSHOTS) {
                val shot = instrumentation.uiAutomation.takeScreenshot()
                assertNotNull("Expected non-null screenshot bitmap", shot)
                val outFile = File(instrumentation.targetContext.cacheDir, "krotri-signin-screenshot.png")
                FileOutputStream(outFile).use { fos ->
                    assertTrue(shot!!.compress(Bitmap.CompressFormat.PNG, 100, fos))
                }
                assertTrue("Expected non-empty screenshot PNG", outFile.length() > 1_000L)
            }
        }
    }

    private fun containsText(node: AccessibilityNodeInfo?, target: String): Boolean {
        if (node == null) return false
        if (node.text?.toString()?.equals(target, ignoreCase = true) == true) return true
        if (node.contentDescription?.toString()?.equals(target, ignoreCase = true) == true) return true
        for (i in 0 until node.childCount) {
            if (containsText(node.getChild(i), target)) return true
        }
        return false
    }
}

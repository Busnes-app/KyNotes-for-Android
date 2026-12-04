package org.kysecurity.notes.ui

import android.view.WindowInsets
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.notes.BuildConfig
import org.kysecurity.notes.MainActivity
import org.kysecurity.notes.R

/**
 * Verifies the sign-in mode pills (including "Krotri Account" in the Play flavor) render
 * without text clipping/overflow, overlap, or status-bar/display-cutout collision at the
 * device's active theme and font scale.
 */
@RunWith(AndroidJUnit4::class)
class SignInScreenLayoutTest {
    @Test
    fun signInModePillsFitWithinSafeInsetsWithoutClippingOrOverlap() {
        SignInTabLayoutMetrics.clear()
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            var expectedLabels: List<String> = emptyList()
            var safeLeft = 0
            var safeTop = 0
            var safeRight = 0
            var windowWidth = 0

            val deadline = System.currentTimeMillis() + 5_000L
            while (System.currentTimeMillis() < deadline) {
                scenario.onActivity { activity ->
                    expectedLabels = listOf(
                        activity.getString(R.string.signin_hosted_tab, BuildConfig.ACCOUNT_BRAND_NAME),
                        activity.getString(R.string.signin_selfhosted_tab),
                        activity.getString(R.string.signin_pair_tab),
                    )
                    val decor = activity.window.decorView
                    windowWidth = decor.width
                    val insets = decor.rootWindowInsets?.getInsets(
                        WindowInsets.Type.statusBars() or WindowInsets.Type.displayCutout(),
                    )
                    if (insets != null) {
                        safeLeft = insets.left
                        safeTop = insets.top
                        safeRight = insets.right
                    }
                }
                val snap = SignInTabLayoutMetrics.snapshot()
                if (expectedLabels.isNotEmpty() && expectedLabels.all { snap[it]?.boundsInWindow != null }) {
                    break
                }
                Thread.sleep(100)
            }

            val snap = SignInTabLayoutMetrics.snapshot()
            assertTrue("Expected non-zero window width", windowWidth > 0)
            val boxes = expectedLabels.map { label ->
                val metric = snap[label]
                assertNotNull("Missing layout metric for sign-in tab '$label'", metric)
                val m = metric!!
                assertFalse("Sign-in tab '$label' overflowed horizontally", m.didOverflowWidth)
                assertFalse("Sign-in tab '$label' overflowed vertically", m.didOverflowHeight)
                assertFalse("Sign-in tab '$label' had visual overflow", m.hasVisualOverflow)
                val bounds = requireNotNull(m.boundsInWindow) { "Missing bounds for '$label'" }
                assertTrue("Sign-in tab '$label' has empty size: $bounds", bounds.width > 0f && bounds.height > 0f)
                assertTrue(
                    "Sign-in tab '$label' top (${bounds.top}) intrudes into status bar/cutout ($safeTop)",
                    bounds.top >= safeTop.toFloat(),
                )
                assertTrue(
                    "Sign-in tab '$label' left (${bounds.left}) clipped past safe left ($safeLeft)",
                    bounds.left >= safeLeft.toFloat(),
                )
                assertTrue(
                    "Sign-in tab '$label' right (${bounds.right}) clipped past safe right (${windowWidth - safeRight})",
                    bounds.right <= (windowWidth - safeRight).toFloat() + 1f,
                )
                label to bounds
            }

            for (i in boxes.indices) {
                for (j in i + 1 until boxes.size) {
                    val (labelA, a) = boxes[i]
                    val (labelB, b) = boxes[j]
                    val overlaps = a.left < b.right - 1f && a.right > b.left + 1f &&
                        a.top < b.bottom - 1f && a.bottom > b.top + 1f
                    assertFalse("Sign-in tabs '$labelA' ($a) and '$labelB' ($b) overlap", overlaps)
                }
            }
        }
    }
}

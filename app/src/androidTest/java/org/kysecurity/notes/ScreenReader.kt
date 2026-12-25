package org.kysecurity.notes

import android.view.accessibility.AccessibilityNodeInfo
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertTrue

/** What is on the screen, read and tapped through the accessibility tree, dialogs included. */
internal object ScreenReader {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()

    fun shows(node: AccessibilityNodeInfo, text: String) =
        node.text?.contains(text) == true || node.contentDescription?.contains(text) == true

    fun click(node: AccessibilityNodeInfo) {
        var target: AccessibilityNodeInfo? = node
        while (target != null && !target.isClickable) target = target.parent
        assertTrue("nothing to tap", checkNotNull(target).performAction(AccessibilityNodeInfo.ACTION_CLICK))
    }

    fun find(matches: (AccessibilityNodeInfo) -> Boolean): AccessibilityNodeInfo? {
        fun walk(node: AccessibilityNodeInfo): AccessibilityNodeInfo? {
            if (matches(node)) return node
            for (i in 0 until node.childCount) node.getChild(i)?.let { child -> walk(child)?.let { return it } }
            return null
        }
        return instrumentation.uiAutomation.rootInActiveWindow?.let(::walk)
    }

    fun await(text: String): AccessibilityNodeInfo {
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

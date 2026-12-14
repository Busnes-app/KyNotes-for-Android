package org.kysecurity.notes.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.text.TextAutoSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.kysecurity.notes.BuildConfig
import org.kysecurity.notes.R
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

internal object LegalFooterMetrics {
    val lastOperatorOverflowed = AtomicBoolean(false)
    val lastOperatorLineCount = AtomicInteger(0)
    val lastOperatorSplitProtectedPhrase = AtomicBoolean(false)

    fun record(layout: TextLayoutResult) {
        lastOperatorLineCount.set(layout.lineCount)
        lastOperatorOverflowed.set(
            layout.didOverflowWidth || layout.didOverflowHeight || layout.hasVisualOverflow,
        )
        val text = BuildConfig.OPERATOR_LINE
        val split = listOf("Ky\u00A0Technologies").any { phrase ->
            val start = text.indexOf(phrase)
            start >= 0 && layout.getLineForOffset(start) != layout.getLineForOffset(start + phrase.length - 1)
        }
        lastOperatorSplitProtectedPhrase.set(split)
    }
}

/**
 * The sign-in footer every Ky app shares: EULA and Privacy Policy (Krotri builds), then the
 * operator line on one line whenever it fits (auto-sizing from 12sp down to 8sp), wrapping to
 * a content-sized height only if it still overflows at 8sp on narrow screens with large fonts.
 */
@Composable
fun LegalFooter(onOpenUrl: (String) -> Unit) {
    Column(
        modifier = Modifier.fillMaxWidth().navigationBarsPadding().padding(start = 16.dp, end = 16.dp, bottom = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Row {
            // Ky builds have no EULA page, only the privacy policy.
            if (BuildConfig.EULA_URL.isNotEmpty()) {
                LegalLink(stringResource(R.string.legal_eula)) { onOpenUrl(BuildConfig.EULA_URL) }
            }
            LegalLink(stringResource(R.string.legal_privacy)) { onOpenUrl(BuildConfig.PRIVACY_URL) }
        }
        BoxWithConstraints(
            modifier = Modifier.fillMaxWidth().heightIn(min = 20.dp),
            contentAlignment = Alignment.Center,
        ) {
            val measurer = rememberTextMeasurer()
            val density = LocalDensity.current
            val baseStyle = MaterialTheme.typography.bodySmall.copy(
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
            val maxWidthPx = constraints.maxWidth
            val fitsAtMinOnOneLine = remember(maxWidthPx, density, baseStyle) {
                !measurer.measure(
                    text = BuildConfig.OPERATOR_LINE,
                    style = baseStyle.copy(fontSize = 8.sp),
                    maxLines = 1,
                    softWrap = false,
                    constraints = Constraints(maxWidth = maxWidthPx),
                ).didOverflowWidth
            }
            if (fitsAtMinOnOneLine) {
                BasicText(
                    text = BuildConfig.OPERATOR_LINE,
                    style = baseStyle,
                    maxLines = 1,
                    softWrap = false,
                    autoSize = TextAutoSize.StepBased(minFontSize = 8.sp, maxFontSize = 12.sp, stepSize = 0.5.sp),
                    onTextLayout = { LegalFooterMetrics.record(it) },
                )
            } else {
                BasicText(
                    text = BuildConfig.OPERATOR_LINE,
                    style = baseStyle.copy(fontSize = 8.sp, lineHeight = 11.sp),
                    maxLines = Int.MAX_VALUE,
                    softWrap = true,
                    onTextLayout = { LegalFooterMetrics.record(it) },
                )
            }
        }
    }
}

@Composable
private fun LegalLink(label: String, onClick: () -> Unit) {
    Box(
        modifier = Modifier.heightIn(min = 48.dp).clickable(role = Role.Button, onClick = onClick).padding(horizontal = 12.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(label, style = MaterialTheme.typography.bodyMedium.copy(fontSize = 14.sp), color = MaterialTheme.colorScheme.primary)
    }
}

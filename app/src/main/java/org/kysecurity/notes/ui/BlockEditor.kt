package org.kysecurity.notes.ui

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.FormatListBulleted
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.CheckBox
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.FormatBold
import androidx.compose.material.icons.rounded.FormatItalic
import androidx.compose.material.icons.rounded.FormatListNumbered
import androidx.compose.material.icons.rounded.FormatQuote
import androidx.compose.material.icons.rounded.HorizontalRule
import androidx.compose.material.icons.rounded.Title
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.kysecurity.notes.R
import org.kysecurity.notes.core.BlockType
import org.kysecurity.notes.core.InlineSpan
import org.kysecurity.notes.core.InlineStyles
import org.kysecurity.notes.core.NoteBlock
import org.kysecurity.notes.core.NoteDocument

/**
 * Rich-text BlockNote editor editing `kynotes.blocknote.v1` documents directly so pages round-trip
 * cleanly with the KyNotes web client.
 */
@Composable
fun BlockNoteEditor(
    document: NoteDocument,
    onDocumentChange: (NoteDocument) -> Unit,
    modifier: Modifier = Modifier,
) {
    val blocks = document.blocks.ifEmpty { listOf(NoteBlock()) }
    var focusedIndex by remember(blocks.size) {
        mutableIntStateOf(focusedSafe(0, blocks.size))
    }
    val activeIdx = focusedSafe(focusedIndex, blocks.size)
    val activeBlock = blocks[activeIdx]
    val activeStyle = activeBlock.spans.firstOrNull()?.styles ?: InlineStyles()

    fun updateBlocks(next: List<NoteBlock>) {
        onDocumentChange(NoteDocument(blocks = next.ifEmpty { listOf(NoteBlock()) }))
    }

    Column(modifier = modifier, verticalArrangement = Arrangement.spacedBy(10.dp)) {
        if (document.isCanvas) {
            Surface(
                color = MaterialTheme.colorScheme.primaryContainer,
                shape = MaterialTheme.shapes.small,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = stringResource(R.string.editor_canvas_notice),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                    modifier = Modifier.padding(10.dp),
                )
            }
        } else {
            // Formatting toolbar
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                FilterChip(
                    selected = activeBlock.type == BlockType.HEADING,
                    onClick = {
                        val nextType = if (activeBlock.type == BlockType.HEADING) BlockType.PARAGRAPH else BlockType.HEADING
                        updateBlocks(blocks.toMutableList().apply { this[activeIdx] = activeBlock.copy(type = nextType, headingLevel = 2) })
                    },
                    label = { Icon(Icons.Rounded.Title, contentDescription = stringResource(R.string.editor_heading)) },
                )
                FilterChip(
                    selected = activeStyle.bold,
                    onClick = {
                        val nextStyles = activeStyle.copy(bold = !activeStyle.bold)
                        val updatedSpans = if (activeBlock.spans.isEmpty()) {
                            listOf(InlineSpan("", nextStyles))
                        } else {
                            activeBlock.spans.map { it.copy(styles = it.styles.copy(bold = nextStyles.bold)) }
                        }
                        updateBlocks(blocks.toMutableList().apply { this[activeIdx] = activeBlock.copy(spans = updatedSpans) })
                    },
                    label = { Icon(Icons.Rounded.FormatBold, contentDescription = stringResource(R.string.editor_bold)) },
                )
                FilterChip(
                    selected = activeStyle.italic,
                    onClick = {
                        val nextStyles = activeStyle.copy(italic = !activeStyle.italic)
                        val updatedSpans = if (activeBlock.spans.isEmpty()) {
                            listOf(InlineSpan("", nextStyles))
                        } else {
                            activeBlock.spans.map { it.copy(styles = it.styles.copy(italic = nextStyles.italic)) }
                        }
                        updateBlocks(blocks.toMutableList().apply { this[activeIdx] = activeBlock.copy(spans = updatedSpans) })
                    },
                    label = { Icon(Icons.Rounded.FormatItalic, contentDescription = stringResource(R.string.editor_italic)) },
                )
                FilterChip(
                    selected = activeBlock.type == BlockType.BULLET_LIST_ITEM,
                    onClick = {
                        val nextType = if (activeBlock.type == BlockType.BULLET_LIST_ITEM) BlockType.PARAGRAPH else BlockType.BULLET_LIST_ITEM
                        updateBlocks(blocks.toMutableList().apply { this[activeIdx] = activeBlock.copy(type = nextType) })
                    },
                    label = { Icon(Icons.AutoMirrored.Rounded.FormatListBulleted, contentDescription = stringResource(R.string.editor_bullet)) },
                )
                FilterChip(
                    selected = activeBlock.type == BlockType.NUMBERED_LIST_ITEM,
                    onClick = {
                        val nextType = if (activeBlock.type == BlockType.NUMBERED_LIST_ITEM) BlockType.PARAGRAPH else BlockType.NUMBERED_LIST_ITEM
                        updateBlocks(blocks.toMutableList().apply { this[activeIdx] = activeBlock.copy(type = nextType) })
                    },
                    label = { Icon(Icons.Rounded.FormatListNumbered, contentDescription = stringResource(R.string.editor_numbered)) },
                )
                FilterChip(
                    selected = activeBlock.type == BlockType.CHECK_LIST_ITEM,
                    onClick = {
                        val nextType = if (activeBlock.type == BlockType.CHECK_LIST_ITEM) BlockType.PARAGRAPH else BlockType.CHECK_LIST_ITEM
                        updateBlocks(blocks.toMutableList().apply { this[activeIdx] = activeBlock.copy(type = nextType) })
                    },
                    label = { Icon(Icons.Rounded.CheckBox, contentDescription = stringResource(R.string.editor_checklist)) },
                )
                FilterChip(
                    selected = activeBlock.type == BlockType.QUOTE,
                    onClick = {
                        val nextType = if (activeBlock.type == BlockType.QUOTE) BlockType.PARAGRAPH else BlockType.QUOTE
                        updateBlocks(blocks.toMutableList().apply { this[activeIdx] = activeBlock.copy(type = nextType) })
                    },
                    label = { Icon(Icons.Rounded.FormatQuote, contentDescription = stringResource(R.string.editor_quote)) },
                )
                FilterChip(
                    selected = activeBlock.type == BlockType.CODE_BLOCK,
                    onClick = {
                        val nextType = if (activeBlock.type == BlockType.CODE_BLOCK) BlockType.PARAGRAPH else BlockType.CODE_BLOCK
                        updateBlocks(blocks.toMutableList().apply { this[activeIdx] = activeBlock.copy(type = nextType) })
                    },
                    label = { Icon(Icons.Rounded.Code, contentDescription = stringResource(R.string.editor_code)) },
                )
                IconButton(
                    onClick = {
                        val next = blocks.toMutableList()
                        next.add(activeIdx + 1, NoteBlock(type = BlockType.DIVIDER))
                        next.add(activeIdx + 2, NoteBlock(type = BlockType.PARAGRAPH))
                        focusedIndex = activeIdx + 2
                        updateBlocks(next)
                    },
                ) {
                    Icon(Icons.Rounded.HorizontalRule, contentDescription = stringResource(R.string.editor_divider))
                }
                IconButton(
                    onClick = {
                        val next = blocks.toMutableList()
                        next.add(activeIdx + 1, NoteBlock(type = BlockType.PARAGRAPH))
                        focusedIndex = activeIdx + 1
                        updateBlocks(next)
                    },
                ) {
                    Icon(Icons.Rounded.Add, contentDescription = stringResource(R.string.editor_add_block))
                }
            }
        }

        blocks.forEachIndexed { idx, block ->
            if (block.type == BlockType.DIVIDER) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    HorizontalDivider(modifier = Modifier.weight(1f), color = MaterialTheme.colorScheme.outline)
                    if (!document.isCanvas && blocks.size > 1) {
                        IconButton(onClick = { updateBlocks(blocks.toMutableList().apply { removeAt(idx) }) }) {
                            Icon(Icons.Rounded.Delete, contentDescription = stringResource(R.string.editor_remove_block))
                        }
                    }
                }
            } else {
                val baseStyle = blockTextStyle(block)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    when (block.type) {
                        BlockType.BULLET_LIST_ITEM -> Text(
                            text = "• ",
                            style = baseStyle,
                            color = MaterialTheme.colorScheme.primary,
                        )
                        BlockType.NUMBERED_LIST_ITEM -> Text(
                            text = "${idx + 1}. ",
                            style = baseStyle,
                            color = MaterialTheme.colorScheme.primary,
                        )
                        BlockType.CHECK_LIST_ITEM -> Checkbox(
                            checked = block.checked,
                            enabled = !document.isCanvas,
                            onCheckedChange = { checked ->
                                updateBlocks(blocks.toMutableList().apply { this[idx] = block.copy(checked = checked) })
                            },
                        )
                        BlockType.QUOTE -> Text(
                            text = "│ ",
                            style = baseStyle,
                            color = MaterialTheme.colorScheme.primary,
                        )
                        else -> Unit
                    }

                    BasicTextField(
                        value = block.plainText,
                        onValueChange = { text ->
                            if (document.isCanvas) return@BasicTextField
                            focusedIndex = idx
                            val styles = block.spans.firstOrNull()?.styles ?: InlineStyles()
                            val spans = if (text.isEmpty()) emptyList() else listOf(InlineSpan(text, styles))
                            updateBlocks(blocks.toMutableList().apply { this[idx] = block.copy(spans = spans) })
                        },
                        readOnly = document.isCanvas,
                        textStyle = baseStyle.copy(color = MaterialTheme.colorScheme.onSurface),
                        cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
                        modifier = Modifier.weight(1f).padding(vertical = 4.dp),
                    )

                    if (!document.isCanvas && blocks.size > 1 && idx == activeIdx) {
                        IconButton(onClick = { updateBlocks(blocks.toMutableList().apply { removeAt(idx) }) }) {
                            Icon(Icons.Rounded.Delete, contentDescription = stringResource(R.string.editor_remove_block))
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun blockTextStyle(block: NoteBlock): TextStyle {
    val styles = block.spans.firstOrNull()?.styles ?: InlineStyles()
    val base = when (block.type) {
        BlockType.HEADING -> when (block.headingLevel) {
            1 -> MaterialTheme.typography.headlineSmall
            2 -> MaterialTheme.typography.titleLarge
            else -> MaterialTheme.typography.titleMedium
        }
        BlockType.CODE_BLOCK -> MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace)
        BlockType.QUOTE -> MaterialTheme.typography.bodyLarge.copy(fontStyle = FontStyle.Italic)
        else -> MaterialTheme.typography.bodyLarge
    }
    return base.copy(
        fontWeight = if (styles.bold) FontWeight.Bold else base.fontWeight,
        fontStyle = if (styles.italic) FontStyle.Italic else base.fontStyle,
        fontFamily = if (styles.code) FontFamily.Monospace else base.fontFamily,
    )
}

private fun focusedSafe(index: Int, size: Int): Int =
    if (size <= 0) 0 else index.coerceIn(0, size - 1)

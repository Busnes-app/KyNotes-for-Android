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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.onFocusChanged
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
 * cleanly with the KyNotes web client, including nested `block.children` and focus-tracked toolbar
 * formatting.
 */
@Composable
fun BlockNoteEditor(
    document: NoteDocument,
    onDocumentChange: (NoteDocument) -> Unit,
    modifier: Modifier = Modifier,
) {
    val effectiveDoc = if (document.blocks.isEmpty()) {
        document.copy(blocks = listOf(NoteBlock()))
    } else {
        document
    }
    var focusedPath by remember { mutableStateOf(listOf(0)) }
    val activePath = if (effectiveDoc.blockAt(focusedPath) != null) focusedPath else listOf(0)
    val activeBlock = effectiveDoc.blockAt(activePath) ?: effectiveDoc.blocks.first()
    val activeStyle = activeBlock.spans.firstOrNull()?.styles ?: InlineStyles()
    val totalBlocks = effectiveDoc.totalBlockCount()

    fun updateActive(transform: (NoteBlock) -> NoteBlock) {
        if (activeBlock.type == BlockType.UNSUPPORTED) return
        onDocumentChange(effectiveDoc.updateAt(activePath, transform))
    }

    Column(modifier = modifier, verticalArrangement = Arrangement.spacedBy(10.dp)) {
        if (effectiveDoc.isReadOnly) {
            Surface(
                color = MaterialTheme.colorScheme.primaryContainer,
                shape = MaterialTheme.shapes.small,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = stringResource(
                        if (effectiveDoc.isCanvas) R.string.editor_canvas_notice else R.string.editor_legacy_notice,
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                    modifier = Modifier.padding(10.dp),
                )
            }
        } else {
            // Formatting toolbar targeting the focused block (top-level or nested).
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                FilterChip(
                    selected = activeBlock.type == BlockType.HEADING,
                    onClick = {
                        val nextType = if (activeBlock.type == BlockType.HEADING) BlockType.PARAGRAPH else BlockType.HEADING
                        updateActive { it.copy(type = nextType, headingLevel = 2) }
                    },
                    label = { Icon(Icons.Rounded.Title, contentDescription = stringResource(R.string.editor_heading)) },
                )
                FilterChip(
                    selected = activeStyle.bold,
                    onClick = {
                        val nextBold = !activeStyle.bold
                        updateActive { block ->
                            val updatedSpans = if (block.spans.isEmpty()) {
                                listOf(InlineSpan("", activeStyle.copy(bold = nextBold)))
                            } else {
                                block.spans.map { it.copy(styles = it.styles.copy(bold = nextBold)) }
                            }
                            block.copy(spans = updatedSpans)
                        }
                    },
                    label = { Icon(Icons.Rounded.FormatBold, contentDescription = stringResource(R.string.editor_bold)) },
                )
                FilterChip(
                    selected = activeStyle.italic,
                    onClick = {
                        val nextItalic = !activeStyle.italic
                        updateActive { block ->
                            val updatedSpans = if (block.spans.isEmpty()) {
                                listOf(InlineSpan("", activeStyle.copy(italic = nextItalic)))
                            } else {
                                block.spans.map { it.copy(styles = it.styles.copy(italic = nextItalic)) }
                            }
                            block.copy(spans = updatedSpans)
                        }
                    },
                    label = { Icon(Icons.Rounded.FormatItalic, contentDescription = stringResource(R.string.editor_italic)) },
                )
                FilterChip(
                    selected = activeBlock.type == BlockType.BULLET_LIST_ITEM,
                    onClick = {
                        val nextType = if (activeBlock.type == BlockType.BULLET_LIST_ITEM) BlockType.PARAGRAPH else BlockType.BULLET_LIST_ITEM
                        updateActive { it.copy(type = nextType) }
                    },
                    label = { Icon(Icons.AutoMirrored.Rounded.FormatListBulleted, contentDescription = stringResource(R.string.editor_bullet)) },
                )
                FilterChip(
                    selected = activeBlock.type == BlockType.NUMBERED_LIST_ITEM,
                    onClick = {
                        val nextType = if (activeBlock.type == BlockType.NUMBERED_LIST_ITEM) BlockType.PARAGRAPH else BlockType.NUMBERED_LIST_ITEM
                        updateActive { it.copy(type = nextType) }
                    },
                    label = { Icon(Icons.Rounded.FormatListNumbered, contentDescription = stringResource(R.string.editor_numbered)) },
                )
                FilterChip(
                    selected = activeBlock.type == BlockType.CHECK_LIST_ITEM,
                    onClick = {
                        val nextType = if (activeBlock.type == BlockType.CHECK_LIST_ITEM) BlockType.PARAGRAPH else BlockType.CHECK_LIST_ITEM
                        updateActive { it.copy(type = nextType) }
                    },
                    label = { Icon(Icons.Rounded.CheckBox, contentDescription = stringResource(R.string.editor_checklist)) },
                )
                FilterChip(
                    selected = activeBlock.type == BlockType.QUOTE,
                    onClick = {
                        val nextType = if (activeBlock.type == BlockType.QUOTE) BlockType.PARAGRAPH else BlockType.QUOTE
                        updateActive { it.copy(type = nextType) }
                    },
                    label = { Icon(Icons.Rounded.FormatQuote, contentDescription = stringResource(R.string.editor_quote)) },
                )
                FilterChip(
                    selected = activeBlock.type == BlockType.CODE_BLOCK,
                    onClick = {
                        val nextType = if (activeBlock.type == BlockType.CODE_BLOCK) BlockType.PARAGRAPH else BlockType.CODE_BLOCK
                        updateActive { it.copy(type = nextType) }
                    },
                    label = { Icon(Icons.Rounded.Code, contentDescription = stringResource(R.string.editor_code)) },
                )
                IconButton(
                    onClick = {
                        val nextPath = activePath.dropLast(1) + (activePath.last() + 2)
                        focusedPath = nextPath
                        onDocumentChange(
                            effectiveDoc.insertAfter(
                                activePath,
                                listOf(NoteBlock(type = BlockType.DIVIDER), NoteBlock(type = BlockType.PARAGRAPH)),
                            ),
                        )
                    },
                ) {
                    Icon(Icons.Rounded.HorizontalRule, contentDescription = stringResource(R.string.editor_divider))
                }
                IconButton(
                    onClick = {
                        val nextPath = activePath.dropLast(1) + (activePath.last() + 1)
                        focusedPath = nextPath
                        onDocumentChange(effectiveDoc.insertAfter(activePath, listOf(NoteBlock(type = BlockType.PARAGRAPH))))
                    },
                ) {
                    Icon(Icons.Rounded.Add, contentDescription = stringResource(R.string.editor_add_block))
                }
            }
        }

        BlockListTree(
            blocks = effectiveDoc.blocks,
            parentPath = emptyList(),
            depth = 0,
            isReadOnly = effectiveDoc.isReadOnly,
            activePath = activePath,
            canDelete = totalBlocks > 1,
            onFocusPath = { focusedPath = it },
            onUpdateBlock = { path, transform -> onDocumentChange(effectiveDoc.updateAt(path, transform)) },
            onRemoveBlock = { path -> onDocumentChange(effectiveDoc.removeAt(path)) },
        )
    }
}

@Composable
private fun BlockListTree(
    blocks: List<NoteBlock>,
    parentPath: List<Int>,
    depth: Int,
    isReadOnly: Boolean,
    activePath: List<Int>,
    canDelete: Boolean,
    onFocusPath: (List<Int>) -> Unit,
    onUpdateBlock: (List<Int>, (NoteBlock) -> NoteBlock) -> Unit,
    onRemoveBlock: (List<Int>) -> Unit,
) {
    val startIndent = (minOf(depth, 6) * 20).dp
    blocks.forEachIndexed { idx, block ->
        val path = parentPath + idx
        if (block.type == BlockType.DIVIDER) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(start = startIndent, top = 6.dp, bottom = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                HorizontalDivider(modifier = Modifier.weight(1f), color = MaterialTheme.colorScheme.outline)
                if (!isReadOnly && canDelete) {
                    IconButton(onClick = { onRemoveBlock(path) }) {
                        Icon(Icons.Rounded.Delete, contentDescription = stringResource(R.string.editor_remove_block))
                    }
                }
            }
        } else if (block.type == BlockType.UNSUPPORTED) {
            Surface(
                color = MaterialTheme.colorScheme.surfaceVariant,
                shape = MaterialTheme.shapes.small,
                modifier = Modifier.fillMaxWidth().padding(start = startIndent, top = 4.dp, bottom = 4.dp),
            ) {
                Text(
                    text = stringResource(R.string.editor_unsupported_block, block.rawBlockType ?: "rich"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(10.dp),
                )
            }
        } else {
            val baseStyle = blockTextStyle(block)
            Row(
                modifier = Modifier.fillMaxWidth().padding(start = startIndent),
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
                        enabled = !isReadOnly,
                        onCheckedChange = { checked ->
                            onFocusPath(path)
                            onUpdateBlock(path) { it.copy(checked = checked) }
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
                        if (isReadOnly) return@BasicTextField
                        onFocusPath(path)
                        onUpdateBlock(path) { it.applyPlainTextEdit(text) }
                    },
                    readOnly = isReadOnly,
                    textStyle = baseStyle.copy(color = MaterialTheme.colorScheme.onSurface),
                    cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
                    modifier = Modifier
                        .weight(1f)
                        .padding(vertical = 4.dp)
                        .onFocusChanged { state ->
                            if (state.isFocused) onFocusPath(path)
                        },
                )

                if (!isReadOnly && canDelete && path == activePath) {
                    IconButton(onClick = { onRemoveBlock(path) }) {
                        Icon(Icons.Rounded.Delete, contentDescription = stringResource(R.string.editor_remove_block))
                    }
                }
            }
        }

        if (block.children.isNotEmpty()) {
            BlockListTree(
                blocks = block.children,
                parentPath = path,
                depth = depth + 1,
                isReadOnly = isReadOnly,
                activePath = activePath,
                canDelete = canDelete,
                onFocusPath = onFocusPath,
                onUpdateBlock = onUpdateBlock,
                onRemoveBlock = onRemoveBlock,
            )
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

package org.kysecurity.notes.storage

import android.content.ContentResolver
import android.net.Uri
import java.io.InputStream
import java.io.OutputStream
import java.util.Locale

/**
 * Enforces that document-picker results use the `content` URI scheme before accessing them via
 * [ContentResolver], preventing a malicious third-party picker activity from returning a `file://`
 * URI targeting KyNotes' private app storage.
 */
object DocumentUriGuard {
    fun isContentUri(uri: Uri?): Boolean =
        uri?.scheme?.lowercase(Locale.ROOT) == ContentResolver.SCHEME_CONTENT

    fun requireContentUri(uri: Uri): Uri {
        if (!isContentUri(uri)) {
            throw SecurityException("Refusing non-content document URI scheme: ${uri.scheme ?: "none"}")
        }
        return uri
    }

    fun openContentInputStream(resolver: ContentResolver, uri: Uri): InputStream? {
        requireContentUri(uri)
        return resolver.openInputStream(uri)
    }

    fun openContentOutputStream(resolver: ContentResolver, uri: Uri): OutputStream? {
        requireContentUri(uri)
        return resolver.openOutputStream(uri)
    }
}

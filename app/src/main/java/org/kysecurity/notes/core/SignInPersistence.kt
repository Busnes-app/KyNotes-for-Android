package org.kysecurity.notes.core

/**
 * Persists a signed-in account and optional identity consistently so a failure in either store
 * never leaves a saved session without its matching identity (or an orphaned identity without a session).
 */
fun <A, I : AutoCloseable> persistSignIn(
    account: A,
    identity: I?,
    saveIdentity: (I) -> Unit,
    clearIdentity: () -> Unit,
    saveSession: (A) -> Unit,
) {
    var identitySaved = false
    try {
        if (identity != null) {
            saveIdentity(identity)
            identitySaved = true
        } else {
            clearIdentity()
        }
        try {
            saveSession(account)
        } catch (t: Throwable) {
            if (identitySaved) {
                runCatching { clearIdentity() }
            }
            throw t
        }
    } finally {
        identity?.close()
    }
}

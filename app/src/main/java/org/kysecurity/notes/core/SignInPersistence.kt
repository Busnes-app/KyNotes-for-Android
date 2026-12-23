package org.kysecurity.notes.core

/**
 * Persists a signed-in account and optional identity with crash-safe ordering:
 * 1. Invalidate any prior session first so process death between writes can never leave a stale
 *    session paired with a replaced or cleared identity.
 * 2. Write (or clear) the identity before committing the new session.
 * 3. Roll back the identity if writing the new session fails, and always close [identity].
 */
fun <A, I : AutoCloseable> persistSignIn(
    account: A,
    identity: I?,
    clearSession: () -> Unit,
    saveIdentity: (I) -> Unit,
    clearIdentity: () -> Unit,
    saveSession: (A) -> Unit,
) {
    var identitySaved = false
    try {
        clearSession()
        if (identity != null) {
            saveIdentity(identity)
            identitySaved = true
        } else {
            clearIdentity()
        }
        try {
            saveSession(account)
        } catch (t: Throwable) {
            runCatching { clearSession() } // it may be on disk all the same, if only the last step failed
            if (identitySaved) {
                runCatching { clearIdentity() }
            }
            throw t
        }
    } finally {
        identity?.close()
    }
}

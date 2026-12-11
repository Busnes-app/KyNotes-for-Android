package org.kysecurity.notes.keyring

import org.kysecurity.notes.core.SsoConfig
import org.kysecurity.notes.core.keyring.KeyringOriginPolicy
import org.kysecurity.notes.core.keyring.toAdvert

/** A server's mode as this build may use it. [DENIED] is never ordinary: nothing is saved or opened. */
enum class ServerMode { KEYRING, ORDINARY, UNKNOWN, DENIED }

/** Every origin this device has ever seen in keyring mode. It only grows. */
interface KeyringOriginMemory {
    fun isKeyring(origin: String): Boolean
    fun remember(origin: String)
}

/**
 * Decides whether a session's server requires keyring sign-in.
 *
 * - **Monotonic:** a compiled-in hosted origin, or any origin once seen in keyring mode, is keyring
 *   for good; no later answer turns it back into an ordinary server.
 * - **Bound to the session's server:** the settings come fresh (never cached) over the session's
 *   own HTTPS origin and certificate pin.
 * - **Denied:** a staging build never signs in to production, whatever the server answers.
 */
class KeyringClassifier(
    private val fetchSsoConfig: (origin: String, pin: String?) -> SsoConfig,
    private val memory: KeyringOriginMemory,
    private val stagingEnabled: Boolean,
) {
    fun classify(origin: String, pin: String?): ServerMode {
        if (KeyringOriginPolicy.isProductionOriginBlockedInStaging(origin, stagingEnabled)) return ServerMode.DENIED
        if (KeyringOriginPolicy.isPinnedHostedOrigin(origin, stagingEnabled) || memory.isKeyring(origin)) return ServerMode.KEYRING
        val config = runCatching { fetchSsoConfig(origin, pin) }.getOrNull() ?: return ServerMode.UNKNOWN
        if (KeyringOriginPolicy.isProductionOriginBlockedInStaging(config.toAdvert().issuer, stagingEnabled)) return ServerMode.DENIED
        if (!KeyringOriginPolicy.shouldUseKeyring(origin, config, stagingEnabled)) return ServerMode.ORDINARY
        memory.remember(origin)
        return ServerMode.KEYRING
    }
}

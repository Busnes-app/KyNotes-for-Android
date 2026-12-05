package org.kysecurity.notes.storage

import android.content.Context
import org.json.JSONObject
import org.kysecurity.notes.BuildConfig
import org.kysecurity.notes.ui.ThemeMode
import org.kysecurity.notes.ui.ThemeSelection
import org.kysecurity.notes.ui.Themes
import java.io.File
import java.nio.charset.StandardCharsets

enum class AuthMode { SESSION, PAIRED_DEVICE, DEMO }

data class StoredAccount(
    val origin: String,
    val pin: String?,
    val authMode: AuthMode,
    val userId: String,
    val username: String,
    val role: String,
    val sessionCookie: String,
    val csrfToken: String,
    val deviceId: String,
    val deviceSecret: String,
    val deviceFingerprint: String,
    val devicePrivateKeyB64: String,
)

/** Stores the active account credentials sealed under an Android Keystore AES-256-GCM key. */
class SessionStore(context: Context) {
    private val file = File(context.filesDir, "kynotes_session.sealed")
    private val cipher = KeystoreCipher(KEY_ALIAS)

    @Synchronized
    fun load(): StoredAccount? {
        if (!file.exists()) return null
        return try {
            val raw = cipher.open(file.readBytes(), AAD)
            val json = try {
                JSONObject(String(raw, StandardCharsets.UTF_8))
            } finally {
                raw.fill(0)
            }
            StoredAccount(
                origin = json.getString("origin"),
                pin = json.optString("pin", "").ifBlank { null },
                authMode = AuthMode.valueOf(json.getString("authMode")),
                userId = json.optString("userId", ""),
                username = json.optString("username", ""),
                role = json.optString("role", "member"),
                sessionCookie = json.optString("sessionCookie", ""),
                csrfToken = json.optString("csrfToken", ""),
                deviceId = json.optString("deviceId", ""),
                deviceSecret = json.optString("deviceSecret", ""),
                deviceFingerprint = json.optString("deviceFingerprint", ""),
                devicePrivateKeyB64 = json.optString("devicePrivateKeyB64", ""),
            )
        } catch (_: Exception) {
            null
        }
    }

    @Synchronized
    fun save(account: StoredAccount) {
        require(account.authMode != AuthMode.DEMO) { "Demo sessions must never be persisted" }
        val json = JSONObject()
            .put("origin", account.origin)
            .put("pin", account.pin ?: "")
            .put("authMode", account.authMode.name)
            .put("userId", account.userId)
            .put("username", account.username)
            .put("role", account.role)
            .put("sessionCookie", account.sessionCookie)
            .put("csrfToken", account.csrfToken)
            .put("deviceId", account.deviceId)
            .put("deviceSecret", account.deviceSecret)
            .put("deviceFingerprint", account.deviceFingerprint)
            .put("devicePrivateKeyB64", account.devicePrivateKeyB64)
            .toString()
        val plaintext = json.toByteArray(StandardCharsets.UTF_8)
        try {
            val sealed = cipher.seal(plaintext, AAD)
            val tmp = File(file.parentFile, "${file.name}.tmp")
            tmp.writeBytes(sealed)
            if (!tmp.renameTo(file)) {
                file.writeBytes(sealed)
                tmp.delete()
            }
        } finally {
            plaintext.fill(0)
        }
    }

    @Synchronized
    fun clear() {
        if (file.exists()) file.delete()
    }

    companion object {
        private const val KEY_ALIAS = "org.kysecurity.notes.session.v1"
        private val AAD = "org.kysecurity.notes/session/v1".toByteArray(StandardCharsets.UTF_8)
    }
}

/** Non-secret UI preferences (theme choice and foldable navigation rail placement). */
class PreferencesStore(context: Context) {
    private val prefs = context.getSharedPreferences("kynotes_ui_prefs", Context.MODE_PRIVATE)

    fun themeSelection(): ThemeSelection {
        val pairId = prefs.getString(KEY_THEME_PAIR, BuildConfig.DEFAULT_THEME_PAIR)
        val modeId = prefs.getString(KEY_THEME_MODE, ThemeMode.SYSTEM.id)
        val validPair = Themes.pair(pairId, BuildConfig.BRAND_PROFILE).id
        return ThemeSelection(pairId = validPair, mode = Themes.mode(modeId))
    }

    fun setThemeSelection(selection: ThemeSelection) {
        prefs.edit()
            .putString(KEY_THEME_PAIR, selection.pairId)
            .putString(KEY_THEME_MODE, selection.mode.id)
            .apply()
    }

    /** Wide foldable rail sits on the right by default (owner UI contract). */
    fun railOnRight(): Boolean = prefs.getBoolean(KEY_RAIL_RIGHT, true)

    fun setRailOnRight(onRight: Boolean) {
        prefs.edit().putBoolean(KEY_RAIL_RIGHT, onRight).apply()
    }

    companion object {
        private const val KEY_THEME_PAIR = "theme_pair"
        private const val KEY_THEME_MODE = "theme_mode"
        private const val KEY_RAIL_RIGHT = "rail_on_right"
    }
}

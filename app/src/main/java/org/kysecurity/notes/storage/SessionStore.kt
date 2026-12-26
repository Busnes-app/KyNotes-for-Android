package org.kysecurity.notes.storage

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONException
import org.json.JSONObject
import org.kysecurity.notes.BuildConfig
import org.kysecurity.notes.core.WipeTarget
import org.kysecurity.notes.core.deleteDurably
import org.kysecurity.notes.core.deleteWithTemp
import org.kysecurity.notes.core.keyring.KeyringOriginPolicy
import org.kysecurity.notes.core.keyring.lifecycle.PhoneTime
import org.kysecurity.notes.core.writeDurably
import org.kysecurity.notes.keyring.KeyringOriginMemory
import org.kysecurity.notes.ui.ThemeMode
import org.kysecurity.notes.ui.ThemeSelection
import org.kysecurity.notes.ui.Themes
import java.io.File
import java.nio.charset.StandardCharsets
import javax.crypto.AEADBadTagException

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
    val orgId: String = "",
    val hostedKeyring: Boolean = false,
    val keyringUnverifiedBuild: Boolean = false,
    val keyringIssuer: String = "",
    val keyringOrgId: String = "",
    val keyringSubject: String = "",
    val keyringClientId: String = "",
    val keyringState: String = "",
    /** Set once the server's settings showed it is not a keyring server; until then no identity opens. */
    val keyringClassified: Boolean = false,
    /** Hosted session the server refused: locked, nothing deleted, until a newer success or sign-in. */
    val keyringPaused: Boolean = false,
    /** When the server last accepted the hosted session. */
    val keyringVerified: PhoneTime? = null,
)

/** Stores the active account credentials sealed under an Android Keystore AES-256-GCM key. */
class SessionStore internal constructor(
    private val file: File,
    private val sealBytes: (ByteArray, ByteArray) -> ByteArray,
    private val openBytes: (ByteArray, ByteArray) -> ByteArray,
    /** While it exists, the saved session starts paused: see [shut]. In another directory than [file]. */
    private val shutNote: File,
    /** Deletes the key that seals [file] and nothing else. True only if it is gone. */
    private val dropKey: () -> Boolean = { false },
) {
    private constructor(file: File, cipher: KeystoreCipher, shutNote: File) : this(
        file, cipher::seal, cipher::open, shutNote, dropKey = { cipher.deleteKey(); !cipher.hasKey() },
    )

    constructor(context: Context) : this(
        File(context.filesDir, "kynotes_session.sealed"),
        KeystoreCipher(KEY_ALIAS),
        File(context.noBackupFilesDir, "kynotes_session.shut"),
    )

    /** Also true for a session that [load] can't read. */
    val exists: Boolean get() = file.exists()

    /** A session is saved, but it can't be opened now or ever: whose it is stays unknown. */
    @get:Synchronized
    val unreadable: Boolean get() = file.exists() && load() == null

    /** [unreadable], and trying again can't help: its key is gone or the file is damaged. */
    @get:Synchronized
    val lostForGood: Boolean get() = file.exists() && runCatching { open() }.exceptionOrNull().let { it is Exception && isLost(it) }

    // Every session is sealed under one key and label, so a bad tag means it is damaged.
    private fun isLost(e: Exception) = neverOpens(e) || e is AEADBadTagException || e is JSONException

    private fun open(): JSONObject {
        val raw = openBytes(file.readBytes(), AAD)
        return try {
            JSONObject(String(raw, StandardCharsets.UTF_8))
        } finally {
            raw.fill(0)
        }
    }

    @Synchronized
    fun load(): StoredAccount? {
        if (!file.exists()) return null
        return try {
            val json = open()
            val mode = AuthMode.valueOf(json.getString("authMode"))
            if (mode == AuthMode.DEMO) return null
            StoredAccount(
                origin = json.getString("origin"),
                pin = json.optString("pin", "").ifBlank { null },
                authMode = mode,
                userId = json.optString("userId", ""),
                username = json.optString("username", ""),
                role = json.optString("role", "member"),
                sessionCookie = json.optString("sessionCookie", ""),
                csrfToken = json.optString("csrfToken", ""),
                deviceId = json.optString("deviceId", ""),
                deviceSecret = json.optString("deviceSecret", ""),
                deviceFingerprint = json.optString("deviceFingerprint", ""),
                devicePrivateKeyB64 = json.optString("devicePrivateKeyB64", ""),
                orgId = json.optString("orgId", ""),
                hostedKeyring = json.optBoolean("hostedKeyring", false),
                keyringUnverifiedBuild = json.optBoolean("keyringUnverifiedBuild", false),
                keyringIssuer = json.optString("keyringIssuer", ""),
                keyringOrgId = json.optString("keyringOrgId", ""),
                keyringSubject = json.optString("keyringSubject", ""),
                keyringClientId = json.optString("keyringClientId", ""),
                keyringState = json.optString("keyringState", ""),
                keyringClassified = json.optBoolean("keyringClassified", false),
                keyringPaused = json.optBoolean("keyringPaused", false) || shutNote.exists(),
                // A session saved by an older version has only the wall clock, which confirms nothing.
                keyringVerified = if (json.has("keyringVerifiedElapsedMs") && json.has("keyringVerifiedBoot")) {
                    PhoneTime(
                        json.getLong("keyringVerifiedAtMs"), json.getLong("keyringVerifiedElapsedMs"), json.getInt("keyringVerifiedBoot"),
                    )
                } else {
                    null
                },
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
            .put("orgId", account.orgId)
            .put("hostedKeyring", account.hostedKeyring)
            .put("keyringUnverifiedBuild", account.keyringUnverifiedBuild)
            .put("keyringIssuer", account.keyringIssuer)
            .put("keyringOrgId", account.keyringOrgId)
            .put("keyringSubject", account.keyringSubject)
            .put("keyringClientId", account.keyringClientId)
            .put("keyringState", account.keyringState)
            .put("keyringClassified", account.keyringClassified)
            .put("keyringPaused", account.keyringPaused)
            .put("keyringVerifiedAtMs", account.keyringVerified?.wallMs)
            .put("keyringVerifiedElapsedMs", account.keyringVerified?.elapsedMs)
            .put("keyringVerifiedBoot", account.keyringVerified?.boot)
            .toString()
        val plaintext = json.toByteArray(StandardCharsets.UTF_8)
        try {
            writeDurably(file, sealBytes(plaintext, AAD))
            // The session now says itself whether it is paused. A note that stays only asks the server first.
            shutNote.delete()
        } finally {
            plaintext.fill(0)
        }
    }

    /** False if the saved session is still there. */
    @Synchronized
    fun clear(): Boolean = deleteWithTemp(file).also { if (it) shutNote.delete() }

    /**
     * For a refusal that can't be saved: the saved session doesn't know of it. Leaves a note that makes
     * it start paused, until [save] works again. The note needs no Keystore. If the disk doesn't take
     * it, the session's key goes: no one can open the session then, and the next start says so
     * ([unreadable]). The session's file always stays: without it, the next start would know nothing of
     * the account, and data that still has to go would stay unnoticed. Notes, drafts and the identity
     * have keys of their own. False if neither certainly worked.
     */
    @Synchronized
    fun shut(): Boolean = runCatching { writeDurably(shutNote, byteArrayOf()) }.isSuccess ||
        runCatching(dropKey).getOrDefault(false)

    /**
     * Deletes the saved session if it is [target]'s, or if no one can ever open it. False if it is
     * left behind, also while the Keystore can't say whose it is: it may be another account's.
     */
    @Synchronized
    fun clearFor(target: WipeTarget): Boolean {
        if (file.exists()) {
            try {
                val saved = open()
                val mine = saved.optString("origin") == target.origin && saved.optString("userId") == target.userId &&
                    saved.optString("deviceId") == target.deviceId
                if (!mine) return true
            } catch (e: Exception) {
                if (!isLost(e)) return false
            }
        }
        return clear()
    }

    companion object {
        private const val KEY_ALIAS = "org.kysecurity.notes.session.v1"
        private val AAD = "org.kysecurity.notes/session/v1".toByteArray(StandardCharsets.UTF_8)
    }
}

/** Non-secret UI preferences (theme choice, rail placement, D1 keyring toggle, keyring origin memory). */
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

    /** D1 opt-in: require device lock (biometric/credential) when unwrapping cached keyring subkey. */
    fun requireDeviceLockForKeyring(): Boolean = prefs.getBoolean(KEY_KEYRING_REQUIRE_LOCK, false)

    fun setRequireDeviceLockForKeyring(required: Boolean) {
        prefs.edit().putBoolean(KEY_KEYRING_REQUIRE_LOCK, required).apply()
    }

    private val _removedNotice = MutableStateFlow(prefs.getBoolean(KEY_REMOVED_NOTICE, false))
    /** The server removed the account of this phone, and nobody has signed in or read that since. Names no account. */
    val removedNotice: StateFlow<Boolean> = _removedNotice.asStateFlow()

    fun setRemovedNotice(shown: Boolean) {
        if (_removedNotice.value == shown) return
        _removedNotice.value = shown
        prefs.edit().putBoolean(KEY_REMOVED_NOTICE, shown).apply()
    }

    /** Origins seen in keyring mode; only ever added to. */
    val keyringOrigins = object : KeyringOriginMemory {
        override fun isKeyring(origin: String): Boolean {
            val norm = KeyringOriginPolicy.normalizeOrigin(origin)
            return prefs.getStringSet(KEY_KEYRING_ORIGINS, emptySet()).orEmpty()
                .any { KeyringOriginPolicy.normalizeOrigin(it) == norm }
        }

        override fun remember(origin: String) {
            val norm = KeyringOriginPolicy.normalizeOrigin(origin)
            synchronized(this) {
                val now = prefs.getStringSet(KEY_KEYRING_ORIGINS, emptySet()).orEmpty()
                if (norm !in now) prefs.edit().putStringSet(KEY_KEYRING_ORIGINS, now + norm).commit()
            }
        }
    }

    companion object {
        private const val KEY_KEYRING_ORIGINS = "keyring_origins"
        private const val KEY_REMOVED_NOTICE = "removed_notice"
        private const val KEY_THEME_PAIR = "theme_pair"
        private const val KEY_THEME_MODE = "theme_mode"
        private const val KEY_RAIL_RIGHT = "rail_on_right"
        private const val KEY_KEYRING_REQUIRE_LOCK = "keyring_require_device_lock"
    }
}

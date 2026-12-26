package org.kysecurity.notes

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class SourceRulesTest {
    private val sources = File("src/main/java").walkTopDown().filter { it.extension == "kt" }.toList()
    private val manifest = File("src/main/AndroidManifest.xml").readText()

    @Test
    fun productNamesComeFromBrandConfigs() {
        val strings = Regex("""<string name="(\w+)"[^>]*>([^<]*)<""")
            .findAll(File("src/main/res/values/strings.xml").readText())
            .associate { it.groupValues[1] to it.groupValues[2] }
        val hardcodedBrand = strings.filterValues {
            Regex("""\b(KyNotes|Krotri|KyIdentity|Zentri)\b""").containsMatchIn(it) ||
                Regex("""trade name""", RegexOption.IGNORE_CASE).containsMatchIn(it)
        }
        assertEquals(emptyMap<String, String>(), hardcodedBrand)
        val generated = setOf("brand_name", "app_name", "operator_line", "account_brand_name")
        assertTrue("Generated brand strings must not be in strings.xml", strings.keys.none { it in generated })

        val kyJson = JSONObject(File("brand-build.json").readText())
        val kyNotes = kyJson.getJSONObject("products").getJSONObject("kynotes").getJSONObject("native")
        assertEquals("KyNotes", kyNotes.getString("name"))
        assertEquals("KyNotes", kyNotes.getString("launcherLabel"))
        assertEquals("Built on Ky\u00A0Technologies.", kyJson.getJSONObject("strings").getString("operatorLine"))

        val krotriJson = JSONObject(File("brand-build-krotri.json").readText())
        val krotriNotes = krotriJson.getJSONObject("products").getJSONObject("kynotes").getJSONObject("native")
        assertEquals("Krotri Notes", krotriNotes.getString("name"))
        assertEquals("Notes", krotriNotes.getString("launcherLabel"))
        assertEquals(
            "Krotri, built on Ky\u00A0Technologies.",
            krotriJson.getJSONObject("strings").getString("operatorLine"),
        )
        assertEquals("heather-pair", krotriJson.getString("defaultTheme"))
        assertFalse(File("brand-build-krotri.json").readText().contains("trade name", ignoreCase = true))
    }

    @Test
    fun activeFlavorBrandConfigMatchesProfile() {
        if (BuildConfig.BRAND_PROFILE == "krotri") {
            assertEquals("Krotri Notes", BuildConfig.BRAND_NAME)
            assertEquals("Krotri Account", BuildConfig.ACCOUNT_BRAND_NAME)
            assertEquals("heather-pair", BuildConfig.DEFAULT_THEME_PAIR)
            assertEquals(
                "Krotri, built on Ky\u00A0Technologies.",
                BuildConfig.OPERATOR_LINE,
            )
        } else {
            assertEquals("ky", BuildConfig.BRAND_PROFILE)
            assertEquals("KyNotes", BuildConfig.BRAND_NAME)
            assertEquals("KyIdentity", BuildConfig.ACCOUNT_BRAND_NAME)
            assertEquals("busnes-pair", BuildConfig.DEFAULT_THEME_PAIR)
            assertEquals("Built on Ky\u00A0Technologies.", BuildConfig.OPERATOR_LINE)
        }
    }

    /**
     * The app seals container keys only to this device's own identity. Sealing to a colleague would
     * need the pin, key-change and confirmation checks first (NotesSyncEngine.trustNewKey), so it must
     * be added deliberately.
     */
    @Test
    fun envelopesAreSealedOnlyToOwnIdentity() {
        val calls = sources.filter { it.name != "EnvelopeCrypto.kt" }.flatMap { f ->
            Regex("""sealPqEnvelope\((.*?)\n\s*\)""", RegexOption.DOT_MATCHES_ALL).findAll(f.readText()).map { it.groupValues[1] }.toList()
        }
        assertTrue(calls.isNotEmpty())
        for (call in calls) {
            assertTrue(call, Regex("""recipientPublicKey = identity\.publicKey,""").containsMatchIn(call))
        }
    }

    /**
     * An answer that arrives after its account ended must write nothing. So every write to an account's
     * stores sits in the coordinator's guard, with the epoch the work began in and not today's.
     */
    @Test
    fun accountStoresAreWrittenOnlyThroughTheGuard() {
        val callers = sources.filter { "/storage/" !in it.path }
        val writes = callers.flatMap { f ->
            val text = f.readText()
            Regex("""\b(trustStore|noteCache)\.save\(""").findAll(text).map { f.name to enclosingCalls(text, it.range.first) }.toList()
        }
        assertEquals("a new caller belongs here once it is guarded", listOf("AppShell.kt", "AppShell.kt", "AppShell.kt", "AppShell.kt", "ColleagueKeys.kt"), writes.map { it.first }.sorted())
        for ((file, enclosing) in writes) {
            assertTrue("$file: $enclosing", enclosing.any { Regex("""\.writeIfCurrent\((sessionEpoch|epoch)\)$""").containsMatchIn(it) })
        }
        for (name in listOf("AppShell.kt", "ColleagueKeys.kt")) {
            val text = sources.single { it.name == name }.readText()
            val epoch = Regex("""va[lr] (sessionEpoch|epoch) = .*currentEpoch\(\).*""").findAll(text).map { it.value.trim() }.toList()
            assertEquals("$name takes the epoch once, when the account opens: $epoch", 1, epoch.size)
        }
        // Drafts: only through DraftStore, which has its own guard and its own tests.
        val drafts = callers.flatMap { f -> f.readLines().filter { "saveDrafts" in it }.map { f.name to it.trim() } }
        assertEquals(1, drafts.size)
        assertTrue("$drafts", drafts.single().second.startsWith("drafts = DraftStore(workspaceCoordinator, noteCache::saveDrafts)"))
    }

    @Test
    fun leavingTheAppSavesWhatWasTypedLast() {
        val stop = sources.single { it.name == "MainActivity.kt" }.readText().substringAfter("override fun onStop()").substringBefore("super.onStop()")
        assertTrue(stop, "it.drafts.saveNow()" in stop)
    }

    /** What stands before each `{` around [at], from the inside out. */
    /** Only a dialog that knows the cover waits for it (ReturnCover). */
    @Test
    fun everyDialogWaitsForTheCover() {
        val window = Regex("""\b(AlertDialog|Dialog|Popup|DropdownMenu|ModalBottomSheet)\(""")
        assertEquals(listOf("ReturnCover.kt"), sources.filter { window.containsMatchIn(it.readText()) }.map { it.name })
    }

    private fun enclosingCalls(text: String, at: Int): List<String> {
        val found = mutableListOf<String>()
        var depth = 0
        for (i in at downTo 0) when (text[i]) {
            '}' -> depth++
            '{' -> if (depth > 0) depth-- else found += text.substring(text.lastIndexOf('\n', i) + 1, i).trim()
        }
        return found
    }

    @Test
    fun coreHasNoAndroidImports() {
        val core = sources.filter { it.path.contains("/core/") }
        assertTrue(core.isNotEmpty())
        val offenders = core.filter {
            Regex("""^import (android|androidx|com\.google)\.""", RegexOption.MULTILINE)
                .containsMatchIn(it.readText())
        }
        assertEquals(emptyList<File>(), offenders)
    }

    @Test
    fun onlyDeviceTlsConstructsAuthApiAndOnlyAuthApiOpensConnections() {
        val makers = sources.filter { Regex("""\bAuthApi\(""").containsMatchIn(it.readText()) }.map { it.name }.sorted()
        assertEquals(listOf("AuthApi.kt", "DeviceTls.kt"), makers)
        val rawOpeners = sources.filter { it.readText().contains("openConnection(") }.map { it.name }
        assertEquals(emptyList<String>(), rawOpeners)
        val okHttpUsers = sources.filter { it.readText().contains("OkHttpClient") }.map { it.name }
        assertEquals(listOf("AuthApi.kt"), okHttpUsers)
    }

    @Test
    fun noTestCertificateCanShip() {
        val keys = listOf("src/main", "src/krotri", "src/ky", "src/play", "src/github", "src/fdroid")
            .map(::File)
            .filter { it.exists() }
            .flatMap { dir ->
                dir.walkTopDown().filter { it.extension in setOf("pem", "key", "crt", "p12", "jks") }.toList()
            }
        assertEquals(emptyList<File>(), keys)
    }

    @Test
    fun manifestKeepsDataOnTheDevice() {
        for (attr in listOf(
            """android:allowBackup="false"""",
            """android:fullBackupContent="false"""",
            """android:dataExtractionRules="@xml/data_extraction_rules"""",
            """android:networkSecurityConfig="@xml/network_security_config"""",
            """android:usesCleartextTraffic="false"""",
        )) {
            assertTrue("manifest lacks $attr", manifest.contains(attr))
        }
    }

    @Test
    fun onlySystemCasAreTrusted() {
        val config = File("src/main/res/xml/network_security_config.xml").readText()
            .replace(Regex("<!--.*?-->", RegexOption.DOT_MATCHES_ALL), "")
        assertTrue(config.contains("""cleartextTrafficPermitted="false""""))
        assertEquals(
            listOf("system"),
            Regex("""<certificates src="(\w+)"""").findAll(config).map { it.groupValues[1] }.toList(),
        )
        assertTrue("no per-domain overrides", !config.contains("<domain-config"))
    }

    @Test
    fun backupAndTransferExcludeEveryDomain() {
        val rules = File("src/main/res/xml/data_extraction_rules.xml").readText()
        val domains = listOf(
            "root", "database", "sharedpref", "file", "external",
            "device_root", "device_database", "device_sharedpref", "device_file",
        )
        for (section in listOf("cloud-backup", "device-transfer")) {
            val body = Regex("<$section>(.*?)</$section>", RegexOption.DOT_MATCHES_ALL).find(rules)!!.groupValues[1]
            for (d in domains) assertTrue("$section misses $d", body.contains("""<exclude domain="$d" path="." />"""))
            assertTrue("$section must not include anything", !body.contains("<include"))
        }
    }

    @Test
    fun keyringLifecycleIsAppNeutralAndTheOnlyVaultCaller() {
        val allowed = listOf("kotlin.", "kotlinx.coroutines.", "java.", "org.kysecurity.notes.core.keyring.")
        val lifecycle = sources.filter { it.path.contains("core/keyring/lifecycle/") }
        assertTrue(lifecycle.size >= 4)
        val bad = lifecycle.flatMap { f ->
            Regex("""^import ([\w.]+)""", RegexOption.MULTILINE).findAll(f.readText())
                .map { it.groupValues[1] }
                .filter { imp -> allowed.none { imp.startsWith(it) } }
                .map { "${f.name}: $it" }
                .toList()
        }
        assertEquals(emptyList<String>(), bad)

        val builders = sources.filter { it.readText().contains("KeyringSubkeyStore(") }.map { it.name }.sorted()
        assertEquals(listOf("KeyringSubkeyStore.kt", "KyNotesApp.kt"), builders)
        assertTrue(File("src/main/java/org/kysecurity/notes/KyNotesApp.kt").readText().contains("val vault = KeyringSubkeyStore("))
    }

    @Test
    fun minSdkIsPinnedAt31OrHigherAndKeyringAppLinkManifestGuardsHold() {
        val gradle = File("build.gradle.kts").readText()
        val minSdkMatch = Regex("""minSdk\s*=\s*(\d+)""").find(gradle)
        assertTrue("minSdk must be declared in app/build.gradle.kts", minSdkMatch != null)
        assertTrue("minSdk must be >= 31 for DomainVerificationManager", minSdkMatch!!.groupValues[1].toInt() >= 31)

        val cbBlock = Regex(
            """<activity[^>]*android:name="\.KeyringCallbackActivity"[^>]*>.*?</activity>""",
            RegexOption.DOT_MATCHES_ALL,
        ).find(manifest)?.value
        assertTrue("KeyringCallbackActivity must be declared in AndroidManifest.xml", cbBlock != null)
        for (required in listOf(
            """android:exported="true"""",
            """android:launchMode="singleTask"""",
            """android:excludeFromRecents="true"""",
            """android:noHistory="true"""",
            """android:autoVerify="true"""",
            """android:scheme="https"""",
            """android:host="${'$'}{keyringCallbackHost}"""",
            """android:path="/auth/android/callback"""",
        )) {
            assertTrue("KeyringCallbackActivity lacks $required", cbBlock!!.contains(required))
        }
        assertFalse(
            "KeyringCallbackActivity must never accept a custom URL scheme",
            Regex("""android:scheme="(?!https")""").containsMatchIn(cbBlock!!),
        )
        assertFalse(
            "src/staging/AndroidManifest.xml must not exist (use keyringCallbackHost placeholder so staging never inherits prod host)",
            File("src/staging/AndroidManifest.xml").exists(),
        )
        assertTrue(
            "defaultConfig must bind keyringCallbackHost to notes.krotri.app",
            gradle.contains("""manifestPlaceholders["keyringCallbackHost"] = "notes.krotri.app""""),
        )
        assertTrue(
            "staging buildType must bind keyringCallbackHost to notes.staging.krotri.app",
            gradle.contains("""manifestPlaceholders["keyringCallbackHost"] = "notes.staging.krotri.app""""),
        )
    }
}

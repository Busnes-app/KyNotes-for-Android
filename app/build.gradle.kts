import com.android.build.api.artifact.SingleArtifact

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

// Product names, operator line, and default theme from ky-ui's generated brand-build files.
// Krotri ships on Play, GitHub, and our own F-Droid repo; Ky ships only in the main F-Droid repo
// (owner decision, 2026-12-10).
// Refresh from ky-ui:
//   `node <ky-ui>/scripts/brand.mjs <ky-ui>/src/brand.json > app/brand-build.json`
//   `node <ky-ui>/scripts/brand.mjs <ky-ui>/src/brand-krotri.json > app/brand-build-krotri.json`
@Suppress("UNCHECKED_CAST")
fun loadBrand(fileName: String): Map<String, Any> = groovy.json.JsonSlurper().parseText(
    providers.fileContents(layout.projectDirectory.file(fileName)).asText.get(),
) as Map<String, Any>

fun safeBrandText(value: String, label: String): String = value.also {
    require(Regex("""[\p{L}\p{N} .,\-\u00A0]+""").matches(it)) { "$label needs escaping: $it" }
}

fun escapeNbsp(value: String): String = value.replace("\u00A0", "\\u00A0")

@Suppress("UNCHECKED_CAST")
fun brandNative(brand: Map<String, Any>, product: String, key: String): String = safeBrandText(
    ((brand["products"] as Map<String, Map<String, Any>>).getValue(product).getValue("native") as Map<String, String>)
        .getValue(key),
    "$product.$key",
)

@Suppress("UNCHECKED_CAST")
fun brandString(brand: Map<String, Any>, key: String): String = safeBrandText(
    (brand["strings"] as Map<String, String>).getValue(key),
    "strings.$key",
)

fun brandDefaultThemePair(brand: Map<String, Any>, profile: String): String {
    val raw = brand["defaultTheme"] as? String ?: "system"
    return when {
        raw == "system" -> if (profile == "krotri") "heather-pair" else "busnes-pair"
        Regex("""[a-z0-9\-]+""").matches(raw) -> raw
        else -> error("invalid defaultTheme in brand profile $profile: $raw")
    }
}

val kyBrand = loadBrand("brand-build.json")
val krotriBrand = loadBrand("brand-build-krotri.json")

fun com.android.build.api.dsl.ApplicationProductFlavor.applyBrand(profile: String, brand: Map<String, Any>) {
    val productName = brandNative(brand, "kynotes", "name")
    val launcherLabel = brandNative(brand, "kynotes", "launcherLabel")
    val accountName = brandNative(brand, "kyidentity", "name")
    val operatorLine = brandString(brand, "operatorLine")
    val defaultThemePair = brandDefaultThemePair(brand, profile)
    val operatorLineEscaped = escapeNbsp(operatorLine)
    buildConfigField("String", "BRAND_PROFILE", "\"$profile\"")
    buildConfigField("boolean", "DEFAULT_HOSTED", (profile == "krotri").toString())
    buildConfigField("String", "BRAND_NAME", "\"$productName\"")
    buildConfigField("String", "ACCOUNT_BRAND_NAME", "\"$accountName\"")
    buildConfigField("String", "OPERATOR_LINE", "\"$operatorLineEscaped\"")
    buildConfigField("String", "DEFAULT_THEME_PAIR", "\"$defaultThemePair\"")
    // Krotri's legal pages and store-review pairing endpoint; Ky builds have none.
    val krotri = profile == "krotri"
    buildConfigField("String", "REVIEW_PAIR_URL", if (krotri) "\"https://id.demo.krotri.app/review/pair\"" else "\"\"")
    buildConfigField("String", "REVIEW_APP_ORIGIN", if (krotri) "\"https://notes.demo.krotri.app\"" else "\"\"")
    buildConfigField("String", "EULA_URL", if (krotri) "\"https://krotri.com/eula.html\"" else "\"\"")
    buildConfigField("String", "PRIVACY_URL", if (krotri) "\"https://krotri.com/privacy.html\"" else "\"https://busnes.app/privacy.html\"")
    resValue("string", "brand_name", productName)
    // Under the phone icon: launcherLabel (Notes on Krotri, KyNotes on Ky).
    resValue("string", "app_name", launcherLabel)
    resValue("string", "account_brand_name", accountName)
    resValue("string", "operator_line", operatorLineEscaped)
}

// Every exported component is reachable by any app on the device. The merged manifest must
// export exactly these; checkExportedComponents<Variant> fails on anything else.
val allowedExportedComponents = setOf(
    "org.kysecurity.notes.MainActivity", // launcher
    "org.kysecurity.notes.KeyringCallbackActivity", // verified HTTPS App Link callback for keyring handoff
    // Third-party; callers need the platform DUMP permission.
    "androidx.profileinstaller.ProfileInstallReceiver",
)

android {
    namespace = "org.kysecurity.notes"
    compileSdk {
        version = release(36) {
            minorApiLevel = 1
        }
    }

    defaultConfig {
        applicationId = "org.kysecurity.notes"
        minSdk = 31
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // FLAG_SECURE is unconditional unless the debug type below overrides this.
        buildConfigField("boolean", "ALLOW_SCREENSHOTS", "false")
        // Wave 3 hosted keyring origin & issuer pins (staging buildType overrides to staging hosts).
        buildConfigField("boolean", "IS_STAGING", "false")
        // Pairing by QR code, link or review code. The one switch for the screens and the controller; "true"
        // also needs the CAMERA line in AndroidManifest.xml removed. Phones paired already are not affected.
        buildConfigField("boolean", "PAIRING_OFFERED", "false")
        buildConfigField("String", "HOSTED_ORIGIN", "\"https://notes.krotri.app\"")
        buildConfigField("String", "HOSTED_ISSUER", "\"https://id.krotri.app\"")
        manifestPlaceholders["keyringCallbackHost"] = "notes.krotri.app"
    }

    buildFeatures {
        compose = true
        buildConfig = true
        resValues = true // brand_name, app_name and operator_line, per flavor
    }

    // F-Droid rejects the Google-encrypted dependency block in an APK; Play reads it from the bundle.
    dependenciesInfo { includeInApk = false }

    flavorDimensions += listOf("brand", "channel")
    productFlavors {
        create("krotri") {
            dimension = "brand"
            isDefault = true
            applyBrand("krotri", krotriBrand)
            manifestPlaceholders["kyBrand"] = "krotri"
        }
        create("ky") {
            dimension = "brand"
            applyBrand("ky", kyBrand)
            manifestPlaceholders["kyBrand"] = "ky"
        }
        create("play") {
            dimension = "channel"
            isDefault = true
            buildConfigField("boolean", "IS_PLAY_CHANNEL", "true")
            manifestPlaceholders["kyChannel"] = "play"
        }
        create("github") {
            dimension = "channel"
            buildConfigField("boolean", "IS_PLAY_CHANNEL", "false")
            manifestPlaceholders["kyChannel"] = "github"
        }
        create("fdroid") {
            dimension = "channel"
            buildConfigField("boolean", "IS_PLAY_CHANNEL", "false")
            manifestPlaceholders["kyChannel"] = "fdroid"
        }
    }

    signingConfigs {
        create("release") {
            val storePath = System.getenv("KY_RELEASE_STORE_FILE")
            if (!storePath.isNullOrBlank()) {
                storeFile = file(storePath)
                storePassword = System.getenv("KY_RELEASE_STORE_PASSWORD")
                keyAlias = System.getenv("KY_RELEASE_KEY_ALIAS")
                keyPassword = System.getenv("KY_RELEASE_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        debug {
            // Screenshot capture only: ./gradlew :app:assembleKrotriPlayDebug -PallowScreenshots=true
            val allowScreenshots = project.findProperty("allowScreenshots") == "true"
            buildConfigField("boolean", "ALLOW_SCREENSHOTS", allowScreenshots.toString())
        }
        create("staging") {
            initWith(getByName("debug"))
            // Installs next to the released app instead of replacing it.
            applicationIdSuffix = ".github.staging"
            matchingFallbacks += listOf("debug")
            buildConfigField("boolean", "IS_STAGING", "true")
            buildConfigField("String", "HOSTED_ORIGIN", "\"https://notes.staging.krotri.app\"")
            buildConfigField("String", "HOSTED_ISSUER", "\"https://id.staging.krotri.app\"")
            manifestPlaceholders["keyringCallbackHost"] = "notes.staging.krotri.app"
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            if (!System.getenv("KY_RELEASE_STORE_FILE").isNullOrBlank()) {
                signingConfig = signingConfigs.getByName("release")
            }
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    lint {
        abortOnError = true
        // Every fatal check targets production code, manifests, and layouts; skipping test sources
        // avoids redundant lintAnalyze*Test tasks across flavors in CI.
        ignoreTestSources = true
        fatal += listOf(
            "UnknownIssueId",
            "ExportedService",
            "ExportedReceiver",
            "ExportedContentProvider",
            "GrantAllUris",
            "UnsafeIntentLaunch",
            "TrustAllX509TrustManager",
            "InsecureBaseConfiguration",
            "CustomX509TrustManager",
            "BadHostnameVerifier",
            "AllowBackup",
            "WorldReadableFiles",
            "WorldWriteableFiles",
            "HardcodedDebugMode",
            "ContentDescription",
            "HardcodedText",
            "LabelFor",
            "SetTextI18n",
        )
    }

    testOptions {
        unitTests.isIncludeAndroidResources = false
        unitTests.all {
            it.useJUnitPlatform()
            // Jazzer attaches its instrumentation agent at run time.
            it.jvmArgs("-XX:+EnableDynamicAgentLoading")
        }
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.appcompat)
    implementation(libs.androidx.browser)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.material)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.zxing.embedded)
    // PBKDF2/HKDF, X-Wing (ML-KEM-768 + X25519), HybridSig (ML-DSA-65 + Ed25519), and TLS pins.
    implementation(libs.bouncycastle.bcprov)
    implementation(libs.okhttp)

    androidTestImplementation("androidx.test:core:1.7.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    testImplementation(libs.junit)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.jazzer.junit)
    testRuntimeOnly(libs.junit.vintage)
    testRuntimeOnly(libs.junit.launcher)
    testImplementation(libs.org.json)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(libs.bouncycastle.bcpkix)
    // Lint runs from its own classpath, which the root buildscript floors do not reach.
    constraints { libs.bundles.build.tool.floors.get().forEach { add("androidLintTool", it) } }
}

// RealServerTest runs only with a built kynotes-server; a different binary must not reuse results.
tasks.withType<Test>().configureEach {
    inputs.property("kynotesServerBin", providers.environmentVariable("KYNOTES_SERVER_BIN").orElse(""))
}

// Only krotriPlay, krotriGithub, krotriFdroid, and kyFdroid are valid; Ky ships only on F-Droid.
androidComponents.beforeVariants { variantBuilder ->
    val brand = variantBuilder.productFlavors.firstOrNull { it.first == "brand" }?.second
    val channel = variantBuilder.productFlavors.firstOrNull { it.first == "channel" }?.second
    if (brand == "ky" && channel != "fdroid") {
        variantBuilder.enable = false
    }
}

androidComponents.onVariants { variant ->
    val mergedManifest = variant.artifacts.get(SingleArtifact.MERGED_MANIFEST)
    val allowed = allowedExportedComponents
    val variantName = variant.name
    val expectedCallbackHost = if (variant.buildType == "staging") {
        "notes.staging.krotri.app"
    } else {
        "notes.krotri.app"
    }
    // Every build but staging keeps the released name: another one would be a new app to its users.
    val expectedPackage = "org.kysecurity.notes" + if (variant.buildType == "staging") ".github.staging" else ""
    val gate = tasks.register("checkExportedComponents${variantName.replaceFirstChar { it.uppercase() }}") {
        group = "verification"
        description = "Fails if the merged manifest exports a component outside the allowlist or leaks a wrong-environment App Link host."
        inputs.file(mergedManifest).withPropertyName("mergedManifest")
        doLast {
            val ns = "http://schemas.android.com/apk/res/android"
            val root = javax.xml.parsers.DocumentBuilderFactory.newInstance()
                .apply { isNamespaceAware = true }
                .newDocumentBuilder()
                .parse(mergedManifest.get().asFile)
                .documentElement
            val packageName = root.getAttribute("package")
            if (packageName != expectedPackage) {
                throw GradleException("$variantName must be built as $expectedPackage, got $packageName.")
            }
            // Two installed apps can't share an authority, so each has to start with this build's own name.
            val providers = root.getElementsByTagName("provider")
            val foreignAuthorities = (0 until providers.length)
                .flatMap { (providers.item(it) as org.w3c.dom.Element).getAttributeNS(ns, "authorities").split(";") }
                .filterNot { it.startsWith("$expectedPackage.") }
            if (foreignAuthorities.isNotEmpty()) {
                throw GradleException("Provider authorities of $variantName must start with $expectedPackage: $foreignAuthorities.")
            }
            val exported = listOf("activity", "activity-alias", "service", "receiver", "provider")
                .flatMap { tag ->
                    val nodes = root.getElementsByTagName(tag)
                    (0 until nodes.length).map { nodes.item(it) as org.w3c.dom.Element }
                }
                .filter { it.getAttributeNS(ns, "exported") == "true" }
                .map { it.getAttributeNS(ns, "name") }
                .toSortedSet()
            if (exported != allowed) {
                throw GradleException(
                    "Exported components must be exactly allowedExportedComponents in " +
                        "app/build.gradle.kts. Unexpected: ${exported - allowed}. " +
                        "Listed but not exported: ${allowed - exported}.",
                )
            }
            val activities = root.getElementsByTagName("activity")
            val callbackHosts = (0 until activities.length)
                .map { activities.item(it) as org.w3c.dom.Element }
                .filter { it.getAttributeNS(ns, "name") == "org.kysecurity.notes.KeyringCallbackActivity" }
                .flatMap { act ->
                    val dataNodes = act.getElementsByTagName("data")
                    (0 until dataNodes.length)
                        .map { (dataNodes.item(it) as org.w3c.dom.Element).getAttributeNS(ns, "host") }
                        .filter { it.isNotEmpty() }
                }
                .toSortedSet()
            if (callbackHosts != sortedSetOf(expectedCallbackHost)) {
                throw GradleException(
                    "KeyringCallbackActivity App Link hosts for $variantName must be exactly " +
                        "[$expectedCallbackHost], got $callbackHosts.",
                )
            }
        }
    }
    tasks.named("check") { dependsOn(gate) }
}

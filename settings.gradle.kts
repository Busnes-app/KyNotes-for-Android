pluginManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        // Maven Central is read first through Google's mirror: Central rate-limits shared CI
        // runners (HTTP 429), and after one refusal Gradle disables the repository for the whole
        // build. gradle/verification-metadata.xml checks every byte; Central stays as fallback.
        maven("https://maven-central.storage-download.googleapis.com/maven2/") {
            name = "MavenCentralMirror"
        }
        mavenCentral()
        // Exclude Kotlin plugin markers from the plugin portal so they resolve only from Maven
        // Central (or its mirror) above. The plugin portal serves different bytes for
        // org.jetbrains.kotlin.plugin.compose, flipping verification (#17). Filtering the portal
        // (rather than using exclusiveContent on the mirror/Central) keeps the mirror serving all
        // other plugin-classpath dependencies too.
        gradlePluginPortal {
            content {
                excludeGroupByRegex("org\\.jetbrains\\.kotlin.*")
            }
        }
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        maven("https://maven-central.storage-download.googleapis.com/maven2/") { name = "MavenCentralMirror" }
        mavenCentral()
    }
}

rootProject.name = "KyNotes-for-Android"
include(":app")

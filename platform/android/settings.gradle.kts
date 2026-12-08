pluginManagement {
    repositories { google(); mavenCentral(); gradlePluginPortal() }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories { google(); mavenCentral() }
}
require(gradle.gradleVersion == "8.9") { "Use the approved Gradle 8.9 distribution" }
rootProject.name = "AEGISNodeAndroidTrial"
include(":app")

plugins {
    java
    id("org.jetbrains.intellij.platform") version "2.10.5"
}
group = "xyz.zivoralabs.toolip"
version = "3.2.1"
repositories {
    mavenCentral()
    intellijPlatform { defaultRepositories() }
}
dependencies {
    intellijPlatform { intellijIdea("2025.3.3") }
}
java { toolchain { languageVersion.set(JavaLanguageVersion.of(21)) } }
intellijPlatform {
    buildSearchableOptions = false
    pluginConfiguration {
        ideaVersion { sinceBuild = "253"; untilBuild = "253.*" }
    }
}

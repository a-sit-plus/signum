plugins {
    base
}
// Adapted from https://github.com/openwallet-foundation/multipaz
listOf("iphoneos", "iphonesimulator").forEach { sdk ->
    val taskName = "build${sdk.replaceFirstChar { it.titlecase() }}"
    val destination = when (sdk) {
        "iphoneos" -> "generic/platform=iOS"
        "iphonesimulator" -> "generic/platform=iOS Simulator"
        else -> error("Unsupported Apple SDK: $sdk")
    }

    tasks.register<Exec>(taskName) {
        group = "build"
        workingDir = projectDir

        // When Gradle itself runs inside an Xcode build (the showcase app's "Run Script" phase), the environment carries
        // the outer build's settings (SDKROOT, ARCHS, TOOLCHAINS, …). A nested xcodebuild picks them up and crashes
        // ("The Xcode build system has crashed"), so start it with only the basics.
        val keep = setOf("PATH", "HOME", "USER", "LOGNAME", "SHELL", "TMPDIR", "LANG", "LC_ALL", "DEVELOPER_DIR")
        environment = System.getenv().filterKeys { it in keep }

        commandLine(
            "xcodebuild",
            "-project", "AESwift.xcodeproj",
            "-scheme", "AESwift",
            "-sdk", sdk,
            "-destination", destination,
            "-configuration", "Release",
            "SYMROOT=${projectDir}/build"
        )

        inputs.files(
            fileTree("$projectDir/AESwift.xcodeproj") { exclude("**/xcuserdata") },
            fileTree("$projectDir/AESwift")
        )
        outputs.files(
            fileTree("$projectDir/build/Release-${sdk}")
        )
    }
}

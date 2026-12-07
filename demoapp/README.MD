# Supreme Showcase App (JVM, Android, iOS)

<p align="center">

![app.png](app.png)

</p>

This Compose Multiplatform app puts _Supreme_ through its paces on the JVM, Android and iOS. Generate an EC, RSA or
ML-DSA key, protect it with biometrics, attest it, sign with it, verify the signature and run an ECDH key agreement,
all from one screen. The app builds against the Signum sources of this repository through a Gradle composite build, so
it always shows the current state of the code.

Attestation works wherever the platform can vouch for the key. On iOS, that means a Secure Enclave key: P-256 or, from
iOS 26, ML-DSA-65 and ML-DSA-87. The JVM has no secure hardware to vouch for anything, so there the attestation is only
the key's own keystore certificate.

The JVM needs a few lines of its own, because it has no system-wide key store. Everything else is multiplatform code
in a single common [App.kt](composeApp/src/commonMain/kotlin/at/asitplus/cryptotest/App.kt). Look for the activity
passing and the callbacks that biometric authentication usually drags along. There are none.

## Before Running

- Check your system with [KDoctor](https://github.com/Kotlin/kdoctor).
- Install JDK 17.
- Tell Gradle where the Android SDK lives: either through `ANDROID_HOME`, or with a `local.properties` file (`sdk.dir=…`)
  in both `demoapp/` and the Signum root directory, because the composite build evaluates both.

All commands below run in `demoapp/`.

## Android

- To run the app on a device or emulator, open `demoapp/` in Android Studio and start the imported Android run
  configuration.
- To build an APK, run `./gradlew :composeApp:assembleDebug`. You will find it at
  `composeApp/build/outputs/apk/debug/composeApp-debug.apk`.

The app compiles against Android API level 36, so install that platform in the Android SDK.

## iOS

- Open `iosApp/iosApp.xcodeproj` in Xcode and run the standard configuration, on a device or the simulator.
- To build for the simulator from the command line, run
  `xcodebuild -project iosApp/iosApp.xcodeproj -scheme iosApp -configuration Debug -sdk iphonesimulator -destination 'generic/platform=iOS Simulator' ARCHS=arm64 CODE_SIGNING_ALLOWED=NO build`.
  The explicit `ARCHS=arm64` is not optional: the Compose resource sync cannot cope with a multi-architecture build.
- Alternatively, use the [Kotlin Multiplatform IDE plugin](https://plugins.jetbrains.com/plugin/14936-kotlin-multiplatform)
  for IntelliJ IDEA and Android Studio.

**The simulator can neither attest keys nor authenticate you biometrically.** Only Apple could change that, and we are
not holding our breath.

## JVM

Run `./gradlew :composeApp:run` to start the desktop app. Its keys live in an in-memory `JKSProvider`.

## What the Buttons Do

The [user guide](https://a-sit-plus.github.io/signum/app/) walks through every control of the app.

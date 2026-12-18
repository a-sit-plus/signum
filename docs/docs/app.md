---
hide:
  - navigation
---

# CMP Showcase Application

<figure markdown="span">
![App Screenshot](assets/app.png){ width="300" }
</figure>


The showcase app puts _Supreme_ through its paces on the JVM, Android and iOS. Generate an EC, RSA or ML-DSA key,
protect it with biometrics, attest it, sign with it, verify the signature and run an ECDH key agreement, all from one
screen ([source code](https://github.com/a-sit-plus/signum/blob/main/demoapp/)). The app builds against the Signum
sources of this repository through a Gradle composite build, so it always shows the current state of the code.

Attestation works wherever the platform can vouch for the key. On iOS, that means a Secure Enclave key: P-256 or, from
iOS 26, ML-DSA-65 and ML-DSA-87. The JVM has no secure hardware to vouch for anything, so there the attestation is only
the key's own keystore certificate.

!!! bug inline end "Android and hardware key agreement"
    Android has a bug that breaks key agreement with keys that require authentication on every use. The
    [feature matrix](features.md#android-key-agreement) explains how to work around it.

Each platform adds a few lines of its own: its key store and whether it runs ML-DSA. The UI and every crypto call are
multiplatform code in a single common [App.kt](https://github.com/a-sit-plus/signum/blob/main/demoapp/composeApp/src/commonMain/kotlin/at/asitplus/cryptotest/App.kt).
Look for the activity passing and the callbacks that biometric authentication usually drags along. There are none:
it _just works_.

## Building and Running the App

### Before Running

- Check your system with [KDoctor](https://github.com/Kotlin/kdoctor).
- Install JDK 17.
- The demo uses Kotlin 2.4.21 and Android Gradle Plugin 9.5.3.
- Tell Gradle where the Android SDK lives: either through `ANDROID_HOME`, or with a `local.properties` file in both
  `demoapp/` and the Signum root directory, because the composite build evaluates both.

### Android

Everything runs from `demoapp/`, whose settings pull in the parent Signum build:

- To run the app on a device or emulator, open `demoapp/` in Android Studio and start the imported Android run
  configuration.
- To build an APK, run `./gradlew --no-daemon :composeApp:assembleDebug` in `demoapp/`. You will find it at
  `demoapp/composeApp/build/outputs/apk/debug/composeApp-debug.apk`.

The app compiles against Android API level 36, so install that platform in the Android SDK.

### iOS

- Open `demoapp/iosApp/iosApp.xcodeproj` in Xcode and run the standard configuration, on a device or the simulator.
- To build for the simulator from the command line, run `xcodebuild -project iosApp/iosApp.xcodeproj -scheme iosApp -configuration Debug -sdk iphonesimulator -destination 'generic/platform=iOS Simulator' ARCHS=arm64 CODE_SIGNING_ALLOWED=NO build`
  in `demoapp/`. The explicit `ARCHS=arm64` is not optional: the Compose resource sync cannot cope with a
  multi-architecture build.
- Alternatively, use the [Kotlin Multiplatform IDE plugin](https://plugins.jetbrains.com/plugin/14936-kotlin-multiplatform)
  for IntelliJ IDEA and Android Studio.

**The simulator can neither attest keys nor authenticate you biometrically.** Only Apple could change that, and we
are not holding our breath.

### JVM

Run `./gradlew :composeApp:run` in `demoapp/` to start the desktop app. Its keys live in an in-memory `JKSProvider`.

## Functionality
The screenshot below numbers the app's controls. Most of them are about hardware-backed keys in the Android
Keystore and the Secure Enclave, so some do little on the JVM.

!!! abstract winline end "Legend"
    1. Attestation toggle: requests an attestation for the new key. On iOS, this needs a Secure Enclave key (P-256, or ML-DSA from iOS 26) and an Internet connection.
    2. Biometric authentication: how often the key asks for your fingerprint or face.
        * Disabled: never
        * 0s: on every use
        * 10s: again after 10 seconds
        * 20s: again after 20 seconds
        * 60s: again after 60 seconds
    3. The key type to generate. It has no bearing on loading or deleting keys.
    4. _Generate_ a key with the properties chosen above. Fails if a key exists already.
    5. _Load_ the previously generated key. Fails if there is none yet.
    6. _Delete_ the current key. Do this before generating a new one.
    7. The public key of the current key.
    8. The text to sign.
    9. _Sign_ the text from _8_ with the current key.
    10. A random, ephemeral EC key that is not hardware-backed. It is the other party in the key agreement and only appears for EC keys.
    11. _ECDH key agreement_ of the current key's private key with the public key of the ephemeral key from _10_ (EC keys only). This asks for biometrics, if the key requires them, and is subject to the [Android key agreement bug](features.md#android-key-agreement).
    12. The agreed-upon secret, or the error that key agreement ran into (EC keys only).
    13. The detached signature, once you have pressed button&nbsp;9.
    14. _Verify_ the signature from _13_ over the text from _8_.
    15. The attestation of the current key, if it has one.

![App Legend](assets/legend.png){width="400"}

Two buttons are not in the screenshot. Above _15_, once a key has an attestation, _Explore attestation proof_ opens
it in an ASN.1 viewer. Below the screenshot's edge, _Symmetric roundtrip_ encrypts and decrypts random data with
AES-CBC-HMAC, AES-GCM and ChaCha20-Poly1305.


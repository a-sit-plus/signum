# S-plat: finished blocks for `supreme.md` (platform sections) and `indispensable.md` (iOS tab)

How to merge (S-sup for Part A, S-core for Part B): paste everything between a block's `<!-- BEGIN -->` and
`<!-- END -->` markers **verbatim**. Marker lines are not part of the page. Tabs use `=== "…"` (pymdownx.tabbed,
`alternate_style`), tab contents are indented by four spaces, and annotation lists sit directly after their fence,
indented to the tab content. Where a block says "next to the JVM tab", the Android and iOS tabs go into the **same**
tab group as S-sup's JVM tab (same indentation level, no blank-line break in the group beyond one empty line between tabs).
Heading anchors referenced by my blocks: `#key-generation`, `#key-loading`, `#key-deletion`, `#attestation`, `#key-agreement`,
`#signature-creation` (keep the existing headings).

Regions used (all in `supreme/src/androidDeviceTest/kotlin/…/examples/supreme/AndroidKeyStoreExamples.kt`,
`supreme/src/iosTest/kotlin/…/examples/supreme/IosKeychainExamples.kt`,
`indispensable/src/iosTest/kotlin/…/examples/core/IosConversionExamples.kt`):
`supreme-keygen-android`, `supreme-keygen-ios`, `supreme-keyload-android`, `supreme-keyload-ios`,
`supreme-keydelete-android`, `supreme-keydelete-ios`, `supreme-ecdh-platform-android`, `supreme-ecdh-platform-ios`,
`supreme-attestation-android`, `supreme-attestation-ios`, `core-ios-seckey`, `core-ios-signature`.

---

# Part A: `supreme.md`

## A1. supreme.md → Provider initialization → mobile (prose only, no snippet)

Placement: in the *Provider Initialization* section, after S-sup's common and JVM text. Replaces the old
`PlatformSigningProvider` paragraph (lines ~54-61 of the old page).

<!-- BEGIN A1 -->
#### Android and iOS

On Android and iOS, there is nothing to initialize: simply reference the `PlatformSigningProvider` object, and you're good to go!
On Android it is backed by the Android KeyStore, on iOS by the Keychain and, where available, the Secure Enclave.
Both providers share the same key generation DSL, but differ in what the hardware can do, as the following sections show.

The Android provider obtains the current `Activity` on its own whenever it needs to show an authentication prompt.
If you need to control which `FragmentActivity` or `Fragment` hosts the prompt, you can set it explicitly in the
`unlockPrompt` configuration (see [Key Loading](#key-loading)).
<!-- END A1 -->

## A2. supreme.md → Key Generation → Android and iOS tabs

Placement: *Key Generation* section, in the platform tab group next to S-sup's JVM tab (`supreme-keygen-jvm`).
The "Platform Limits" admonition goes directly after the tab group (not inside a tab).

<!-- BEGIN A2 -->
=== "Android"

    On Android, the `hardware { … }` block exposes everything the KeyStore can do: hardware backing, StrongBox,
    attestation and authentication to use a key.
    The following snippet generates a P-256 key that can be used for signing and ECDH, prefers hardware (and StrongBox) and
    requires user authentication:

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/AndroidKeyStoreExamples.kt:supreme-keygen-android"
    ```

    1. Only EC keys support the `keyAgreement` purpose, and it must be set when the key is generated. P-256 is
       supported by Android hardware and by iOS, so it is a safe default if your key may also live on iOS.
    2. `signing` is `true` by default; `keyAgreement` is `false` by default. Both can be combined in a single key.
    3. The `hardware` block configures secure hardware (the TEE or StrongBox on Android). `backing = PREFERRED` uses it if
       present and silently falls back to software otherwise; `REQUIRED` fails if the device cannot provide hardware backing.
    4. `strongBox` is `PREFERRED` by default: StrongBox is used if the device has it and supports the requested
       algorithm, otherwise the key goes into the TEE. `REQUIRED` fails without StrongBox, `DISCOURAGED` never uses it.
    5. The `protection` block makes the key require user authentication. After a successful authentication, the key stays
       usable for `timeout`. Without a timeout, authentication is required on **every** use. If multiple `factors` are
       enabled, any one of them unlocks the key. Biometry covers fingerprint or face unlock, depending on the device and its configuration.

=== "iOS"

    On iOS, the `hardware { … }` block controls Secure Enclave usage and the Keychain item's accessibility.
    The following snippet generates a P-256 key that can be used for signing and ECDH, prefers the Secure Enclave, is
    excluded from backups, and requires user authentication:

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/IosKeychainExamples.kt:supreme-keygen-ios"
    ```

    1. Only EC keys support the `keyAgreement` purpose, and it must be set when the key is generated. The Secure Enclave
       supports P-256 only.
    2. `signing` is `true` by default; `keyAgreement` is `false` by default. Both can be combined in a single key.
    3. The `hardware` block configures the Secure Enclave. `backing = PREFERRED` uses it if present and falls back to a
       software key in the Keychain otherwise; `REQUIRED` fails if the Secure Enclave cannot be used. Without a `hardware`
       block, no Secure Enclave is used. `allowBackup` defaults to `false`.
    4. When the key is accessible: `ALWAYS`, `AFTER_FIRST_UNLOCK` or `WHILE_UNLOCKED`. Here, the key can only be used while the
       device is unlocked.
    5. The `protection` block makes the key require user authentication. After a successful authentication, the key stays
       usable for `timeout`. Without a timeout, authentication is required on **every** use. If multiple `factors` are
       enabled, any one of them unlocks the key. Biometry covers Face ID or Touch ID, depending on the device.

!!! warning "Keys that require authentication need a real device"
    **Keys that require user authentication can only be created on a device with a secure lock screen (Android) or a
    passcode (iOS).**
    The Android emulator image used for our own tests has no lock screen, so the Android KeyStore refuses to generate such a key
    ("Secure lock screen must be enabled"). The iOS simulator cannot create access-control-protected keys at all; the Keychain
    rejects them. The same goes for biometrics: neither emulator nor simulator can authenticate you.
    The snippets above are the real configuration, and we verify in our tests that this configuration is rejected on the emulator and simulator,
    while the same configuration without `protection { }` works.
    Without an authentication requirement, hardware backing falls back to software on both (no StrongBox, no Secure Enclave), as `PREFERRED` promises.

!!! warning
    iOS only supports P-256 keys in hardware!
    Yes, this means hardware-backed RSA keys are altogether unsupported on iOS!
<!-- END A2 -->

## A3. supreme.md → Key Loading and Key Deletion → Android and iOS tabs

Placement: *Key Loading* and *Key Deletion* sections, in the platform tab groups next to the JVM tabs
(`supreme-keyload-jvm`, `supreme-keydelete-jvm`). Two blocks: A3a (loading) and A3b (deleting).

<!-- BEGIN A3a -->
=== "Android"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/AndroidKeyStoreExamples.kt:supreme-keyload-android"
    ```

=== "iOS"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/IosKeychainExamples.kt:supreme-keyload-ios"
    ```

    Keys that were created by older versions of the library under a legacy, bundle-id-tagged Keychain entry are found as well;
    they also block creating a new key under the same alias.

If a key requires user authentication, you can pass an `unlockPrompt { … }` block to `getSignerForKey` to customize the prompt.
The message and the cancel button text apply on both platforms; the subtitle is Android-only.
This configuration is used for every signing operation of the signer as well.
<!-- END A3a -->

<!-- BEGIN A3b -->
=== "Android"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/AndroidKeyStoreExamples.kt:supreme-keydelete-android"
    ```

=== "iOS"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/IosKeychainExamples.kt:supreme-keydelete-ios"
    ```

    This also removes keys stored under the legacy bundle-id-tagged entries.

After deletion, loading the alias throws a `NoSuchElementException`.
<!-- END A3b -->

## A4. supreme.md → Attestation (request and read) → Android and iOS tabs

Placement: *Attestation* section, replacing the old protocol narrative. Verification is **not** covered here (G-3).

<!-- BEGIN A4 -->
Attestation lets a back-end verify that a key was generated on a genuine, properly secured device.
Signum covers **requesting** attestation when a key is generated, and **reading** the evidence from the signer.
Verifying it is a different story, and a big one: it needs trust anchors, revocation checks and policy decisions.
This is what [_Warden Supreme_](https://a-sit-plus.github.io/warden-supreme/) is for. Feed it the attestation you read here.

In both cases, your server chooses an unpredictable challenge, which you pass to the `attestation { … }` block, and the evidence
is available from the signer's `attestation` property afterwards.

=== "Android"

    The Android KeyStore issues key attestation certificates for hardware-backed keys.
    The challenge ends up in the attestation certificate.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/AndroidKeyStoreExamples.kt:supreme-attestation-android"
    ```

    1. The server-provided challenge, chosen unpredictably by your back-end.
    2. The `AndroidKeystoreAttestation` holds the certificate chain, with the certificate of the new key as its leaf.

    On an emulator, the chain is a software chain without a hardware-backed root. Only a real device yields an attestation that a verifier can trust.

=== "iOS"

    Apple does not provide key attestation, but app attestation (App Attest).
    Signum therefore uses App Attest to build a "key attestation" scheme: the Secure Enclave key is bound to the challenge and
    the attestation statement, which the back-end verifies through Apple's infrastructure.
    The guarantees differ from Android's: you are trusting the OS, not the secure hardware itself, and you are trusting that
    our library interfaces with the OS properly.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/IosKeychainExamples.kt:supreme-attestation-ios"
    ```

    1. Attestation requires a Secure Enclave key. With `PREFERRED`, key generation still succeeds on devices that cannot provide one,
       but there is no attestation then. Use `REQUIRED` if your protocol cannot live without it.
    2. The server-provided challenge, chosen unpredictably by your back-end.
    3. `null` if attestation could not be provided: unlike on Android, you must check for it. Signing and everything else works regardless.

    This requires a physical device that supports App Attest and an Internet connection.
    **The iOS simulator cannot attest!** It has neither a Secure Enclave nor App Attest, so the snippet runs there,
    but `attestation` is `null`.

The [feature matrix](features.md) also contains remarks on attestation. Details on the attestation format can be found in the
[API documentation](dokka/indispensable/at.asitplus.signum.indispensable/-attestation/index.html).
<!-- END A4 -->

## A5. supreme.md → Key Agreement → platform ECDH (Android and iOS tabs)

Placement: *Key Agreement* section, after the common ephemeral ECDH example. Keep S-sup's existing `!!! bug inline end`
about the Android hardware key agreement bug before the block.

<!-- BEGIN A5 -->
On Android and iOS, key agreement happens in the platform's key store. The key must have been generated with the
`keyAgreement` purpose (see [Key Generation](#key-generation)), and its private part never leaves the device.
The signer you obtain from the provider is a generic platform signer, so it needs to be cast to its EC variant to access `keyAgreement`.
The result is the plain ECDH shared secret. Deriving keys from it is up to you
(see the HKDF section below).

=== "Android"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/AndroidKeyStoreExamples.kt:supreme-ecdh-platform-android"
    ```

    1. Cast to the EC signer: the provider returns the generic `AndroidKeystoreSigner`.
    2. Pass the peer's public value. The result is the shared secret.

    Hardware-backed key agreement is available starting with Android&nbsp;12.
    **If the key requires authentication on every use (no `timeout`), key agreement fails on Android because of an OS bug!**
    Either avoid authentication on every use for keys that need to perform key agreement, or use a non-zero `timeout`. See the
    [important remarks](features.md#android-key-agreement).

=== "iOS"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/IosKeychainExamples.kt:supreme-ecdh-platform-ios"
    ```

    1. Cast to the EC signer: the provider returns the generic `IosSigner`.
    2. Pass the peer's public value. The result is the shared secret.

    iOS only supports ECDH key agreement with a single public value, and only for EC keys.
<!-- END A5 -->

---

# Part B: `indispensable.md` (S-core)

## B1. indispensable.md → Platform Conversions → iOS tab

Placement: the platform-conversion section, next to S-core's JVM/Android tab. The two included regions go into one tab,
each with its own prose. Replaces the old bullet list (`PublicKey.iosEncoded`, duplicated `secKeyAlgorithm` bullets,
`Signature.iosEncoded`, which is deprecated).

<!-- BEGIN B1 -->
=== "iOS"

    Keys convert between Signum and the Security framework. `toSecKey()` hands you an owned handle to the native key, and
    `toPrivateKey()` / `toPublicKey()` convert native keys back:

    ```kotlin
    --8<-- "at/asitplus/signum/examples/core/IosConversionExamples.kt:core-ios-seckey"
    ```

    1. `toSecKey()` returns an owned handle (a wrapper that takes care of releasing the native key); `.value` is the `SecKeyRef`
       that you pass to the Security framework. The same function exists on `PublicKey`.
    2. The native-to-Signum direction is available on `SecKeyRef?`. Private keys come back as `PrivateKey.WithPublicKey`.

    Signature algorithms know their native identifiers, and signatures convert between Signum's representation and
    the one the Security framework produces and expects:

    ```kotlin
    --8<-- "at/asitplus/signum/examples/core/IosConversionExamples.kt:core-ios-signature"
    ```

    1. The Security framework's algorithm constant. `secKeyAlgorithmPreHashed` is its counterpart for pre-hashed data.
    2. Parses a signature that the Security framework produced into a Signum `Signature`.
    3. Encodes a Signum `Signature` the way the Security framework expects it. This replaces the deprecated `Signature.iosEncoded`.
<!-- END B1 -->

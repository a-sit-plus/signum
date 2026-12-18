![Signum Supreme](assets/supreme-dark-large.png#only-light) ![Signum Supreme](assets/supreme-light-large.png#only-dark)

# **Supreme** KMP Cryptographic Operations

_Supreme_ is _Signum_'s operation provider for the JVM, Android and iOS. It performs the cryptographic operations on
_Indispensable_'s types using each platform's own crypto, and manages private keys on top:

* ECDSA and RSA signatures, and ML-DSA through the [ML-DSA add-on](mldsa.md)
* AES, ChaCha20-Poly1305 and HMAC
* RSA encryption and HPKE (RFC 9180)
* ECDH key agreement
* key derivation with PBKDF2, HKDF and scrypt

One API, on every platform.

On Android and iOS, keys can live in the Android Keystore or the Secure Enclave, come with an attestation, and demand
biometrics or the device lock before use. ECDH works with these hardware-backed keys, too. And biometric
authentication needs no callbacks and no activity passing: `sign` shows the prompt and returns once the user has
authenticated. The [showcase app](app.md) shows it in action.

!!! tip
    **The [full API docs](dokka/supreme/index.html) list everything _Supreme_ has to offer.**

## Using it in your Projects

_Supreme_ is built for [Kotlin Multiplatform](https://kotlinlang.org/docs/multiplatform.html) and targets the JVM,
Android and iOS. Add `at.asitplus.signum:supreme:<supremeVersion>` to your dependencies (the latest release is in the
[overview](overview.md#using-it-in-your-projects)), and you're good to go.

!!! tip "Extensible by design"
    _Signum_ is open for extension: third-party libraries can add digests, MACs, KDFs, signature algorithms, keys and elliptic curves, and extend the platform key stores. These integrate with the rest of _Signum_ much like the built-ins.
    [Extensibility](extensibility.md) explains how, and the [cursory signature scheme](examples.md#bring-your-own-signature-scheme) walks through a complete one.
    Symmetric and asymmetric encryption, HPKE and key agreement other than ECDH do not plug in yet; see [current limitations](extensibility.md#current-limitations).

## Key Design Principles

If you know the JCA, forget `Cipher.getInstance("AES/GCM/NoPadding")`. In _Supreme_, an algorithm is a typed object
that only offers what makes sense for it. AES-GCM has no slot for a separate MAC key, unauthenticated AES-CBC takes no
associated data, and a sealed box only decrypts with a key of the matching kind. Many mistakes the JCA reports at run
time, if at all, don't even compile here.

Signatures work the same way. A signing provider manages private keys and hands out `Signer`s, while a verifier comes
from a `SignatureAlgorithm` and a `PublicKey`. Throwaway keys need no provider at all: creating an ephemeral key is an
operation of its own. Underneath, the platform's native crypto does the actual work.

The configuration DSL follows the same idea. Options that exist on one platform only, such as StrongBox on Android,
only appear in that platform's source set, even though the call reads the same as in common code.

!!! warning "Failures throw, cancellations don't"
    Operations return their result directly and throw on failure. Signing is the exception: it returns a `SignatureResult`, because a user cancelling an unlock prompt is an expected outcome, not an error.
    Key agreement and `trySetupUninterruptedSigning` can show a prompt, too. They have no such result type, so there a cancelled prompt throws `UnlockFailed`.
    [Failures](indispensable.md#failures) lists what decoding and verification throw.

### Semantic Types and Representations

_Supreme_ works on the semantic types of [_Indispensable_](indispensable.md), which
[Semantic Data Classes vs. Representations](indispensable.md#semantic-data-classes-vs-representations) explains.
Its operations produce plain values (byte arrays, `SealedBox`es, `SignatureResult`s), not encoded representations
that remember their source. Only these encodings cross the API boundary:

| Semantic type | Representation or platform type | Notes |
|---|---|---|
| `Digest`, `HMAC` | digest or MAC output as `ByteArray` | |
| `HKDF`, `PBKDF2`, `SCrypt` | derived key as `ByteArray` | |
| `SymmetricEncryptionAlgorithm`, `SymmetricKey` | raw key bytes; `SealedBox` with nonce, ciphertext and tag | the box keeps the algorithm's structure, not an input encoding |
| `AsymmetricEncryptionAlgorithm`, RSA `PublicKey`/`PrivateKey` | encrypted `ByteArray`; JCA keys on the JVM and Android | |
| `Signer`, `SignatureAlgorithm`, `SignatureResult` | `Signature`, or `InvalidSignature` on failure to verify; JCA keys and signatures on the JVM and Android | |
| `KeyAgreementPrivateValue`/`KeyAgreementPublicValue` (ECDH) | shared secret as `ByteArray` | |
| HPKE context | encapsulated key and ciphertext as `ByteArray` | |
| `PrivateKey` | ASN.1/DER (PKCS#8) or PEM at the import/export boundary | the parsed key is distinct from the supplied encoding |

## Provider Initialization

_Supreme_ does two jobs: it performs operations, and it manages private keys.
The operations (digests, MACs, KDFs, signing, verification, encryption and so on) need one registration call at
startup, `Signum.installSupreme()`. Calling it twice does no harm:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/ProviderInitExamples.kt:supreme-init"
```

1. Registers _Supreme_'s digests, MACs, KDFs, signing, verification, encryption and everything else with _Signum_.

Key management happens in a **signing provider**, which creates, loads and deletes keys by alias and hands out signers
for them. On Android and iOS, that's `PlatformSigningProvider`, backed by the platform's own key store and ready to use.
The JVM has no system-wide key store, so there you bring your own `KeyStore` and wrap it in a `JKSProvider`.

### JVM

A `JKSProvider` takes either a `KeyStore` you have already loaded (`withBackingObject { store = keyStore }`) or the path
to a keystore file (`file { … }`). The snippet shows a file-backed provider, which creates the keystore if it is missing
and writes it back after every change, and an in-memory one, whose keys live exactly as long as the provider:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/JksProviderExamples.kt:supreme-init-jks"
```

1. `fileBacked` keeps its keys in a keystore file, created if missing and written back after every change.
2. The `file { … }` block configures that file.
3. `keystorePath` is where the file lives.
4. The password protecting the keystore itself, as opposed to the passwords of individual keys.
5. `inMemory` has no backing keystore: its keys vanish together with the provider.

A pre-loaded `KeyStore` covers even custom `KeyStore` implementations that depend on a specific JCA provider. If you
need more control than that, `customAccessor { accessor = … }` takes your own implementation of `JKSAccessor`.
With `readOnly = true` in the `file { … }` block, the provider never writes to the file, and creating or deleting a key
throws.
Without any options, `JKSProvider()` is in-memory, just like `JKSProvider.Ephemeral()`.

An alias becomes visible only once key creation and signer resolution have succeeded. If creation fails or is cancelled
before that, the alias stays free for another try.

!!! note "JKS keys are software keys"
    The JVM has no counterpart to `PlatformSigningProvider`: your keys live in whatever `KeyStore` you hand to the `JKSProvider`, and they are software keys.
    `PREFERRED` hardware backing quietly falls back to software, while `REQUIRED` makes key creation fail. The `protection` and `attestation` options in a `hardware` block have no effect here: nobody has to authenticate, and the `attestation` of the signer is always the stored certificate, without your challenge.

### Android and iOS

On Android and iOS, there is nothing to set up: reference `PlatformSigningProvider`, and you're good to go.
On Android, the Android Keystore backs it; on iOS, the Keychain and, where available, the Secure Enclave.
Both share the same key generation DSL, but the hardware underneath differs, as the following sections show.

The Android provider finds the current `Activity` on its own whenever it needs to show an authentication prompt. It has
to be a `FragmentActivity`, such as `AppCompatActivity`. The `ComponentActivity` of a fresh Compose project is none.
To choose the `FragmentActivity` or `Fragment` that hosts the prompt yourself, set it in the `unlockPrompt`
configuration (see [Key Loading](#key-loading)).

## Key Management

A signing provider creates, loads and deletes keys.
For a throwaway key, use an [ephemeral signer](#ephemeral-keys-and-ephemeral-signers) instead; to sign with a
`PrivateKey` you already have, see [Private Key Management](#private-key-management).

### Key Generation

Once created, a key's properties are set in stone. The fundamental options work on every target and in common code:
an `ec { … }` or `rsa { … }` block picks the key type and configures curve or modulus size, digests and paddings
(the [ML-DSA add-on](mldsa.md) adds an `mlDsa { … }` block).
EC keys default to P-256 and the curve's native digest. RSA keys default to 3072 bits, SHA-256 and PSS padding. You
can override the RSA public exponent, too, although not every platform respects that.

A key that should do key agreement has to say so up front: set `keyAgreement = true` in the `purposes { … }` block of
`ec { … }` (see [Key Agreement](#key-agreement)). Android enforces purposes in hardware, iOS in software, and the JVM
not at all (yet). Key agreement means ECDH, so only EC keys have that purpose.

Here is key generation on each platform:

=== "JVM"

    The JVM adds no options beyond the common ones and those of the JKS provider.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/JksProviderExamples.kt:supreme-keygen-jvm"
    ```

    1. `provider` is a `JKSProvider` from [Provider Initialization](#jvm). `createSigningKey` generates a key pair under the alias `my-ec-key` and returns a signer for it.
    2. `ec { … }` selects and configures an EC key.
    3. The digests the key may be used with. For EC keys, they are optional and default to the curve's native digest.
       A Java key store keeps no such metadata, so `JKSProvider` records them in the key's self-signed certificate,
       and every signer for the key picks its digest from them. With a single digest, as here, it needs no telling.
       The `paddings` of an RSA key work the same way.
    4. The password protecting the private key inside the keystore. You need it again to load the key (see [Key Loading](#key-loading)).
    5. The validity of the self-signed certificate created along with the key. It defaults to 100 years, which should see you through.
    6. `rsa { … }` selects an RSA key instead: `bits` is the modulus size, `digests` and `paddings` are what the key may be used with.

=== "Android"

    On Android, the `hardware { … }` block exposes everything the Keystore can do: hardware backing, StrongBox,
    attestation and user authentication.
    This snippet generates a P-256 key for signing and ECDH that prefers hardware (and StrongBox) and makes the user
    authenticate. Why P-256, and what to use instead, is in the second annotation:

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/AndroidKeyStoreExamples.kt:supreme-keygen-android"
    ```

    1. `alias` names the key in the Android Keystore. `createSigningKey` generates the key and returns a signer for it.
    2. Only EC keys support the `keyAgreement` purpose, and it must be set at generation time. The curve is P-256,
       because this key prefers StrongBox, and StrongBox supports no other curve. Recent events have
       [cast doubt on the security of P-256](announcement.md#why-you-should-not-wait), so use it only where the
       hardware leaves no choice: the TEE holds P-384 keys, too. For new signing keys, use ML-DSA through the
       [ML-DSA add-on](mldsa.md#hardware-backed-keys) where the device supports it, which on Android takes Android 17
       and KeyMint 5. ML-DSA signs and nothing more, so key agreement stays with EC.
    3. `signing` defaults to `true`, `keyAgreement` to `false`. One key can do both.
    4. The `hardware` block configures secure hardware (the TEE or StrongBox). `PREFERRED` uses it if present and
       quietly falls back to software otherwise; `REQUIRED` fails if the device cannot provide hardware backing.
    5. `strongBox` defaults to `PREFERRED`: StrongBox if the device has it and supports the algorithm, the TEE otherwise.
       `REQUIRED` fails without StrongBox, `DISCOURAGED` never uses it.
    6. `protection` makes the key require user authentication, after which it stays usable for `timeout`. Without a
       timeout, the user authenticates on **every** use. With several `factors`, any one of them unlocks the key.
       Biometry means fingerprint or face unlock, whatever the device offers.

=== "iOS"

    On iOS, the `hardware { … }` block controls the Secure Enclave and the Keychain item's accessibility.
    This snippet generates a P-256 key for signing and ECDH that prefers the Secure Enclave, stays out of backups and
    makes the user authenticate. Why P-256, and what to use instead, is in the second annotation:

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/IosKeychainExamples.kt:supreme-keygen-ios"
    ```

    1. `alias` names the key in the Keychain. `createSigningKey` generates the key and returns a signer for it.
    2. Only EC keys support the `keyAgreement` purpose, and it must be set at generation time. The curve is P-256,
       because this key prefers the Secure Enclave, which officially supports no other curve (P-384 works
       unofficially, see the [feature matrix](features.md#ios-secure-enclave-keys)). Recent events have
       [cast doubt on the security of P-256](announcement.md#why-you-should-not-wait), so use it only where the
       hardware leaves no choice. For new signing keys, use ML-DSA in the Secure Enclave through the
       [ML-DSA add-on](mldsa.md#hardware-backed-keys). It needs iOS 26, which far more devices run than Android 17
       with KeyMint 5, so on iOS, a move to post-quantum keys reaches a much wider audience. ML-DSA signs and nothing
       more, so key agreement stays with EC.
    3. `signing` defaults to `true`, `keyAgreement` to `false`. One key can do both.
    4. The `hardware` block configures the Secure Enclave. `PREFERRED` uses it if present and falls back to a software
       key in the Keychain otherwise; `REQUIRED` fails if the Secure Enclave cannot be used. In a `hardware` block,
       `backing` defaults to `PREFERRED`. Without the block, iOS does not use the Secure Enclave. `isSecureEnclaveBacked()`
       on the resulting `IosSigner` tells you where the key ended up. `allowBackup` defaults to `false`.
    5. When the key is accessible: `ALWAYS`, `AFTER_FIRST_UNLOCK` or `WHILE_UNLOCKED`. Here, only while the device is
       unlocked.
    6. `protection` makes the key require user authentication, after which it stays usable for `timeout`. Without a
       timeout, the user authenticates on **every** use. With several `factors`, any one of them unlocks the key.
       Biometry means Face ID or Touch ID, whatever the device has.

!!! warning "Keys that require authentication need a real device"
    **Keys that require user authentication can only be created on a device with a secure lock screen (Android) or a
    passcode (iOS).**
    A default Android emulator image has no secure lock screen, so the Android Keystore refuses such a key
    ("Secure lock screen must be enabled"). The iOS simulator cannot create access-control-protected keys at all; the
    Keychain rejects them. Biometrics are no different: neither emulator nor simulator can authenticate you.
    So on an emulator or simulator, the configurations above fail, while the same configurations without `protection { }` work.
    Without an authentication requirement, the emulator has no StrongBox and falls back, just as `PREFERRED` promises.
    The iOS simulator emulates a Secure Enclave instead: even `REQUIRED` succeeds, and `isSecureEnclaveBacked()` returns
    `true`. That is handy for tests, but the emulated keys carry the private key in plaintext.

!!! warning "The Secure Enclave knows few algorithms"
    Officially, P-256 for EC keys, plus ML-DSA-65 and ML-DSA-87 on iOS 26 and later through the [ML-DSA add-on](mldsa.md). That's it.
    (P-384 works, too, but [unofficially](features.md#ios-secure-enclave-keys).) Yes, this rules out hardware-backed RSA on iOS entirely.

### Key Loading

`provider.getSignerForKey(alias) { … }` loads a key. Depending on how the key was created, you may need to pass
options, or just want to. The JKS provider takes a `privateKeyPassword` to unlock password-protected keys, and
`ec { }` or `rsa { }` blocks select a digest or padding.

=== "JVM"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/JksProviderExamples.kt:supreme-keyload-jvm"
    ```

    1. Loads the signer for the key stored under the alias `my-ec-key`, or throws a `NoSuchElementException` if there is none.
    2. The password that unlocks the private key. It must match the one the key was created with.

=== "Android"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/AndroidKeyStoreExamples.kt:supreme-keyload-android"
    ```

    1. Loads the signer for the key stored under `alias`, or throws a `NoSuchElementException` if there is none.

=== "iOS"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/IosKeychainExamples.kt:supreme-keyload-ios"
    ```

    1. Loads the signer for the key stored under `alias`, or throws a `NoSuchElementException` if there is none.

    Keys that older versions of the library stored under a legacy, bundle-id-tagged Keychain entry are found as well,
    and they block creating a new key under the same alias.

If a key requires user authentication, an `unlockPrompt { … }` block in `getSignerForKey` customizes the prompt.
Message and cancel button text apply on both platforms; subtitle, description and a few more options exist on Android
only.
The signer uses this configuration for every signature it creates.

On Android, the prompt offers whatever unlocks the key. If that includes the device lock, Android shows no cancel button,
so your cancel text does not appear. To offer less, set `allowedAuthenticators`.

### Key Deletion

`provider.deleteSigningKey(alias)` deletes a key. Deleting an alias that holds no key does nothing, and any other
failure throws.

=== "JVM"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/JksProviderExamples.kt:supreme-keydelete-jvm"
    ```

    1. Deletes the key stored under the alias `my-ec-key`.

=== "Android"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/AndroidKeyStoreExamples.kt:supreme-keydelete-android"
    ```

    1. Deletes the key stored under `alias`.

=== "iOS"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/IosKeychainExamples.kt:supreme-keydelete-ios"
    ```

    1. Deletes the key stored under `alias`.

    This also removes keys stored under the legacy bundle-id-tagged entries.

Once a key is gone, loading its alias throws a `NoSuchElementException`.

## Ephemeral Keys and Ephemeral Signers

Ephemeral keys live in memory only. No provider backs them, but the platform's crypto still does the work, and they
behave the same everywhere. That makes them the right choice for tests, one-off signatures and key agreements that
must not outlive the session.

`Signer.Ephemeral { }` creates one. Its `ec { }` and `rsa { }` blocks look like those of a key in a signing provider, but
they take a single `digest` (and, for RSA, a single `padding`) where a stored key takes a set:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/SignerExamples.kt:supreme-ephemeral"
```

1. `Signer.Ephemeral` creates a signer for a throwaway key pair in memory. Everything the block leaves out falls back to a secure default.
2. `ec { }` selects an elliptic curve key. EC is the default, so an empty `Signer.Ephemeral { }` gives you a P-256 signer with SHA-256.
3. The curve to generate the key on.
4. The signing digest. For EC keys, it defaults to the curve's native digest (SHA-384 for P-384), so this line only spells it out.
5. Other key types are configured the same way.
6. `rsa { }` selects an RSA key instead.
7. The size of the RSA modulus in bits.
8. PSS is the modern RSA signature padding and the default. PKCS#1 v1.5 is there for legacy systems.

!!! info "P-256 is a default for compatibility, not a recommendation"
    Ephemeral and stored EC keys default to P-256, because it is the curve that the secure hardware supports:
    StrongBox supports no other curve, and the Secure Enclave officially supports no other either. With one default
    for both, code keeps its algorithm when its key moves from memory into hardware.

    Where no hardware forces P-256 on you, set `curve = ECCurve.SECP_384_R_1`, as the example above does.

Want the same key with several algorithms? Export it (see [Exporting Private Keys](#exporting-private-keys), and mind
the warning there) and call `signerFor(privateKey)` on each algorithm.

## Private Key Management

`PrivateKey.fromAsn1()` parses private keys from PEM strings or DER bytes. Such keys stay in software: they cannot be
imported into the Android Keystore or the iOS Keychain. Encrypted private keys are not decrypted for you either.

### Creating a Signer from a `PrivateKey`

Given a `PrivateKey.WithPublicKey` and a `SignatureAlgorithm`, `signerFor` creates a signer:

!!! danger "For demonstration purposes only"
    Below, a private key comes out of a PEM string and becomes a signer. That shows the API, not how you should obtain a signer.
    A private key in your process memory is a security smell: it can be copied, logged or leaked.
    Prefer a key-store-backed signer (hardware-backed on Android and iOS, `JKSProvider` on the JVM).
    If all you need is a throwaway key, use an [ephemeral signer](#ephemeral-keys-and-ephemeral-signers).

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/SignerExamples.kt:supreme-privkey-signer"
```

1. `pem` holds a PEM-encoded EC private key (PKCS#8). `PrivateKey.fromAsn1` parses PEM and DER alike. Signers need a key with its public key attached, hence the cast to `PrivateKey.WithPublicKey`.
2. `signerFor` creates a signer for the key using ECDSA with SHA-384. It throws if key and signature algorithm do not fit together.

An EC private key without its public key becomes an `EcdsaPrivateKey.WithPublicKey` once you call
`withCurve(ECCurve.SECP_256_R_1)` (or whichever curve it belongs to) on it.

!!! note
    Signers need a private key with its public key or at least its curve attached. An EC private key parsed from SEC1
    without curve and public key info has neither.

### Exporting Private Keys

Ephemeral signers and signers created from a `PrivateKey` can export their key, typically to encode it as DER or PEM.
So can the signers of a `JKSProvider`, because its keys are software keys. Keys in the Android Keystore and the iOS
Keychain stay where they are.

!!! warning "Exporting private keys is a security smell"
    Exported key material is no longer protected by the platform: whoever holds the bytes holds the key.
    Prefer keys that never leave the secure hardware or key store they were created in, and design your protocols so that they never need to.
    Export only ephemeral keys, and only for a concrete reason.

!!! note
    `exportPrivateKey()` requires an explicit opt-in for `SecretExposure`, so no private key leaves by accident.
    Add `@OptIn(SecretExposure::class)` where you call it.

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/SignerExamples.kt:supreme-privkey-export"
```

1. An ephemeral EC signer. Its key exists in memory only.
2. `exportPrivateKey()` returns the signer's `PrivateKey`, given the `SecretExposure` opt-in.
3. The same key material, now signing with a different algorithm (ECDSA with SHA-512 instead of SHA-384).
4. This example runs as part of _Signum_'s test suite, which is why it asserts (the new signer has the same public key). Production code has no use for this line.

Every signer that can export its key implements `Signer.WithExportableKey`, which is where `exportPrivateKey()` comes from.

## Signature Creation

Whether you created a key or loaded one, you end up with a `Signer`. Hand it the data, and `sign` returns a
`SignatureResult`: either a success carrying the `Signature`, or a failure, for example because the user cancelled the
unlock prompt:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/SignerExamples.kt:supreme-sign"
```

1. `signer` is a signer for some key (an ephemeral one, say) and `message` holds the bytes to sign. `sign` returns a `SignatureResult`.
2. Success: the result carries the `Signature`.
3. Failure, for example because the user cancelled the unlock prompt. The result carries the `problem`, which is thrown here.

On Android and iOS, `sign` also takes a configuration block, for example an `unlockPrompt` with the same options as in
[Key Loading](#key-loading).

`sign` hashes the data with the algorithm's digest. Input that is already hashed is a `SignatureInput` with a digest
as its format (`SignatureInput.unsafeCreate`, behind the `HazardousMaterials` opt-in). Ephemeral and in-memory signers
and Java key stores take it if the digest is the algorithm's own, and every verifier takes it. Keys in the Android
Keystore and the iOS Keychain refuse it with an `IllegalArgumentException`: to sign a digest you computed with such
an EC key, use [raw ECDSA](#raw-ecdsa). RSA keys there have no such way.

### Raw ECDSA

An `EcdsaAlgorithm` without a digest (`digest = null`) signs its input as it is: the input is the digest, and nobody
hashes it. Use it when the hash is computed elsewhere, or when a protocol defines its own. A key that should sign raw
needs `null` among its `digests`, and its signer needs `digest = null`. In a Java key store, name a real digest next to
`null`: the key store keeps a self-signed certificate with every key, and X.509 has no raw ECDSA.

The input may be at most as long as the curve's native digest: 32, 48 or 64 bytes for P-256, P-384 and P-521. The
platforms would cut longer input and ignore the rest, so a signature would also cover any bytes appended to it.
_Supreme_ throws `IllegalArgumentException` instead.

The JVM and Android sign raw with `NONEwithECDSA`, and Android Keystore keys with `DIGEST_NONE`. iOS has no raw ECDSA
algorithm at all. Its pre-hashed algorithms perform only the EC operation, though, on a digest of their own length. So
_Supreme_ pads the input with leading zeros to the native digest length and signs that through the pre-hashed
algorithm. Leading zeros do not change the number that ECDSA computes from its input, so the result is the raw
signature. This works with ephemeral, Keychain and Secure Enclave keys alike.

"Signs raw" is easy to claim and hard to check: a platform that hashed anyway would still verify its own signatures.
So we check every target against Bouncy Castle. Each target verifies Bouncy Castle's raw signatures. Then an ECDSA
verifier in pure Kotlin, itself checked against those signatures, confirms that each target's raw signatures verify
over the input and not over its hash.

## Signature Verification

A verifier comes from `verifierFor(publicKey)`, called on a `SignatureAlgorithm` or on one of the specialized
algorithms (`JwsAlgorithm.Signature`, `CoseAlgorithm.Signature`, …). `EcdsaAlgorithm` and `RsaAlgorithm` have constants for the
common ones, such as `EcdsaAlgorithm.withSHA256` and `RsaAlgorithm.withSHA256andPSSPadding`.

`verify` returns `SignatureVerifier.Success` or throws `InvalidSignature` (`at.asitplus.signum.indispensable.sign.InvalidSignature`).
Here is a signature that checks out, and a tampered message that doesn't:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/SignerExamples.kt:supreme-verify"
```

1. `signer` created `signature` over `message`. A verifier is bound to a signature algorithm and a public key.
2. `verify` returns `SignatureVerifier.Success` if the signature is valid for the message.
3. The same signature must not verify for any other message.
4. A message that differs by a single character…
5. …is rejected, so this line is never reached.
6. A failed verification throws `InvalidSignature`. Landing here means the tampering was caught.

A DSL block passed to a `SignatureAlgorithm`'s `verifierFor` configures the verifier further, for example to pick the JCA provider on the JVM.

That's all there is to it, and it works the same on every platform.
Getting keys and signatures out of their encodings in the first place is covered in
[ASN.1 Engine Addons](indispensable.md#asn1-engine-addons) on the _Indispensable_ page.

## Digest Calculation

`digest()` hashes data with a `Digest`. The function belongs to _Indispensable_, _Supreme_ does the work:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/DigestMacExamples.kt:supreme-digest"
```

1. `digest` is a `ByteArray` holding the 32-byte SHA-256 hash of the UTF-8 bytes of `"abc"`.
2. This example runs as part of _Signum_'s test suite, which is why it asserts. Production code has no use for this line. The expected value is the well-known SHA-256 hash of `abc`.

The [feature matrix](features.md#built-in-algorithms) lists the built-in algorithms.

## HMAC Calculation

`mac()` does the same for HMAC algorithms such as `HMAC.SHA256`. It takes the MAC `key` and the message `msg` to compute a
MAC for:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/DigestMacExamples.kt:supreme-hmac"
```

1. `key` is the MAC key.
2. `message` is the payload to compute a MAC for.
3. `tag` is the HMAC-SHA-256 tag of `message` under `key`, as a `ByteArray`.
4. This example runs as part of _Signum_'s test suite, which is why it asserts. Production code has no use for this line. The expected value is the tag of RFC 4231, test case 2.

The [feature matrix](features.md#built-in-algorithms) lists the built-in algorithms.

## Symmetric Encryption

Symmetric encryption in _Supreme_ is type-safe through and through, yet the API is lean:

* Pick an algorithm such as `SymmetricEncryptionAlgorithm.ChaCha20Poly1305`.
* Call `randomKey()` on it to get a `SymmetricKey`.
* Call `encrypt(data)` on the key to get a `SealedBox`.

Decryption is a single call: `decrypt(key)` on the `SealedBox` gives you the plaintext back.

!!! tip
    The data classes (keys, algorithms, sealed boxes, MACs, etc.) live in _Indispensable_.
    _Supreme_ adds the actual functionality as extensions.

Generics run through everything (algorithms, keys, sealed boxes), so a sealed box holding an authenticated ciphertext
only ever accepts a key that can do AEAD. Runtime checks catch whatever mix-ups the type system cannot.

!!! note
    This section is about building blocks. Higher-level protocols (key wrapping, envelopes, message formats) should come from vetted constructions, not from primitives glued together on the spot.
    [Password-Protected Data at Rest](examples.md#password-protected-data-at-rest-nist-recommendations) puts AES-GCM to work in a complete, standards-based way.

### On Type Safety

The API is as type-safe as we could make it. AES-GCM gives you no way to pass a dedicated MAC key (or function), and
unauthenticated AES-CBC doesn't even accept associated data. Ciphertexts carry the same constraints, so it is hard to
mistake an authenticated cipher for an unauthenticated one by accident.
_Signum_ calls these defining properties of the symmetric encryption data model _characteristics_.

#### Characteristics

Every algorithm has the obvious properties: the underlying cipher (AES and ChaCha branch off
`SymmetricEncryptionAlgorithm` at the root), `name` and `keySize`. Characteristics go further, and they apply to keys
and ciphertexts (`SealedBox`es) as well:

| Characteristic | Indicates | Value | Meaning |
|---|---|---|---|
| `AuthCapability` | whether it is an authenticated cipher, and if so, how | `Unauthenticated` | Non-authenticated encryption algorithm |
| | | `Authenticated` | AEAD algorithm |
| | | `AuthenticatedIntegrated` | The cipher construction is inherently authenticated |
| | | `WithDedicatedMac` | An encrypt-then-MAC cipher construction (e.g. AES-CBC-HMAC) |
| `NonceTrait` | whether a nonce is required | `Without` | No nonce/IV may be fed into the encryption process |
| | | `Required` | A nonce/IV of a cipher-specific length is required. By default, encryption generates one. |

`AuthCapability` also settles how a key is structured. A key for a `WithDedicatedMac` algorithm holds an encryption key
and a dedicated MAC key that computes the authentication tag. Every other key is a single byte array.
`AuthCapability.Integrated` covers those other algorithms, `AuthenticatedIntegrated` and `Unauthenticated` alike.

!!! warning "Never reuse a nonce"
    **Never reuse an IV or nonce under the same key.** Let _Supreme_ generate them for you, which is what it does by default.

Algorithms, keys and sealed boxes only work together if their characteristics match, on top of the runtime checks for
matching algorithms and parameters. There is one catch: you have to know what you are dealing with.
Luckily, there is a very effective remedy: [contracts](https://kotlinlang.org/api/core/kotlin-stdlib/kotlin.contracts/).

#### Contracts

_Supreme_ uses contracts heavily to tell the compiler what it knows. They combine, so you can narrow down an object's
properties step by step:

| Contract | If `true`, smart-casts the object's | If `false`, smart-casts the object's |
|---|---|---|
| `isAuthenticated()` | AuthCapability to `AuthCapability.Authenticated` | AuthCapability to `AuthCapability.Unauthenticated` |
| `hasDedicatedMac()` (`hasDedicatedMacKey()` on keys, `hasMacKey()` on sealed boxes) | AuthCapability to `AuthCapability.WithDedicatedMac` | AuthCapability to `AuthCapability.Integrated` |
| `requiresNonce()` (`hasNonce()` on sealed boxes) | NonceTrait to `NonceTrait.Required` | NonceTrait to `NonceTrait.Without` |
| `isIntegrated()` (only defined for algorithms and keys already known to be `Authenticated`) | AuthCapability to `AuthCapability.AuthenticatedIntegrated`; on keys, to `AuthCapability.Integrated` | AuthCapability to `AuthCapability.WithDedicatedMac` |

### Algorithms

Everything in symmetric encryption starts with a `SymmetricEncryptionAlgorithm`: every operation and every related
data class refers to one. With all [characteristics](#characteristics) in the type, the class reads
`SymmetricEncryptionAlgorithm<out A : AuthCapability, out I : NonceTrait>`.

That leaves quite a few degrees of freedom, and AES-based algorithms use every one of them. These algorithms are
implemented:

* `SymmetricEncryptionAlgorithm.ChaCha20Poly1305`
* `SymmetricEncryptionAlgorithm.AES_{128,192,256}.GCM`
* `SymmetricEncryptionAlgorithm.AES_{128,192,256}.CBC.HMAC.{SHA_256,SHA_384,SHA_512}`
* `SymmetricEncryptionAlgorithm.AES_{128,192,256}.WRAP.RFC3394`
* `SymmetricEncryptionAlgorithm.AES_{128,192,256}.CBC.HMAC.SHA_1`, `CBC.PLAIN` (unauthenticated), `ECB` and
  `ECB_NOPADDING`: insecure, hence behind the `HazardousMaterials` opt-in

### Baseline Usage

Once you have picked an algorithm, encryption takes two lines.
The snippets use AEAD algorithms with associated data (AAD): it is authenticated, but not encrypted, and decryption
fails if it differs.

=== "AES-GCM"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/SymmetricExamples.kt:supreme-sym-gcm"
    ```

    1. AES-256-GCM is an authenticated cipher. `randomKey()` draws a fresh key from the platform's secure random number generator.
    2. `secret` is the plaintext and `context` the associated data, which is authenticated but not encrypted. _Supreme_ generates a fresh nonce for you. The resulting `SealedBox` holds nonce, ciphertext and authentication tag.
    3. Decryption needs the same key and the same associated data. It throws if the key is wrong, if ciphertext or tag were tampered with, or if the associated data differ.
    4. This example runs as part of _Signum_'s test suite, which is why it asserts. Production code has no use for this line.

=== "ChaCha20-Poly1305"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/SymmetricExamples.kt:supreme-sym-chacha"
    ```

    1. ChaCha20-Poly1305 is an authenticated cipher. `randomKey()` draws a fresh key from the platform's secure random number generator.
    2. `secret` is the plaintext and `context` the associated data, which is authenticated but not encrypted. _Supreme_ generates a fresh nonce for you.
    3. Decryption needs the same key and the same associated data.
    4. This example runs as part of _Signum_'s test suite, which is why it asserts. Production code has no use for this line.

=== "AES-CBC-HMAC"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/SymmetricExamples.kt:supreme-sym-cbc-hmac"
    ```

    1. AES-256-CBC with HMAC-SHA-512 is an authenticated encrypt-then-MAC construction. Its key consists of an encryption key and a dedicated MAC key, both generated by `randomKey()`.
    2. `secret` is the plaintext and `context` the associated data, which is authenticated but not encrypted. _Supreme_ generates a fresh IV for you.
    3. Decryption needs the same key and the same associated data.
    4. This example runs as part of _Signum_'s test suite, which is why it asserts. Production code has no use for this line.

Encrypted data is always structured: a `SealedBox` exposes its `nonce`, `encryptedData` and `authTag`.
Keys with a dedicated MAC key expose `encryptionKey` and `macKey`, all others `secretKey`.

Data from elsewhere is just as easy to decrypt. If you know the algorithm, put the sealed box back together from its
parts (or hand the raw parts to `SymmetricKey.decrypt` directly):

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/SymmetricExamples.kt:supreme-sym-sealedbox-reconstruct"
```

1. `algorithm` and `key` are what the data was encrypted with (ChaCha20-Poly1305 here). `nonce`, `ciphertext` and `authTag` arrived from elsewhere, for example as three separate fields, and go back together into a `SealedBox`.
2. Decryption needs the same key and the same associated data (`context`).
3. This example runs as part of _Signum_'s test suite, which is why it asserts. Production code has no use for this line.

### Custom AES-CBC-HMAC

AES-CBC-HMAC goes further, on every _Supreme_ target: you decide which data feeds into the MAC, and the MAC key can
have any length from 128 bits up:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/SymmetricExamples.kt:supreme-sym-custom-cbc-hmac"
```

1. AES-192-CBC with HMAC-SHA-512 serves as the basis.
2. `Custom` takes the authentication tag length (32 bytes here, and never zero) and a lambda that decides what feeds into the MAC. This one is a shorter version of the RFC 7518 construction: associated data, IV, ciphertext and the length of the associated data.
3. The MAC key may be any length from 128 bits up. Shorter keys are rejected, since a 4-byte HMAC key falls to brute force. Without `macKeyLength`, the MAC key is as long as the encryption key.
4. `secret` is the plaintext and `context` the associated data, which is authenticated but not encrypted.
5. Decryption needs the same key and the same associated data.
6. This example runs as part of _Signum_'s test suite, which is why it asserts. Production code has no use for this line.

!!! warning "Custom MAC input is expert territory"
    A badly chosen MAC input (for example one that does not cover the IV, the associated data and their lengths unambiguously) can silently void the construction's security.
    Unless you must interoperate with a specific format, stick to the predefined algorithms.

#### Contracts

Algorithms also come with a contract-powered pair that tells block ciphers from stream ciphers. Purely informational,
but handy now and then:

| Contract | If `true`, smart-casts the algorithm to |
|---|---|
| `isBlockCipher()` | `BlockCipher` |
| `isStreamCipher()` | `StreamCipher` |

`false` tells the compiler nothing: an algorithm of your own may be neither.

### Symmetric Keys

Symmetric keys carry the same characteristics as their algorithms, so a key only ever works with compatible
algorithms.

#### Generating, Importing, and Exporting

`SymmetricEncryptionAlgorithm.randomKey()` generates a key, and it works even without any type information.
Algorithms with a dedicated MAC key also offer `randomKey(macKeyLength)`, which overrides their
`preferredMacKeyLength`.

!!! note inline end
    The key types deliberately give their parameters and properties distinct names, and these functions only show up
    once enough is known about the algorithm's type. Keys have a check of their own, `hasDedicatedMacKey()`.

The raw key bytes are there for export:

* `encryptionKey` and `macKey` for keys with a dedicated MAC key
* `secretKey` for keys that consist of a single key

Importing goes the other way. For algorithms with a single key (and **only** for those), call
`SymmetricEncryptionAlgorithm.keyFrom(secretKey: ByteArray)`. For AEAD algorithms with a dedicated MAC key, call
`keyFrom(encryptionKey: ByteArray, macKey: ByteArray)`.

Reading raw key bytes requires the `SecretExposure` opt-in, for example `@OptIn(SecretExposure::class)` on the calling
function or file:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/SymmetricExamples.kt:supreme-sym-import-export"
```

1. `original` is an AES-256-GCM key. `secretKey` exposes its raw bytes, given the `SecretExposure` opt-in. Handle them with care.
2. `keyFrom` turns raw key bytes back into a key for the given algorithm.
3. This example runs as part of _Signum_'s test suite, which is why it asserts. Production code has no use for this line.

??? warning "Danger zone: choosing your own nonce"
    You can generate a nonce/IV yourself for algorithms that need one, but you rarely should: encryption generates them
    for you. If you insist, call `randomNonce()` on such an algorithm, with an explicit opt-in for `@HazardousMaterials`.
    <br>
    The explicit-nonce API lives in the `at.asitplus.signum.supreme.symmetric.discouraged` package. Calling
    `andPredefinedNonce(nonce: ByteArray)` on a symmetric key before `encrypt(data: ByteArray)` feeds your own nonce/IV
    into the encryption. It is discouraged for a reason: reusing a nonce under the same key destroys the security of
    AES-GCM and ChaCha20-Poly1305. That's also why there is deliberately no example.

### Sealed Boxes and Decryption

A sealed box is more than ciphertext bytes. It carries the nonce or IV for algorithms that need one, and the algorithm
itself, so that characteristics can be matched. Sealed boxes are a little more relaxed than keys, though: they don't
care whether an AEAD algorithm uses a dedicated MAC key. If you do, `hasMacKey()` tells you.

!!! tip inline end
    To decrypt external data that you do not need to pass around as a `SealedBox`,
    use `SymmetricKey.decrypt` rather than `SealedBox.decrypt`.

There are two ways to decrypt. Either create a `SealedBox` through the algorithm's `sealedBox` property (`sealedBox.withNonce(nonce).from(…)`) and
call `.decrypt(key)` on it, or call `SymmetricKey.decrypt()` directly and pass nonce/IV (if any), ciphertext bytes,
auth tag (if any) and associated data (if any).
The first way accepts any combination of characteristics, for convenience. The second only lets you pass a nonce/IV
if the key's algorithm actually has the matching characteristic, and the same holds for auth tag and associated data.

## Asymmetric Encryption

_Supreme_ encrypts with RSA, but does not yet keep RSA encryption keys in hardware-backed key stores. You use ephemeral
RSA keys or import your own.

### Encryption and Decryption API

It works just like signing and verifying. To encrypt data under an RSA public key:

* Pick one of the preconfigured algorithms, such as `AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA256` (see [Algorithms and Paddings](#algorithms-and-paddings)).
* Call `encryptorFor(rsaPublicKey)` on it to get an `Encryptor`.
* Call `encrypt(data)` and receive the encrypted bytes.

Decryption mirrors it:

* Pick the same algorithm, such as `AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA256`.
* Call `decryptorFor(rsaPrivateKey)` on it to get a `Decryptor`.
* Call `decrypt(data)` and recover the plain bytes.

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/AsymmetricEncryptionExamples.kt:supreme-rsa-enc"
```

1. RSA with OAEP padding and SHA-256.
2. `publicKey` is the recipient's RSA public key and `message` holds the (short) bytes to encrypt. `encrypt` returns the encrypted bytes.
3. `privateKey` is the matching RSA private key. `decrypt` recovers the plain bytes.
4. This example runs as part of _Signum_'s test suite, which is why it asserts. Production code has no use for this line.

On the JVM and Android, a configuration block selects a JCA provider, for example
`alg.decryptorFor(key) { provider = "BC" }`. Encryptors take the same block.

`encryptorFor`, `decryptorFor`, `encrypt` and `decrypt` are suspending functions. `encrypt` and `decrypt` return byte arrays, and all four throw on failure.
Textbook RSA (no padding, `RSAPadding.NONE`) and the vulnerable PKCS#1 v1.5 padding are available too, both behind the
`HazardousMaterials` opt-in. Use PKCS#1 v1.5 only to decrypt what legacy systems produced, and textbook RSA only as a
low-level primitive for experiments, never in production.

### Algorithms and Paddings

RSA encryption supports these paddings:

* `RSAPadding.NONE`
* `RSAPadding.PKCS1`
* `RSAPadding.OAEP.SHA1`
* `RSAPadding.OAEP.SHA256`
* `RSAPadding.OAEP.SHA384`
* `RSAPadding.OAEP.SHA512`

Each comes as a preconfigured `AsymmetricEncryptionAlgorithm`:

* `AsymmetricEncryptionAlgorithm.RSA.NoPadding`
* `AsymmetricEncryptionAlgorithm.RSA.Pkcs1Padding`
* `AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA1`
* `AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA256`
* `AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA384`
* `AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA512`

!!! note
    Public-key encryption of messages should come from a vetted construction such as [HPKE](#hpke), not from RSA, KDFs and AEADs glued together on the spot.

## Key Derivation / Key Stretching

_Supreme_ implements three key derivation functions:

* _HKDF_ as per [RFC 5869](https://tools.ietf.org/html/rfc5869)
* _PBKDF2_ as per [RFC 8018](https://datatracker.ietf.org/doc/html/rfc8018)
* _scrypt_ as per [RFC 7914](https://www.rfc-editor.org/rfc/rfc7914)

All three work the same way:

1. Create a `KDF` with the parameters its RFC defines:
    * HKDF comes predefined for the SHA-1 and SHA-2 families as `HKDF.SHA1`..`HKDF.SHA512`. Pass `info` bytes to get a fully instantiated `WithInfo` object:
    `HKDF.SHAXXX(info = ...)`
    * PBKDF2 comes predefined for HMAC with the SHA-1 and SHA-2 families as `PBKDF2.HMAC_SHA1`..`PBKDF2.HMAC_SHA512`. Pass the number of `iterations` to get a `WithIterations` object:
    `PBKDF2.HMAC_SHAXXX(iterations = ...)`
    * scrypt takes its parameters directly:
    `SCrypt(cost, parallelization, blockSize)`.
2. Call `deriveKey(salt, ikm, derivedKeyLength)` to derive a key of `derivedKeyLength` from the input key material `ikm` and the `salt`.

=== "HKDF"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/KdfExamples.kt:supreme-kdf-hkdf"
    ```

    1. HKDF with SHA-256. `context` holds the `info` bytes, which bind the derived key to its application context.
    2. `salt` is a non-secret random value and `inputKeyMaterial` the secret input key material. `deriveKey` derives a key of 42 bytes from them.
    3. This example runs as part of _Signum_'s test suite, which is why it asserts. Production code has no use for this line. The expected value is the output of RFC 5869, test case 1.

=== "PBKDF2"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/KdfExamples.kt:supreme-kdf-pbkdf2"
    ```

    1. PBKDF2 with HMAC-SHA-256 and a single iteration. That's a test parameter, see the warning below.
    2. `ikm` is the password and `derivedKeyLength` the length of the derived key (512 bits).
    3. This example runs as part of _Signum_'s test suite, which is why it asserts. Production code has no use for this line. The expected value is the PBKDF2-HMAC-SHA-256 test vector of RFC 7914, section 11.

=== "scrypt"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/KdfExamples.kt:supreme-kdf-scrypt"
    ```

    1. scrypt with the given cost, parallelization and block size. These are test parameters, see the warning below.
    2. An empty salt and an empty password, deriving a key of 64 bytes.
    3. This example runs as part of _Signum_'s test suite, which is why it asserts. Production code has no use for this line. The expected value is the first scrypt test vector of RFC 7914, section 12.

HKDF also exposes its two halves, `extractStep(salt /*nullable*/, inputKeyMaterial)` and
`expandStep(pseudoRandomKey, info, derivedKeyLength)`.

!!! warning "Test parameters are not production parameters"
    The snippets use deliberately tiny parameters (one PBKDF2 iteration, scrypt with `cost` 16), because they reproduce published test vectors.
    **Do not use them for passwords.** And HKDF is no password hash at all: feed it input that is already high-entropy key material.
    For passwords, the [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) currently recommends 600,000 iterations for PBKDF2-HMAC-SHA256
    and, if Argon2id is not available, scrypt with `cost` 2^17, `blockSize` 8 and `parallelization` 1 (or one of its listed equivalent trade-offs, such as 2^16, 8 and 2).
    NIST SP 800-132 dates from 2010, and its minimum of 1,000 iterations has not aged well; [Password-Protected Data at Rest](examples.md#password-protected-data-at-rest-nist-recommendations) works through an example, sources included.

!!! note
    These are key derivation building blocks. Higher-level protocols should come from vetted constructions, not from KDFs, key agreement and AEADs glued together on the spot.

## HPKE

_Supreme_ implements Hybrid Public Key Encryption as per [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html).
A suite combines a KEM, a KDF and an AEAD, chosen from these:

* KEMs: `DHKEM_P256_HKDF_SHA256`, `DHKEM_P384_HKDF_SHA384`, `DHKEM_P521_HKDF_SHA512`
* KDFs: `HKDF_SHA256`, `HKDF_SHA384`, `HKDF_SHA512`
* AEADs: `AES_128_GCM`, `AES_256_GCM`, `CHACHA20POLY1305`, and `EXPORT_ONLY` for contexts that only export secrets

The X25519 and X448 KEMs are declared, but not supported: they throw `UnsupportedCryptoException`.
In base mode, the sender seals a message to the recipient's public key, and the recipient opens it with the
encapsulated key:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/HpkeExamples.kt:supreme-hpke-base"
```

1. An HPKE suite made up of a KEM (DHKEM with P-384 and HKDF-SHA-384), a KDF (HKDF-SHA-384) and an AEAD (AES-256-GCM).
2. The recipient generates a key pair: `recipient.pk` is the public key, which gets published, and `recipient.sk` the private key.
3. The sender sets up a context for the recipient's public key. That yields the encapsulated key, which travels along with the ciphertext, and the sender's context. `info` holds application-specific context bytes, which both sides must use.
4. `Seal` encrypts `message`. The associated data `aad` is authenticated, but not encrypted.
5. The recipient sets up the matching context from the encapsulated key, their private key and the same `info`.
6. `Open` decrypts the ciphertext, given the same associated data that was used for sealing.
7. This example runs as part of _Signum_'s test suite, which is why it asserts. Production code has no use for this line.

Besides base mode, the authenticated (`SetupAuthS`/`SetupAuthR`), pre-shared key (`SetupPSKS`/`SetupPSKR`) and
authenticated pre-shared key modes (`SetupAuthPSKS`/`SetupAuthPSKR`) are available, along with one-shot variants.
RFC 9180 and the [API documentation](dokka/supreme/index.html) have the details. A PSK must be at least 32 bytes long.

What _Supreme_ produces is strict: public keys and encapsulated keys are always the uncompressed points of `Npk` bytes
that RFC 9180 Section 7.1.1 prescribes. What it accepts is not: `DeserializePublicKey` and the receiving side also take
compressed points. That costs nothing, because decapsulation binds the shared secret to the encapsulated key as
received (it is part of the `kem_context`, RFC 9180 Section 4.1), so a re-encoded one only derives a different secret,
and the message fails to open.

!!! warning "An HPKE context is not thread-safe"
    A context counts its messages, and the count picks the nonce. Two `Seal` calls running at once on one context can
    reuse a nonce, which breaks AES-GCM and ChaCha20-Poly1305, and two `Open` calls can make messages fail to open.
    **Use a context from one coroutine at a time.** The same goes for every stateful object in _Signum_, unless its documentation says otherwise.

!!! note
    HPKE is the vetted construction for public-key encryption of messages. Prefer it over assembling key agreement, a KDF and an AEAD yourself.

## Hash-to-Curve

_Supreme_ also implements [RFC 9380](https://www.rfc-editor.org/rfc/rfc9380.html) (hashing to elliptic curves and
scalars) in the `RFC9380` object. It is a building block for protocols that need it, so we spare you a snippet; the
[API documentation](dokka/supreme/index.html) has the details.

## Attestation

Attestation lets a back-end check that a key was generated on a genuine, properly secured device.
_Signum_ handles **requesting** attestation when a key is generated, and **reading** the evidence from the signer.
Verifying it is a different story, and a long one: trust anchors, revocation checks, policy decisions.
That's what [_Warden Supreme_](https://a-sit-plus.github.io/warden-supreme/) is for. Feed it the attestation you read here.

On both platforms, your server picks an unpredictable challenge, you pass it to the `attestation { … }` block, and the
evidence shows up in the signer's `attestation` property.

=== "Android"

    The Android Keystore issues key attestation certificates for hardware-backed keys, with your challenge baked into
    the attestation certificate.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/AndroidKeyStoreExamples.kt:supreme-attestation-android"
    ```

    1. The `attestation { … }` block requests key attestation for the new key.
    2. The challenge, chosen unpredictably by your back-end.
    3. The `AndroidKeystoreAttestation` holds the certificate chain, with the new key's certificate as its leaf.

    On an emulator, the chain is a software chain without a hardware-backed root. Only a real device produces an
    attestation that a verifier can trust.

=== "iOS"

    Apple offers no key attestation, only app attestation (App Attest). So we built key attestation on top of it:
    _Supreme_ creates the Secure Enclave key, then binds its public key and your server's challenge into an App Attest
    statement. Your back-end verifies that statement through Apple's infrastructure as usual, and the key comes along
    attested. Apple never intended App Attest to be used this way; cryptographically, it is perfectly sound.

    The guarantees differ from Android's. On Android, the secure hardware itself vouches for the key. On iOS, you trust
    the operating system, and you trust us to talk to it correctly.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/IosKeychainExamples.kt:supreme-attestation-ios"
    ```

    1. Attestation requires a Secure Enclave key. With `PREFERRED`, key generation still succeeds on devices that
       cannot provide one, just without attestation. Use `REQUIRED` if your protocol cannot live without it.
    2. The `attestation { … }` block requests key attestation for the new key.
    3. The challenge, chosen unpredictably by your back-end.
    4. `null` if the device does not support App Attest, or if the key did not end up in the Secure Enclave. Unlike on Android, you must check for it. Signing and everything else works regardless.

    This takes a physical device that supports App Attest, and an Internet connection. If the device supports it but
    Apple's servers are out of reach, creating the key throws.
    **The iOS simulator cannot attest.** It emulates a Secure Enclave but has no App Attest, so the snippet runs there,
    but `attestation` is `null`.

The [feature matrix](features.md#operations) has more remarks on attestation, and the
[API documentation](dokka/indispensable/at.asitplus.signum.indispensable/-attestation/index.html) describes the
attestation formats.

## Key Agreement

!!! bug inline end
    Android has a bug in hardware key agreement. Read the [important remarks](features.md#android-key-agreement) before you rely on it.

Key agreement takes one private and _n_ public values. How these get distributed is up to you: _Signum_ does not model
key exchange. Since iOS only does ECDH, _Supreme_ supports ECDH key agreement with a single public value.
The private value usually belongs to a key generated locally, ideally in hardware (see [Key Generation](#key-generation)),
but you can also import an EC private key.

On iOS and on Android&nbsp;12 and later, key agreement works with keys from the platform's key store, runs in
hardware for hardware-backed keys, and can require biometric authentication.
The prompt text is configured just as [for signing](#signature-creation).

!!! warning "Old keys cannot do key agreement"
    Keys generated with Supreme&nbsp;0.6.4 or earlier lack the key agreement purpose and cannot be used for key agreement.
    Regenerate them with `keyAgreement = true` in the `purposes { … }` block (see [Key Generation](#key-generation)).

!!! tip inline end
    `KeyAgreementPrivateValue.ECDH.Companion.Ephemeral()` generates an ephemeral private value for ECDH.
    Every `KeyAgreementPrivateValue` carries its public value, which comes in handy for testing.

With a private and a public value at hand, call `theOneValue.keyAgreement(theOtherValue)`.
`KeyAgreementPublicValue` and `KeyAgreementPrivateValue` both have the `keyAgreement()` extension, so it does not matter
which side you call it on. The result is the shared secret as a `ByteArray`:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/KeyAgreementExamples.kt:supreme-ecdh-ephemeral"
```

1. Alice and Bob each generate an ephemeral EC private value on P-384. Every private value comes with its public value attached.
2. Alice combines her private value with Bob's public value…
3. …and Bob combines his private value with Alice's public value.
4. This example runs as part of _Signum_'s test suite, which is why it asserts. Production code has no use for this line.

On Android and iOS, key agreement happens inside the platform's key store, and the private part never leaves the
device. The key needs the `keyAgreement` purpose (see [Key Generation](#key-generation)).
The provider hands you a generic platform signer, so cast it to its EC variant to reach `keyAgreement`.
What comes out is the plain ECDH shared secret; deriving keys from it is up to you
(see [Key Derivation](#key-derivation-key-stretching)).

=== "Android"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/AndroidKeyStoreExamples.kt:supreme-ecdh-platform-android"
    ```

    1. Cast to the EC signer: the provider returns the generic `AndroidKeystoreSigner`.
    2. Pass the peer's public value and receive the shared secret.

    **If the key requires authentication on every use (no `timeout`), key agreement fails on Android, courtesy of an OS bug.**
    Either skip per-use authentication for keys that do key agreement, or set a `timeout` of at least one second, as
    the [important remarks](features.md#android-key-agreement) explain.

=== "iOS"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/IosKeychainExamples.kt:supreme-ecdh-platform-ios"
    ```

    1. Cast to the EC signer: the provider returns the generic `IosSigner`.
    2. Pass the peer's public value and receive the shared secret.

    iOS supports ECDH key agreement only: EC keys, a single public value.

!!! note
    The shared secret is not a key. Whatever you build on it should be a vetted construction such as [HPKE](#hpke), not key agreement, KDFs and AEADs glued together on the spot.

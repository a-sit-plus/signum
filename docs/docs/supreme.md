![Signum Supreme](assets/supreme-dark-large.png#only-light) ![Signum Supreme](assets/supreme-light-large.png#only-dark)

[![Maven Central](https://img.shields.io/maven-central/v/at.asitplus.signum/supreme?label=maven-central)](https://mvnrepository.com/artifact/at.asitplus.signum/supreme)

# **Supreme** KMP Crypto Provider

This [Kotlin Multiplatform](https://kotlinlang.org/docs/multiplatform.html) library provides platform-independent data
types and functionality related to crypto and PKI applications:

* Multiplatform ECDSA and RSA Signer and Verifier &rarr; Check out the included [CMP demo App](https://github.com/a-sit-plus/signum/tree/main/demoapp) to see it in
  action
* Multiplatform AES and ChaCha20-Poly1305
* Multiplatform HMAC
* Multiplatform RSA Encryption
* Multiplatform HPKE (RFC 9180)
* Multiplatform KDFs
    * PBKDF2
    * HKDF
    * scrypt
* Biometric Authentication on Android and iOS without Callbacks or Activity Passing** (✨Magic!✨)
* Support Attestation on Android and iOS
* Multiplatform, hardware-backed ECDH key agreement

!!! tip
    **Do check out the full API docs [here](dokka/supreme/index.html)**!

## Using it in your Projects

This library was built for [Kotlin Multiplatform](https://kotlinlang.org/docs/multiplatform.html). Currently, it targets
the JVM, Android, and iOS.

Simply declare the desired dependency to get going: `at.asitplus.signum:supreme:1.0.0`.

!!! tip "Extensible by design"
    Signum is open for extension: third-party libraries can add digests, MACs, KDFs, signature algorithms, keys, elliptic curves and platform key stores that integrate with the rest of Signum just like the built-ins do.
    See [Extensibility](extensibility.md) for how this works, and the [cursory signature scheme](examples.md#bring-your-own-signature-scheme) for a complete walkthrough.
    Symmetric and asymmetric encryption, HPKE, and key-agreement schemes other than ECDH cannot yet be extended by custom providers; see [current limitations](extensibility.md#current-limitations).

## Key Design Principles
The Supreme KMP crypto provider works differently than the JCA. It uses a `Provider` to manage private key material and create `Signer` instances,
and a `SupremeVerifier`, that is instantiated on a `SignatureAlgorithm`, taking a `PublicKey` as parameter.
In addition, creating ephemeral keys is a dedicated operation, decoupled from a `Provider`.
The actual implementation of cryptographic functionality is delegated to platform-native implementations.

Symmetric encryption follows a similar paradigm, utilizing structured representations of ciphertexts and type-safe APIs.
This prevents misuse and mishaps much more effectively than the JCA.

Moreover, the Supreme KMP crypto provider heavily relies on a type-safe DSL for configuration.
This type-safety goes so far as to expose platform-specific configuration options only in platform-specific sources, even when
the actual calls to some DSL-configurable type reads the same as in common code.

!!! warning
    Operations generally return values directly and throw on failure. Signing returns `SignatureResult` to represent success or user cancellation.

### Semantic Types and Representations
Supreme works on the semantic data types of [_Indispensable_](indispensable.md), which are explained in
[Representations and Encoding](extensibility.md#representations-and-encoding).
Supreme's operations produce plain values (byte arrays, `SealedBox`es, `SignatureResult`s), not source-retaining encoded representations.
The only encodings that cross the API boundary are the ones named below.

| Semantic type | Representation or platform type | Notes |
|---|---|---|
| `Digest`, `HMAC` | digest or MAC output as `ByteArray` | |
| `HKDF`, `PBKDF2`, `SCrypt` | derived key as `ByteArray` | |
| `SymmetricEncryptionAlgorithm`, `SymmetricKey` | raw key bytes; `SealedBox` with nonce, ciphertext and tag | the box keeps the algorithm's structure, not an input encoding |
| `AsymmetricEncryptionAlgorithm`, RSA `PublicKey`/`PrivateKey` | encrypted `ByteArray`; JCA keys on the JVM and Android | |
| `Signer`, `SignatureAlgorithm`, `SignatureResult` | `Signature`, or `InvalidSignature` on failure to verify; JCA keys and signatures on the JVM and Android | |
| `KeyAgreementPrivateValue`/`KeyAgreementPublicValue` (ECDH) | shared secret as `ByteArray` | |
| HPKE context and `SealedBox` | encapsulated key and ciphertext as `ByteArray` | |
| `PrivateKey` | ASN.1/DER (PKCS#8) or PEM at the import/export boundary | the parsed key is distinct from the supplied encoding |

## Provider Initialization
Currently, we provide only one provider, the `SigningProvider`, which is used to manage signing keys and create signer
instances. Due to limitations of Kotlin, two discrete implementations of the provider exist: one for mobile targets, and
one for the JVM. Their initialization differs.

Supreme's own operations (digests, MACs, KDFs, signing, verification, encryption and so on) need to be registered once, which is what `Signum.installSupreme()` does.
Calling it more than once does no harm:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/ProviderInitExamples.kt:supreme-init"
```

1. Registers Supreme's implementations of digests, MACs, KDFs, signing, verification, encryption and so on with Signum. Calling it more than once does no harm.

### JVM

On the JVM, you need to instantiate the `JKSProvider` back it with a JCA `KeyStore`.
This can either be an already initialized, loaded one (`withBackingObject { store = keyStore }`), or you can pass a path to a keystore file (`file { … }`).
The snippet shows a file-backed provider, which creates the keystore if it is missing and writes it back after every change, and an in-memory provider whose keys live only as long as the provider itself:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/JksProviderExamples.kt:supreme-init-jks"
```

1. `fileBacked` is a `JKSProvider` backed by a keystore file: the keystore is created if it is missing and written back after every change.
2. The `file { … }` block configures the file-backed keystore.
3. `keystorePath` is the path of the keystore file.
4. The password protecting the keystore itself, as opposed to the passwords of individual keys.
5. `inMemory` is a `JKSProvider` without a backing keystore: its keys live only as long as the provider itself.

Usually, passing pre-initialized keystore is enough to cover even custom `KeyStore` implementations depending on
a specific `SecurityProvider`.
In cases where even more flexibility is needed, it is possible to use `withCustomAccessor{}` and pass a custom
KeyStore-accessor, implementing the `JKSAccessor` interface.

An alias becomes visible after key creation and signer resolution succeed. A failed or cancelled creation before publication leaves the alias available for retry.

In addition, the `JKSProvider` can be initialized without any backing keystore to create only ephemeral keys, if no
options are passed (`JKSProvider.Ephemeral()`).

!!! note
    The JVM has no platform provider like `PlatformSigningProvider` on mobile targets: keys live in the `KeyStore` you pass to the `JKSProvider`.
    JKS stores software keys. It accepts `PREFERRED` hardware backing as a software fallback and fails creation for `REQUIRED`. Attestation and biometric options are platform-specific.

### Android and iOS

On Android and iOS, there is nothing to initialize: simply reference the `PlatformSigningProvider` object, and you're good to go!
On Android it is backed by the Android KeyStore, on iOS by the Keychain and, where available, the Secure Enclave.
Both providers share the same key generation DSL, but differ in what the hardware can do, as the following sections show.

The Android provider obtains the current `Activity` on its own whenever it needs to show an authentication prompt.
If you need to control which `FragmentActivity` or `Fragment` hosts the prompt, you can set it explicitly in the
`unlockPrompt` configuration (see [Key Loading](#key-loading)).

## Key Management
The provider enables creating, loading, and deleting signing keys.
If you only need a throwaway key, use an [ephemeral signer](#ephemeral-keys-and-ephemeral-signers); for creating a signer from an existing `PrivateKey`, see [Private Key Management](#private-key-management).

### Key Generation
A key's properties cannot be modified after its creation.
Fundamental key-generation options, such as key type, are available on all targets and in common code.

The common options include key type and specifics to the key type.
As EC and RSA keys are the only supported ones, this amounts to an `ec { … }` or an `rsa { … }` block configuring, for example, curve or bit length, digests and paddings.
For EC keys, the digest is optional and if none is set, it defaults to the curve's native digest.
For RSA keys, the set of digests defaults to SHA-256 and the padding defaults to PSS.
It is also possible to override the public exponent, although not all platform respect this override.

If you want to use a hardware-backed key for key agreement, you need to specify the corresponding purpose by setting `keyAgreement = true` in the `purposes { … }` block of the `ec { … }` configuration (see [Key Agreement](#key-agreement)).
On Android, key usage purposes are enforced by hardware, on iOS this enforcement is done in software. On the JVM, no strict checks are enforced
(but this may change in the future). Also note that only EC key agreement is currently supported. Hence, the `keyAgreement` purpose can only be set for EC keys!

The following snippets generate keys on each platform:

=== "JVM"

    The JVM supports no additional configuration options beyond the common ones and those of the JKS provider.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/JksProviderExamples.kt:supreme-keygen-jvm"
    ```

    1. `provider` is a `JKSProvider` as shown in [Provider Initialization](#jvm). `createSigningKey` generates a new key pair under the alias `my-ec-key` and returns a signer for it.
    2. `ec { … }` selects an EC key and configures it.
    3. The digests the key may be used with. For EC keys, the digest is optional.
    4. The password protecting the private key inside the keystore. It is needed again when loading the key (see [Key Loading](#key-loading)).
    5. The validity of the self-signed certificate that is created along with the key. It defaults to 100 years.
    6. `rsa { … }` selects an RSA key instead. `bits` is the size of the modulus, and `digests` and `paddings` are the digests and paddings the key may be used with.

=== "Android"

    On Android, the `hardware { … }` block exposes everything the KeyStore can do: hardware backing, StrongBox,
    attestation and authentication to use a key.
    The following snippet generates a P-256 key that can be used for signing and ECDH, prefers hardware (and StrongBox) and
    requires user authentication:

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/AndroidKeyStoreExamples.kt:supreme-keygen-android"
    ```

    1. `alias` names the key in the Android KeyStore. `createSigningKey` generates the key and returns a signer for it.
    2. Only EC keys support the `keyAgreement` purpose, and it must be set when the key is generated. P-256 is
       supported by Android hardware and by iOS, so it is a safe default if your key may also live on iOS.
    3. `signing` is `true` by default; `keyAgreement` is `false` by default. Both can be combined in a single key.
    4. The `hardware` block configures secure hardware (the TEE or StrongBox on Android). `backing = PREFERRED` uses it if
       present and silently falls back to software otherwise; `REQUIRED` fails if the device cannot provide hardware backing.
    5. `strongBox` is `PREFERRED` by default: StrongBox is used if the device has it and supports the requested
       algorithm, otherwise the key goes into the TEE. `REQUIRED` fails without StrongBox, `DISCOURAGED` never uses it.
    6. The `protection` block makes the key require user authentication. After a successful authentication, the key stays
       usable for `timeout`. Without a timeout, authentication is required on **every** use. If multiple `factors` are
       enabled, any one of them unlocks the key. Biometry covers fingerprint or face unlock, depending on the device and its configuration.

=== "iOS"

    On iOS, the `hardware { … }` block controls Secure Enclave usage and the Keychain item's accessibility.
    The following snippet generates a P-256 key that can be used for signing and ECDH, prefers the Secure Enclave, is
    excluded from backups, and requires user authentication:

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/IosKeychainExamples.kt:supreme-keygen-ios"
    ```

    1. `alias` names the key in the Keychain. `createSigningKey` generates the key and returns a signer for it.
    2. Only EC keys support the `keyAgreement` purpose, and it must be set when the key is generated. The Secure Enclave
       supports P-256 only.
    3. `signing` is `true` by default; `keyAgreement` is `false` by default. Both can be combined in a single key.
    4. The `hardware` block configures the Secure Enclave. `backing = PREFERRED` uses it if present and falls back to a
       software key in the Keychain otherwise; `REQUIRED` fails if the Secure Enclave cannot be used. Without a `hardware`
       block, no Secure Enclave is used. `allowBackup` defaults to `false`.
    5. When the key is accessible: `ALWAYS`, `AFTER_FIRST_UNLOCK` or `WHILE_UNLOCKED`. Here, the key can only be used while the
       device is unlocked.
    6. The `protection` block makes the key require user authentication. After a successful authentication, the key stays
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

### Key Loading
To load a key, simply call `provider.getSignerForKey(alias) {…}`.
Depending on how the key was created, it may be necessary or just useful to pass additional options.
On the JVM (using the `JKSProvider`), another toplevel configuration property is present: `privateKeyPassword`,
which is used to unlock the private key, in case it is password-protected.

In addition, EC and RSA-specific configuration options are available, to specify a digest and/or padding.
To configure such algorithm-specific options, invoke the `ec{}` or `rsa{}` block accordingly.

=== "JVM"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/JksProviderExamples.kt:supreme-keyload-jvm"
    ```

    1. Loads the signer for the key stored under the alias `my-ec-key`. It throws a `NoSuchElementException` if there is no such key.
    2. The password that unlocks the private key. It must match the one the key was created with.

=== "Android"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/AndroidKeyStoreExamples.kt:supreme-keyload-android"
    ```

    1. Loads the signer for the key stored under `alias`. It throws a `NoSuchElementException` if there is no such key.

=== "iOS"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/IosKeychainExamples.kt:supreme-keyload-ios"
    ```

    1. Loads the signer for the key stored under `alias`. It throws a `NoSuchElementException` if there is no such key.

    Keys that were created by older versions of the library under a legacy, bundle-id-tagged Keychain entry are found as well;
    they also block creating a new key under the same alias.

If a key requires user authentication, you can pass an `unlockPrompt { … }` block to `getSignerForKey` to customize the prompt.
The message and the cancel button text apply on both platforms; the subtitle is Android-only.
This configuration is used for every signing operation of the signer as well.

### Key Deletion
Simply call `provider.deleteSigningKey(alias)` to delete a key.
If the operation succeeds, a key was indeed deleted.
If not, it usually means that a non-existent alias was specified.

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

After deletion, loading the alias throws a `NoSuchElementException`.

## Ephemeral Keys and Ephemeral Signers
Ephemeral keys and ephemeral signers are not backed by a provider, but are still delegated to platform functionality.
They are just not persisted and work the same across platforms.
This makes them the right choice whenever you need a throwaway key, for example for tests, for a one-off signature or for a key agreement that must not outlive the session.

To obtain an ephemeral signer, call `Signer.Ephemeral{}` and pass EC or RSA-specific configuration options as you would when creating a key using
the `SigningProvider`:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/SignerExamples.kt:supreme-ephemeral"
```

1. `Signer.Ephemeral` creates a signer for a throwaway key pair that exists in memory only. Whatever the block does not configure falls back to a secure default.
2. `ec { }` selects an elliptic curve key. It is the default, so an empty `Signer.Ephemeral { }` yields a P-256 signer.
3. The curve the key is generated on.
4. The digest used for signing. For EC keys, it is optional and defaults to the curve's native digest, which is SHA-384 for P-384. It is spelled out here for illustration.
5. Signers for other key types are configured in the same way.
6. `rsa { }` selects an RSA key instead.
7. The size of the RSA modulus in bits.
8. PSS is the modern RSA signature padding. It is the default, and PKCS#1 v1.5 is the legacy alternative.

To use the same key with multiple algorithms, you can export it (see [Exporting Private Keys](#exporting-private-keys), but mind the warning there) and call `signerFor(privateKey)` on each algorithm.

## Private Key Management
Private keys can be loaded from PEM-encoded strings or DER-encoded byte arrays into a `PrivateKey` object using `PrivateKey.fromAsn1()`.
These keys currently cannot be imported into platform-native key stores (Android KeyStore/ iOS KeyChain).
Also, while encrypted keys can be parsed, decryption is currently not natively supported.

### Creating a Signer from a `PrivateKey`

Given a `PrivateKey.WithPublicKey` object and a `SignatureAlgorithm` object, a signer can be created using `signerFor`:

!!! danger "For demonstration purposes only"
    The following example loads a private key from a PEM string and creates a signer from it. This shows the API; it is not how you should obtain a signer.
    Directly handling a private key is almost always a security smell: once the key is in your process memory, it can be copied, logged or leaked.
    Prefer a key-store-backed signer (hardware-backed on Android and iOS, `JKSProvider` on the JVM).
    If all you need is a throwaway key, use an [ephemeral signer](#ephemeral-keys-and-ephemeral-signers) instead.

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/SignerExamples.kt:supreme-privkey-signer"
```

1. `pem` holds a PEM-encoded EC private key (PKCS#8). `PrivateKey.fromAsn1` parses PEM as well as DER input. Signers require a key with its public key attached, hence the cast to `PrivateKey.WithPublicKey`.
2. `signerFor` creates a signer for the given key using ECDSA with SHA-256. It throws if the key and the signature algorithm are incompatible.

If you have an EC private key at hand without a public key attached, simply convert it to a `EcdsaPrivateKey.WithPublicKey` by calling `withCurve(ECCurve.SECP_256_R_1)` (or the curve at hand) on it.

!!! note
    Signers can only be created for private keys that have a public key and/or a curve attached. This may not be the case
    when an EC private key was parsed from SEC1 encoding without curve and public key info.

### Exporting Private Keys

Private keys can be exported (typically to be DER or PEM-encoded) from ephemeral signers and ephemeral key objects.

!!! warning "Exporting private keys is a security smell"
    Exported private key material is no longer protected by the platform: whoever holds the bytes holds the key.
    Prefer keys that never leave the secure hardware or key store they were created in, and design your protocols so that they never need to export them.
    Export only ephemeral keys, and only when you have a concrete reason to.

!!! note
    The `exportPrivateKey()` method requires an explicit opt-in for `SecretExposure` to prevent accidental export of private keys.
    Use `@OptIn(SecretExposure::class)` where you call it.

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/SignerExamples.kt:supreme-privkey-export"
```

1. An ephemeral EC signer. Its key exists in memory only, which is the only kind of key that can be exported here.
2. `exportPrivateKey()` returns the signer's `PrivateKey`. It requires the `SecretExposure` opt-in.
3. The same key material, used with a different signature algorithm (ECDSA with SHA-512 instead of SHA-256).
4. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property (the new signer has the same public key); it has no place in production code.

Signers implementing `Signer.WithExportableKey` expose `exportPrivateKey()`. This includes ephemeral signers and signers created from a `PrivateKey`.

## Signature Creation
Regardless of whether a key was freshly created or a pre-existing key way loaded. The result of either operation
is a `Signer`, which can be used as desired.
To sign, simply pass data to sign.
`sign` returns a `SignatureResult`, which is either a success carrying the `Signature`, or a failure, for example because the user cancelled an unlock prompt:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/SignerExamples.kt:supreme-sign"
```

1. `signer` is a signer for a key (for example an ephemeral one) and `message` holds the bytes to sign. `sign` returns a `SignatureResult`.
2. The operation succeeded and the result carries the `Signature`.
3. The operation failed, for example because the user cancelled an unlock prompt. The result carries the `problem`, which is thrown here.

On iOS and Android, it is possible to perform additional optional configuration, such as
setting up an `unlockPrompt` by passing a configuration block to `sign`:
the message and the cancel button text apply on both platforms, the subtitle is Android-only.
See [Key Loading](#key-loading) for the same prompt configuration.

## Signature Verification

To verify a signature, obtain a `SupremeVerifier` instance using `verifierFor(k: PublicKey)`, either directly on a
`SignatureAlgorithm`, or on one of the specialized algorithms (`X509SignatureAlgorithm`, `CoseAlgorithm`, ...).
A variety of constants, resembling the well-known JCA names, are also available in `SignatureAlgorithm`'s companion.

`verify` returns `SignatureVerifier.Success` or throws `InvalidSignature` (`at.asitplus.signum.indispensable.sign.InvalidSignature`).
As an example, here's how to verify a basic signature using a public key, and how a tampered message is rejected:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/SignerExamples.kt:supreme-verify"
```

1. `signer` is the signer that created the signature, `message` holds the bytes that were signed and `signature` is the signature over them. The verifier is bound to a signature algorithm and a public key.
2. `verify` returns `SignatureVerifier.Success` if the signature is valid for the message.
3. The same signature must not verify for any other message.
4. A message that differs by a single character...
5. ...cannot be accepted, so this line is never reached.
6. A failed verification throws `InvalidSignature`. Catching it means that the tampering was detected.

You can also further configure the verifier, for example to specify the `provider` to use on the JVM.
To do this, pass a DSL configuration lambda to `verifierFor`/`platformVerifierFor`.

There really is not much more to it. This pattern works the same on all platforms.
Details on how to parse cryptographic material can be found in the [section on decoding](indispensable.md#asn1-engine-addons) in
of the Indispensable module description.

## Digest Calculation
The Supreme KMP crypto provider introduces a `digest()` extension function on the `Digest` class.
For a list of supported algorithms, check out the [feature matrix](features.md#supported-algorithms).

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/DigestMacExamples.kt:supreme-digest"
```

1. `digest` is a `ByteArray` holding the 32-byte SHA-256 hash of the UTF-8 bytes of `"abc"`.
2. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code. The expected value is the well-known SHA-256 hash of `abc`.

## HMAC Calculation
The Supreme KMP crypto provider introduces a `mac()` extension on HMAC algorithms such as `HMAC.SHA256`. It takes two arguments:

* `key` denotes the MAC key
* `msg` represents the payload to compute a MAC for

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/DigestMacExamples.kt:supreme-hmac"
```

1. `key` is the MAC key.
2. `message` is the payload to compute a MAC for.
3. `tag` is the HMAC-SHA-256 tag of `message` under `key`, as a `ByteArray`.
4. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code. The expected value is the tag of RFC 4231, test case 2.

For a list of supported algorithms, check out the [feature matrix](features.md#supported-algorithms).

## Symmetric Encryption

Symmetric encryption is implemented in a flexible and type-safe fashion. At the same time, the public interface is also rather lean:

* Reference an algorithm such as `SymmetricEncryptionAlgorithm.ChaCha20Poly1305`.
* Invoke `randomKey()` on it to obtain a `SymmetricKey` object.
* Call `encrypt(data)` on the key and receive a `SealedBox`.

Decryption is the same straight-forward affair:
Simply call `decrypt(key)` on a `SealedBox` to recover the plaintext.

!!! tip
    All data classes (keys, algorithms, ciphertext, MAC, et.) are part of the _indispensable_ module.
    The actual functionality is implemented as extensions in the Supreme KMP crypto provider.

To minimize the potential for error, everything (algorithms, keys, sealed boxes) makes heavy use of generics.
Hence, a sealed box containing an authenticated ciphertext will only ever accept a symmetric key that is usable for AEAD.
Additional runtime checks ensure that no mixups can happen.

!!! note
    Everything here is about the building blocks. Higher-level protocols (key wrapping, envelopes, message formats) should come from vetted constructions, not from ad-hoc assembly of primitives.
    For a complete, standards-based use of AES-GCM, see [Password-Protected Data at Rest](examples.md#password-protected-data-at-rest-nist).

### On Type Safety
The API tries to be as type-safe as possible, e.g., it is impossible to specify a dedicated MAC key (or function) for AES-GCM,
and non-authenticated AES-CBC does not even support passing additional authenticated data to the encryption process.
The same constraints apply to the resulting ciphertexts, making it much harder
to accidentally confuse an authenticated encryption algorithm with a non-authenticated one.
Signum uses the term _characteristics_ for these defining properties of the whole symmetric encryption data model.

#### Characteristics
Cryptographic algorithms have various obvious properties, such as the underlying cipher
(AES and ChaCha branch off `SymmetricEncryptionAlgorithm` at the root level), `name`, and `keySize`.
The broader _characteristics_ also apply to key and ciphertexts (called `SealedBox` in Signum.)
These are:

| Characteristic | Indicates | Value | Meaning |
|---|---|---|---|
| `AuthCapability` | whether it is an authenticated cipher, and if so, how | `Unauthenticated` | Non-authenticated encryption algorithm |
| | | `Authenticated` | AEAD algorithm |
| | | `Authenticated.Integrated` | The cipher construction is inherently authenticated |
| | | `Authenticated.WithDedicatedMac` | An encrypt-then-MAC cipher construction (e.g. AES-CBC-HMAC) |
| `NonceTrait` | whether a nonce is required | `Without` | No nonce/IV may be fed into the encryption process |
| | | `Required` | A nonce/IV of a length specific to the cipher is required. By default, a nonce will be auto-generated during encryption. |
| `KeyType` | how the encryption key is structured | `Integrated` | The key consists of a single byte array, from which encryption key and (if required by the algorithm) a mac key is derived. |
| | | `WithDedicatedMac` | The key consists of an encryption key and a dedicated MAC key to compute the auth tag. |

!!! warning
    **NEVER** re-use an IV! Let the Supreme KMP crypto provider auto-generate them!

In addition to runtime checks for matching algorithms and parameters,
algorithms, keys, and sealed boxes need matching characteristics to be used with each other.
This approach does come with one caveat: It forces you to know what you are dealing with.
Luckily, there is a very effective remedy: [contracts](https://kotlinlang.org/api/core/kotlin-stdlib/kotlin.contracts/).

#### Contracts
The Supreme KMP crypto provider makes heavy use of contracts, to communicate type information to the compiler.
Every one of the following subsections has their own part on contracts.
<br>
All contracts can be combined, meaning it is possible to steadily narrow down the properties of an object.

| Contract | If `true`, smart-casts the object's | If `false`, smart-casts the object's |
|---|---|---|
| `isAuthenticated()` | AuthCapability to `AuthCapability.Authenticated` | AuthCapability to `AuthCapability.Unauthenticated` |
| `hasDedicatedMac()` | KeyType to `KeyType.WithDedicatedMac`<br>AuthCapability to `AuthCapability.Authenticated.WithDedicatedMac` | AuthCapability to a union type of `SymmetricEncryptionAlgorithm<AuthCapability.Authenticated.Integrated>` and `AuthCapability.Unauthenticated`<br>KeyType to `KeyType.Integrated` |
| `requiresNonce()` | NonceTrait to `NonceTrait.Required` | NonceTrait to `NonceTrait.Without` |
| `isIntegrated()` (only defined for objects having the `Authenticated.Integrated` characteristic) | AuthCapability to `SymmetricEncryptionAlgorithm<AuthCapability.Authenticated.Integrated>`<br>KeyType to `KeyType.Integrated` | KeyType to `KeyType.WithDedicatedMac`<br>AuthCapability to `AuthCapability.Authenticated.WithDedicatedMac` |

### Algorithms
The foundation of symmetric encryption is the class `SymmetricEncryptionAlgorithm`. Every operation and all related data classes
need a reference to a specific `SymmetricEncryptionAlgorithm`.
Cryptographic algorithms have various obvious properties, such as the underlying cipher
(AES and ChaCha branch off `SymmetricEncryptionAlgorithm` at the root level), `name`, and `keySize`.
Taking all [characteristics](#characteristics) into account results in the generic class
`SymmetricEncryptionAlgorithm<out A : AuthCapability, out I : NonceTrait>`.

As can be seen, this leaves quite some degrees of freedom, especially for AES-based encryption algorithms, which do exhaust
this space. The following algorithms are implemented:

* `SymmetricEncryptionAlgorithm.ChaCha20Poly1305`
* `SymmetricEncryptionAlgorithm.AES_{128,192,256}.GCM`
* `SymmetricEncryptionAlgorithm.AES_{128,192,256}.CBC.HMAC.{SHA_1,SHA_256,SHA_384,SHA_512}`
* `SymmetricEncryptionAlgorithm.AES_{128,192,256}.WRAP.RFC3394`
* `SymmetricEncryptionAlgorithm.AES_{128,192,256}.CBC.PLAIN` (unauthenticated)
* `SymmetricEncryptionAlgorithm.AES_{128,192,256}.ECB` and `ECB_NOPADDING` (insecure, these require an opt-in for `HazardousMaterials`)

### Baseline Usage
Once you know decided on an encryption algorithm, encryption itself is straight-forward.
The snippets below use AEAD algorithms with associated data (AAD): it is authenticated, but not encrypted, and decryption fails if it differs.

=== "AES-GCM"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/SymmetricExamples.kt:supreme-sym-gcm"
    ```

    1. AES-256-GCM is an authenticated cipher. `randomKey()` generates a fresh key from the platform's secure random number generator.
    2. `secret` holds the plaintext bytes and `context` the associated data, which is authenticated but not encrypted. A fresh nonce is generated automatically. The resulting `SealedBox` holds nonce, ciphertext and authentication tag.
    3. Decryption needs the same key and the same associated data. It throws if the key is wrong, if the ciphertext or the tag were modified or if the associated data differ.
    4. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.

=== "ChaCha20-Poly1305"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/SymmetricExamples.kt:supreme-sym-chacha"
    ```

    1. ChaCha20-Poly1305 is an authenticated cipher. `randomKey()` generates a fresh key from the platform's secure random number generator.
    2. `secret` holds the plaintext bytes and `context` the associated data, which is authenticated but not encrypted. A fresh nonce is generated automatically.
    3. Decryption needs the same key and the same associated data.
    4. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.

=== "AES-CBC-HMAC"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/SymmetricExamples.kt:supreme-sym-cbc-hmac"
    ```

    1. AES-256-CBC with HMAC-SHA-512 is an authenticated encrypt-then-MAC construction. Its key consists of an encryption key and a dedicated MAC key, both generated by `randomKey()`.
    2. `secret` holds the plaintext bytes and `context` the associated data, which is authenticated but not encrypted. A fresh IV is generated automatically.
    3. Decryption needs the same key and the same associated data.
    4. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.

Encrypted data is always structured and the individual components are easily accessible as `nonce`, `encryptedData` and `authTag` of the `SealedBox`.
For algorithms with a dedicated MAC key, there's `encryptionKey` and `macKey` on the key, otherwise `secretKey`.

Decrypting data received from external sources is also straight-forward. Reconstruct the sealed box from its parts, if you know the algorithm
(you can also pass the raw data to `SymmetricKey.decrypt` directly):

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/SymmetricExamples.kt:supreme-sym-sealedbox-reconstruct"
```

1. `algorithm` and `key` are the algorithm and key the data was encrypted with (ChaCha20-Poly1305 here). `nonce`, `ciphertext` and `authTag` are the parts of a sealed box received from elsewhere, for example as three separate fields. They are put back together into a `SealedBox`.
2. Decryption needs the same key and the same associated data (`context`).
3. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.

### Custom AES-CBC-HMAC
Supreme supports AES-CBC with customizable HMAC to provide AEAD.
This is supported across all _Supreme_ targets and works as follows:
In addition, it is possible to customize AES-CBC-HMAC by freely defining which data gets fed into the MAC.
There are also no constraints on the MAC key length, except that it must not be empty:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/SymmetricExamples.kt:supreme-sym-custom-cbc-hmac"
```

1. AES-192-CBC with HMAC-SHA-512 serves as the basis.
2. `Custom` takes the authentication tag length (32 bytes here) and a lambda that defines which data gets fed into the MAC. This one is a shorter version of the construction from RFC 7518: associated data, IV, ciphertext and the length of the associated data.
3. Any MAC key size is fine, except an empty one. Omitting `macKeyLength` generates a MAC key as long as the encryption key.
4. `secret` holds the plaintext bytes and `context` the associated data, which is authenticated but not encrypted.
5. Decryption needs the same key and the same associated data.
6. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.

!!! warning
    Defining your own MAC input is an expert option. A badly chosen input (for example one that does not cover the IV, the associated data and their lengths unambiguously) can silently void the construction's security.
    Unless you must interoperate with a specific format, use the predefined algorithms.

#### Contracts
Encryption algorithms feature one specific pair on contract-powered functions to determine the type of the cipher.
While this knowledge of this property is purely informational, it might still come in handy:

| Contract | If `true`, smart-casts the algorithm to | If `false`, smart-casts the algorithm to |
|---|---|---|
| `isBlockCipher()` | `BlockCipher` | `StreamCipher` |
| `isStreamCipher()` | `StreamCipher` | `BlockCipher` |

### Symmetric Keys
Symmetric keys share the same characteristics as symmetric encryption algorithms, to ensure that keys can only be used
with compatible algorithms.

#### Generating, Importing, and Exporting
The main function for key generation is `SymmetricEncryptionAlgorithm.randomKey()`.
This always works, even without type information.
For algorithms with a dedicated MAC key, an overloaded variant is available too: `randomKey(macKeyLength: BitLength = preferredMacKeyLength)`.

!!! Note inline end
    Parameters and properties of the different key types are deliberately named distinctly and the functions are intentionally only available, if enough
    type information about the algorithm is available. `hasDedicatedMac` is available on keys too!!

It is, of course, possible to access the raw key bytes to export them. Depending on the key type, these are:

* `encryptionKey` and `macKey` for symmetric keys with a dedicated MAC key
* `secretKey` for symmetric key which only use a single key

Importing keys is also straight-forward. For encryption algorithms with a single key (and **only** for those),
simply call `SymmetricEncryptionAlgorithm.keyFrom(secretKey: ByteArray)`.
In case of an AEAD algorithm with a dedicated MAC key, call `keyFrom(encryptionKey: ByteArray, macKey: ByteArray)`.

Reading raw key bytes requires an opt-in for `SecretExposure`, for example `@OptIn(SecretExposure::class)` on the calling function or file.

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/SymmetricExamples.kt:supreme-sym-import-export"
```

1. `original` is an AES-256-GCM key. `secretKey` exposes its raw bytes, which requires the `SecretExposure` opt-in. Handle them with care.
2. `keyFrom` turns raw key bytes back into a key for the given algorithm.
3. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.

??? warning "Danger Zone"
    It is possible to manually generate a nonce/IV for algorithms that require an IV/nonce. However, you typically don't need this
    since IVs/nonces are auto-generated when encrypting. If you insist, you can call `randomNonce()`
    on algorithms that require a nonce. You must, however, explicitly add an opt-in for `@HazardousMaterials`!
    <br>
    The explicit-nonce API lives in the `at.asitplus.signum.supreme.symmetric.discouraged` package. It lets you feed a manually generated nonce/IV
    into the encryption process by calling `andPredefinedNonce(nonce: ByteArray)` on a symmetric key object, prior to calling `encrypt(data: ByteArray)`.
    It is discouraged for a reason: re-using a nonce under the same key destroys the security of AES-GCM and ChaCha20-Poly1305.
    There is deliberately no example.

### Sealed Boxes and Decryption
Sealed boxes represent encrypted data. There's more to the ciphertext bytes to encrypted data. Most notably the nonce/IV, for
algorithms which require them. In Signum's data model, the algorithm is also part of a sealed box in order to match characteristics.
Yet, sealed boxes are a bit more relaxed. They don't really care for whether an AEAD algorithm requires a dedicated MAC key
or not. Hence, there is no contract-backed function `hasDedicatedMacKey()`.


!!! tip inline end
    If you want to decrypt external data and don't need to pass it around as a `SealedBox`,
    use `SymmetricKey.decrypt` rather than `SealedBox.decrypt`!

Decryption is possible in two ways: On the on hand, you can create a `SealedBox` by calling `SymmetricEncryptionAlgorithm.sealedBox()` and then call `.decrypt(key)` on it.
Alternatively, it is possible to directly call `SymmetricKey.decrypt()` and pass nonce/IV (if any), ciphertext bytes, auth tag (if any) and additional authenticated data (if any).
The first variant will allow for arbitrary combinations of characteristics for convenience.
The second option, however, will only allow passing a nonce/IV if the algorithm associated with a symmetric key
has the corresponding characteristic.
The same holds for the auth tag and additional authenticated data.


## Asymmetric Encryption
Asymmetric encryption using RSA is supported, although the Supreme KMP crypto currently does not yet support hardware-backed
management of key material.
Hence, it is possible to create ephemeral RSA keys and use those, or import RSA keys.

### Encryption and Decryption API

The API is based on the same paradigm as the signer/verifier tandem. To encrypt data under an RSA public key, three steps are necessary:

* Reference any of the pre-configured asymmetric encryption algorithm such as `AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA256` (see [Supported Algorithms and Paddings](#supported-algorithms-and-paddings)).
* Invoke `encryptorFor(rsaPublicKey)` on it to create an `Encryptor`.
* Call `encrypt(data)` and receive encrypted bytes

Decryption works analogously:

* Reference any of the pre-configured asymmetric encryption algorithm such as `AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA256` (see [Supported Algorithms and Paddings](#supported-algorithms-and-paddings)).
* Invoke `decryptorFor(rsaPrivateKey)` on it to create a `Decryptor`.
* Call `decrypt(data)` and recover the plain bytes

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/AsymmetricEncryptionExamples.kt:supreme-rsa-enc"
```

1. RSA with OAEP padding and SHA-256.
2. `publicKey` is the recipient's RSA public key and `message` holds the (short) bytes to encrypt. `encrypt` returns the encrypted bytes.
3. `privateKey` is the matching RSA private key. `decrypt` recovers the plain bytes.
4. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.

The JVM and Android targets allow for optionally specifying a JCA provider name by passing a configuration block, for example `alg.decryptorFor(key) { provider = "BC" }`.
This works the same for encryptors.

`encrypt` and `decrypt` return byte arrays and throw on failure. Both are suspending functions.
Textbook RSA (without padding; represented as `RSAPadding.NONE`) is supported, as is the vulnerable PKCS1 padding scheme.
Both require a `HazardousMaterials` opt-in, as the latter may only to recover ciphertexts created by legacy systems
and the former should only ever be used as a low-level primitive (usually for experiments but never in production)

### Supported Algorithms and Paddings
As of now, RSA encryption is supported, and the following paddings can be used:

* `RSAPadding.NONE`
* `RSAPadding.PKCS1`
* `RSAPadding.OAEP.SHA1`
* `RSAPadding.OAEP.SHA256`
* `RSAPadding.OAEP.SHA384`
* `RSAPadding.OAEP.SHA512`

For convenience, pre-configured `AsymmetricEncryptionAlgorithm` instances exist for each supported algorithm:

* `AsymmetricEncryptionAlgorithm.RSA.NoPadding`
* `AsymmetricEncryptionAlgorithm.RSA.Pkcs1Padding`
* `AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA1`
* `AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA256`
* `AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA384`
* `AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA512`

!!! note
    Public-key encryption of messages should come from a vetted construction such as [HPKE](#hpke), not from ad-hoc assembly of RSA, KDFs and AEADs.

## Key Derivation / Key Stretching

The Supreme KMP crypto provider implements the following key derivation functions:

* _HKDF_ as per [RFC 5869](https://tools.ietf.org/html/rfc5869)
* _PBKDF2_ in accordance with [RFC 8018](https://datatracker.ietf.org/doc/html/rfc8018)
* _scrypt_ in accordance with [RFC 7914](https://www.rfc-editor.org/rfc/rfc7914)

Usage is the same across implementations:

1. Instantiate a `KDF` implementation using algorithm-specific parameters as per the respective RFCs. These are:
    * HKDF comes predefined for the SHA-1 and SHA-2 family of hash functions as `HKDF.SHA1`..`HKDF.SHA512`. Pass `info` bytes to obtain a fully instantiated `WithInfo` object:
    `HKDF.SHAXXX(info = ...)`
    * PBKDF2 comes predefined for HMAC based on the SHA-1 and SHA-2 family of hash functions as `PBKDF2.HMAC_SHA1`..`PBKDF2.HMAC_SHA512`. Passing the number of `iterations` is required to obtain a `WithIterations` object:
    `PBKDF2.HMAC_SHAXXX(iterations = ...)`
    * An scrypt instance can be configured as desired:
    `SCrypt(cost, parallelization, blockSize)`.
2. Invoke `deriveKey(salt, ikm, derivedKeyLength)` to obtain a derived key of length `derivedKeyLength` based on the input key material `ikm` and the provided `salt`.

=== "HKDF"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/KdfExamples.kt:supreme-kdf-hkdf"
    ```

    1. HKDF with SHA-256. `context` holds the `info` bytes, which bind the derived key to its application context.
    2. `salt` is a non-secret random value and `inputKeyMaterial` the secret input key material. `deriveKey` derives a key of 42 bytes from them.
    3. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code. The expected value is the output of RFC 5869, test case 1.

=== "PBKDF2"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/KdfExamples.kt:supreme-kdf-pbkdf2"
    ```

    1. PBKDF2 with HMAC-SHA-256 and a single iteration (a test parameter, see the warning below).
    2. `ikm` is the password and `derivedKeyLength` the length of the derived key (512 bits).
    3. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code. The expected value is the PBKDF2-HMAC-SHA-256 test vector of RFC 7914, section 11.

=== "scrypt"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/KdfExamples.kt:supreme-kdf-scrypt"
    ```

    1. scrypt with the given cost, parallelization and block size. These are test parameters, see the warning below.
    2. An empty salt and password, deriving a key of 64 bytes.
    3. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code. The expected value is the first scrypt test vector of RFC 7914, section 12.

HKDF additionally exposes `extractStep(salt /*nullable*/, inputKeyMaterial)` and `expandStep(pseudoRandomKey, info, derivedKeyLength)` functions.

!!! warning "Test parameters are not production parameters"
    The snippets use deliberately tiny parameters (one PBKDF2 iteration, scrypt with `cost` 16), because they reproduce published test vectors and must run quickly on every target.
    **Do not use them for passwords.** HKDF is no password hash: use it on input that is already high-entropy key material.
    For passwords, the [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) currently recommends 600,000 iterations for PBKDF2-HMAC-SHA256
    and, if Argon2id is not available, scrypt with `cost` 2^17, `blockSize` 8 and `parallelization` 1 (or one of its listed equivalent trade-offs, such as 2^16, 8 and 2).
    NIST SP 800-132 dates from 2010 and its minimum of 1,000 iterations is outdated; see [Password-Protected Data at Rest](examples.md#password-protected-data-at-rest-nist) for a worked example with sources.

!!! note
    These are key derivation building blocks. Higher-level protocols should come from vetted constructions, not from ad-hoc assembly of KDFs, key agreement and AEADs.

## HPKE
Supreme implements Hybrid Public Key Encryption as per [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html).
A suite is made up of a KEM, a KDF and an AEAD. The following are available:

* KEMs: `DHKEM_P256_HKDF_SHA256`, `DHKEM_P384_HKDF_SHA384`, `DHKEM_P521_HKDF_SHA512`
* KDFs: `HKDF_SHA256`, `HKDF_SHA384`, `HKDF_SHA512`
* AEADs: `AES_128_GCM`, `AES_256_GCM`, `CHACHA20POLY1305`

The X25519 and X448 KEMs are declared but unsupported: they throw `UnsupportedCryptoException`.
The snippet shows the base mode: the sender seals a message to the recipient's public key, and the recipient opens it using the encapsulated key:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/HpkeExamples.kt:supreme-hpke-base"
```

1. An HPKE suite made up of a KEM (DHKEM with P-256 and HKDF-SHA-256), a KDF (HKDF-SHA-256) and an AEAD (AES-128-GCM).
2. The recipient generates a key pair: `recipient.pk` is the public key, which gets published, and `recipient.sk` the private key.
3. The sender sets up a context for the recipient's public key. This yields the encapsulated key, which is sent along with the ciphertext, and the sender's context. `info` holds application-specific context bytes, which both sides must use.
4. `Seal` encrypts `message`. The associated data `aad` is authenticated, but not encrypted.
5. The recipient sets up the matching context from the encapsulated key, their private key and the same `info`.
6. `Open` decrypts the ciphertext. It needs the same associated data that was used for sealing.
7. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.

Besides the base mode, the authenticated (`SetupAuthS`/`SetupAuthR`), pre-shared key (`SetupPSKS`/`SetupPSKR`) and authenticated pre-shared key modes (`SetupAuthPSKS`/`SetupAuthPSKR`) are available, as are one-shot variants.
Refer to RFC 9180 and the [API documentation](dokka/supreme/index.html) for those. Note that a PSK must have at least 32 bytes.

!!! note
    HPKE is the vetted construction for public-key encryption of messages. Prefer it over assembling key agreement, a KDF and an AEAD yourself.

## Hash-to-Curve
Supreme also contains an implementation of [RFC 9380](https://www.rfc-editor.org/rfc/rfc9380.html) (hashing to elliptic curves and scalars) in the `RFC9380` object.
It is mainly a building block for protocols that need it, so there is no snippet here. See the [API documentation](dokka/supreme/index.html) if you need it.

## Attestation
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

    1. The `attestation { … }` block requests key attestation for the new key.
    2. The server-provided challenge, chosen unpredictably by your back-end.
    3. The `AndroidKeystoreAttestation` holds the certificate chain, with the certificate of the new key as its leaf.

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
    2. The `attestation { … }` block requests key attestation for the new key.
    3. The server-provided challenge, chosen unpredictably by your back-end.
    4. `null` if attestation could not be provided: unlike on Android, you must check for it. Signing and everything else works regardless.

    This requires a physical device that supports App Attest and an Internet connection.
    **The iOS simulator cannot attest!** It has neither a Secure Enclave nor App Attest, so the snippet runs there,
    but `attestation` is `null`.

The [feature matrix](features.md) also contains remarks on attestation. Details on the attestation format can be found in the
[API documentation](dokka/indispensable/at.asitplus.signum.indispensable/-attestation/index.html).

## Key Agreement

!!! bug inline end
    The Android OS has a bug related to key agreement in hardware. See [important remarks](features.md#android-key-agreement) on key agreement!

In general, key agreement requires one private and _n_ public values. Key distribution/exchange may happen by any means and
is not modelled in Signum.
In addition, iOS only supports ECDH key agreement, hence only ECDH key agreement with a single public value is supported.
Private key agreement material is usually generated locally (preferably in hardware), as outlined in the key generation subsection
on this matter. However, it is also possible to import an EC private key.

On iOS and Android (starting with Android&nbsp;12), key agreement is possible in hardware and can
require biometric authentication for hardware-backed keys. Custom biometric prompt text can be set
in the same manner as [for signing](#signature-creation).

!!! warning
    Keys generated using Supreme &leq;0.6.4 don't have the key agreement purpose set and cannot be used for key agreement.
    Regenerate such keys with `keyAgreement = true` in the `purposes { … }` block, if you want to use them for key agreement (see [Key Generation](#key-generation)).

!!! tip inline end
    To generate an ephemeral private value for ECDH key agreement, simply invoke `KeyAgreementPrivateValue.ECDH.Companion.Ephemeral()`.
    Every `KeyAgreementPrivateValue` comes with the corresponding public value attached. This may come in handy for testing.

Once a private and a public value have been obtained, simply call `theOneValue.keyAgreement(theOtherValue)`.
The `keyAgreement()` extension function is present on both `KeyAgreementPublicValue` and `KeyAgreementPrivateValue`, thus making it irrelevant
whether the function is invoked on the public value or on the private value.
`keyAgreement` returns the shared secret as a `ByteArray`.

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/KeyAgreementExamples.kt:supreme-ecdh-ephemeral"
```

1. Alice and Bob each generate an ephemeral EC private value on P-256. Every private value comes with its public value attached.
2. Alice combines her private value with Bob's public value...
3. ...and Bob combines his private value with Alice's public value.
4. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.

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

!!! note
    The shared secret is not a key. Everything built on top of it should come from vetted constructions (such as [HPKE](#hpke)), not from ad-hoc assembly of key agreement, KDFs and AEADs.

# Migration from JCA

You know the Java Cryptography Architecture (JCA) and want to do the same things with Signum? Every section below puts
a JCA snippet next to its Signum equivalent. Both run in the same test, on the same data, so you can trust that they
really are equivalent.

Signum does not replace the JCA on the JVM and Android: _Supreme_ runs on top of it. What changes is the shape of the
API. No more algorithm names as strings, parameter specs and `init`/`update`/`doFinal` juggling. You pick a typed
algorithm, get a signer, verifier, key or sealed box, and call one function. As a bonus, the same code runs on iOS.

!!! tip
    Call `Signum.installSupreme()` once before the first _Supreme_ operation, as described in the
    [migration guide](migration.md#startup).

## Signing and Verifying

The JCA generates a key pair, then needs one `Signature` object for signing and another one for verifying.
In Signum, a signer owns its key, and its algorithm hands you a matching verifier.

=== "JCA"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/JcaMigrationExamples.kt:migration-jca-sign-jca"
    ```

    1. Key pair generators are looked up by algorithm name.
    2. The curve goes in as a parameter spec, by its SEC name.
    3. Signing needs the algorithm name once more, plus the private key.
    4. `verify` returns `false` for an invalid signature. Every caller must remember to check it, and forgetting is silent.

=== "Signum"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/JcaMigrationExamples.kt:migration-jca-sign"
    ```

    1. An ephemeral signer generates its key pair in memory. Keys that persist are covered under [Persistent Keys](#persistent-keys).
    2. Curve and digest are typed constants, so a typo is a compile error rather than a `NoSuchAlgorithmException`.
    3. `sign` returns a signing result. `signature` is the signature itself, already decoded into a semantic class.
    4. `EcdsaAlgorithm.withSHA384` creates a verifier for the public key. `verify` returns `SignatureVerifier.Success` or
       throws `InvalidSignature`, so an invalid signature cannot slip through unnoticed.

## Choosing a JCA Provider

The JCA selects a JCA provider by name or by instance. _Supreme_ offers both, in the `jvm { }` block of the signer and
verifier configuration. Bouncy Castle plays the part here.

=== "JCA"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/JcaMigrationExamples.kt:migration-jca-bc-jca"
    ```

    1. A provider referenced by name must be registered first.
    2. The provider is referenced by its name, `"BC"`.
    3. A provider instance can be passed directly, no registration needed.

=== "Signum"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/JcaMigrationExamples.kt:migration-jca-bc"
    ```

    1. Same rule in Signum: a provider referenced by name must be registered.
    2. `JCAProviderRef.Of("BC")` references the provider by name.
    3. `JCAProviderRef.Of(…)` also takes a `java.security.Provider` instance.

Asymmetric encryption takes the provider name directly, as [RSA-OAEP](#rsa-oaep) shows.

## Converting Keys and Signatures

You do not have to migrate everything in one go. Keys, signatures and certificates convert in both directions, so
Signum and JCA code can happily work on the same material while you move over piece by piece.

```kotlin
--8<-- "at/asitplus/signum/examples/migration/JcaMigrationExamples.kt:migration-jca-interop"
```

1. `toPublicKey()` turns a JCA public key into a Signum `PublicKey`.
2. `toJcaPublicKey()` converts it back.
3. JCA ECDSA signatures are DER-encoded. `parseJCASignature` decodes them for the given algorithm.
4. `jcaSignatureBytes` encodes a signature the way the JCA expects it.
5. `toPrivateKey()` turns a JCA private key into a Signum `PrivateKey`, and `signerFor` makes it a signer.

X.509 certificates convert the same way: `toKmpCertificate()` turns a `java.security.cert.X509Certificate` into
Signum's `Certificate`, and `toJcaCertificate()` converts it back.
[Conversion from/to Platform Types](indispensable.md#conversion-fromto-platform-types) lists every conversion.

## Digests and HMAC

Digests and MACs are functions on typed constants. There is no instance to look up and nothing to initialize.

=== "JCA"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/JcaMigrationExamples.kt:migration-jca-digest-jca"
    ```

    1. A `MessageDigest` is looked up by name.
    2. A `Mac` is looked up by name and initialized with a key spec, which names the algorithm yet again.

=== "Signum"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/JcaMigrationExamples.kt:migration-jca-digest"
    ```

    1. `Digest.SHA256` computes the digest directly.
    2. `HMAC.SHA256` takes the key bytes and the message.

## AES-GCM

With the JCA, you generate the IV yourself and keep it, along with the tag length, next to the ciphertext. Get the IV
wrong once and GCM's security is gone. Signum generates the nonce for you and returns a sealed box that carries nonce,
ciphertext and tag together.

=== "JCA"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/JcaMigrationExamples.kt:migration-jca-aes-gcm-jca"
    ```

    1. An AES key generator is initialized with the key size.
    2. The IV must be random and must never repeat for the same key. **Reusing one breaks GCM completely.**
    3. Additional authenticated data must go in before the plaintext.
    4. Decryption needs the same IV, tag length and authenticated data.

=== "Signum"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/JcaMigrationExamples.kt:migration-jca-aes-gcm"
    ```

    1. The key is typed: it only works with AES-256-GCM.
    2. `encrypt` generates a fresh nonce and returns a sealed box.
    3. Authenticated data is a named argument.
    4. The sealed box carries nonce and tag, so decryption needs nothing but the key and the authenticated data.

[Symmetric Encryption](supreme.md#symmetric-encryption) covers every algorithm, and how to decrypt data that does not
arrive as a sealed box.

## RSA-OAEP

RSA-OAEP with SHA-256 is a classic source of interoperability bugs. The JCA's OAEP default uses SHA-1 for MGF1, while
most other implementations use SHA-256 throughout, so you have to spell out every parameter to match them. In Signum,
the algorithm constant fixes all of them. This example also selects Bouncy Castle by name.

=== "JCA"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/JcaMigrationExamples.kt:migration-jca-rsa-oaep-jca"
    ```

    1. Digest, mask generation function and its digest, all spelled out.
    2. Encryption takes the public key and the parameters.
    3. Decryption needs the same parameters. Miss one and you get a `BadPaddingException` and a long afternoon.

=== "Signum"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/JcaMigrationExamples.kt:migration-jca-rsa-oaep"
    ```

    1. `RSA.OAEP.SHA256` uses SHA-256 for both the digest and MGF1.
    2. `encryptorFor` binds the algorithm to a public key. `provider` selects the JCA provider by name.
    3. `decryptorFor` does the same for the private key.

Both sides speak exactly the same scheme: each decrypts what the other encrypted.

## Android: Attested Biometric Keys

The Android Keystore is a JCA provider, too, so the comparison carries over to Android. This example creates a P-384
key in the Android Keystore that comes with an attestation and needs biometric authentication for every signature.
With the JCA, unlocking the key is your job: you wrap the `Signature` in a `CryptoObject`, hand it to a
`BiometricPrompt` and wait for a callback. _Supreme_ shows the prompt itself when it signs.

=== "JCA"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/JcaAndroidMigrationExamples.kt:migration-jca-android-keygen-jca"
    ```

    1. A `KeyGenParameterSpec` describes the key: alias, purpose, curve and digest.
    2. The attestation challenge comes from your server, which finds it in the attestation later.
    3. A timeout of `0` means every single use needs authentication. `AUTH_BIOMETRIC_STRONG` allows strong biometrics
       only.
    4. The `AndroidKeyStore` provider generates the key pair.
    5. The attestation is the key's certificate chain, read back from the key store.

    Signing then needs an activity, a prompt and a callback:

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/JcaAndroidMigrationExamples.kt:migration-jca-android-sign-jca"
    ```

    1. Loads the private key from the key store and initializes a `Signature` with it.
    2. The prompt reports its result through a callback, bridged to a coroutine here.
    3. The prompt's texts and the allowed authenticators, which must match the key.
    4. The `Signature` goes to the prompt as a `CryptoObject`. Only the authenticated object can sign.
    5. Once the user is authenticated, the unlocked `Signature` signs the document.

=== "Signum"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/JcaAndroidMigrationExamples.kt:migration-jca-android"
    ```

    1. `createSigningKey` generates the key in the Android Keystore and returns a signer for it, with the same curve and
       digest as on the JCA side.
    2. The attestation challenge comes from your server.
    3. Every single use needs authentication, unless you set a `timeout`. Biometry is the only factor: the device PIN,
       pattern or password cannot unlock the key.
    4. The attestation sits right on the signer.
    5. `sign` shows the biometric prompt on the current activity and signs once the user is authenticated. No
       activity to pass, no callback to bridge.
    6. `unlockPrompt` sets the prompt's texts.

[Key Generation](supreme.md#key-generation) and [Attestation](supreme.md#attestation) list every option.

## Persistent Keys

Where JCA code loads keys from a `KeyStore`, _Supreme_ uses a signing provider. On the JVM, that is the `JKSProvider`,
backed by a `KeyStore` of your choice or by a keystore file. It creates, loads and deletes keys and hands out signers for
them. On Android and iOS, `PlatformSigningProvider` does the same with the Android Keystore and the iOS Keychain.
[Provider Initialization](supreme.md#provider-initialization) and [Key Management](supreme.md#key-management) have the
details.

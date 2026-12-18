# Migration from Apple Frameworks

You know CryptoKit and the Security framework and want to do the same things with Signum? This page maps Apple's
types to their Signum counterparts. The tables link to the pages with the examples.

On iOS, cryptography is spread across several frameworks, and they do not share types:

* **The Security framework** models keys as `SecKey` and stores them in the Keychain. Secure Enclave keys are
  `SecKey`s, too.
* **CryptoKit** has its own key type for every algorithm and curve, and separate types for software and Secure Enclave
  keys. Some of its keys, such as ML-DSA, have no `SecKey` representation at all.
* **CommonCrypto** covers the remaining primitives, such as AES-CBC.

Signum puts one abstraction over all of them. A key in software, in the Keychain or in the Secure Enclave is a
`Signer`, a public key in any of them gets a `SignatureVerifier`, and every symmetric algorithm uses the same `SymmetricKey` and
`SealedBox`. Which framework does the work underneath is our problem, not yours. And the same code runs on Android and
the JVM, too.

!!! tip
    Call `Signum.installSupreme()` once before the first _Supreme_ operation, as described in the
    [migration guide](migration.md#startup).

## Keys and Signatures

| Apple | Signum | Notes |
| --- | --- | --- |
| `P256.Signing.PrivateKey`, `P384.…`, `P521.…` (CryptoKit) | `Signer.Ephemeral { ec { … } }` | [Ephemeral keys](supreme.md#ephemeral-keys-and-ephemeral-signers). The curve is a parameter, not a type. |
| `SecureEnclave.P256.Signing.PrivateKey` (CryptoKit) | `PlatformSigningProvider.createSigningKey` with `hardware { backing = REQUIRED }` | [Key generation](supreme.md#key-generation). `PREFERRED` falls back to a software key in the Keychain. |
| `SecKeyCreateRandomKey` with Keychain attributes | `PlatformSigningProvider.createSigningKey` | Alias, purposes, Secure Enclave, accessibility and biometric protection are set in a typed DSL. |
| `SecItemCopyMatching` for a key | `PlatformSigningProvider.getSignerForKey` | [Key loading](supreme.md#key-loading). |
| `SecItemDelete` for a key | `PlatformSigningProvider.deleteSigningKey` | [Key deletion](supreme.md#key-deletion). |
| `SecKeyCreateSignature` | `Signer.sign` | One call for every key type and every backing. |
| `SecKeyVerifySignature`, `….isValidSignature(_:for:)` (CryptoKit) | `verifierFor(publicKey).verify` | Returns `SignatureVerifier.Success` or throws `InvalidSignature`. [Verification](supreme.md#signature-verification). |
| `P256.Signing.ECDSASignature` `.derRepresentation`, `.rawRepresentation` | `Signature` | Decoded into a semantic class; DER and raw encodings are representations of it. |
| `SecKey`, `SecKeyCopyExternalRepresentation`, `SecKeyCreateWithData` | `toSecKey()`, and `toPublicKey()` or `toPrivateKey()` back | [Platform interop](indispensable.md#conversion-fromto-platform-types). Private keys convert as well. |
| `SecKeyAlgorithm` constants | `SignatureAlgorithm` | `secKeyAlgorithm` and `secKeyAlgorithmPreHashed` give you the Apple constant. |
| `MLDSA65.PrivateKey`, `MLDSA87.PrivateKey` (CryptoKit) | `Signer.Ephemeral { mlDsa { … } }` | Needs _Supreme ML-DSA_ and iOS 26. See [ML-DSA](mldsa.md#signing-and-verification). |
| `SecureEnclave.MLDSA65.PrivateKey`, `SecureEnclave.MLDSA87.PrivateKey` (CryptoKit) | `PlatformSigningProvider.createSigningKey { mlDsa { … } }` | `hardware { backing }` selects the Secure Enclave, as for EC keys. Signum keeps them in the Keychain, although they are not `SecKey`s. |
| App Attest, `DCAppAttestService` | Key attestation | Binds a Secure Enclave key to a challenge. [Attestation](supreme.md#attestation). |

CryptoKit restores ML-DSA private keys from their seed only. On iOS, Signum therefore accepts the RFC 9881 `seed` and
`both` forms, but not keys that hold nothing but the expanded key.

## Example: SE Key Protected by Biometrics

!!! warning "Do not use P-256 for new keys"
    Recent events have cast doubt on the security of P-256. The NSA's
    [December 2026 advisory on the transition to post-quantum cryptography](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)
    excludes every elliptic curve other than P-384 and P-521 from national security systems, and calls for an
    immediate move to post-quantum signatures with ML-DSA-87.
    Apple documents the Secure Enclave as supporting P-256 and, from iOS 26, ML-DSA-65 and ML-DSA-87. Signum
    nevertheless creates P-384 keys in the Secure Enclave, and they work on real devices
    ([unofficially](features.md#ios-secure-enclave-keys)). For new keys, we recommend
    going one step further and using ML-DSA through the [ML-DSA add-on](mldsa.md), as this example does.

With Apple's frameworks, a Secure Enclave key that needs Face ID or Touch ID for every signature takes a few steps.
You create a `SecAccessControl` with the `.biometryCurrentSet` flag and generate a `SecureEnclave.MLDSA87.PrivateKey`
with it. That key is not a `SecKey`, so storing its data representation in the Keychain is up to you, and every
signature needs an `LAContext` carrying your prompt text. With Signum, it is one key configuration and one call:

```kotlin
--8<-- "at/asitplus/signum/examples/migration/AppleMigrationExamples.kt:migration-apple-biometric"
```

1. On iOS, `PlatformSigningProvider` is the Keychain, where Signum also keeps keys that are not `SecKey`s.
   On Android, it is the Android Keystore, so this code runs there unchanged (Android Keystore ML-DSA needs
   Android 17).
2. ML-DSA-87 is the parameter set CNSA 2.0 requires. It needs `at.asitplus.signum:supreme-mldsa`, a call to
   `Signum.installSupremeMlDsa()` and iOS 26.
3. `REQUIRED` creates the key in the Secure Enclave, or fails if there is none.
4. Every single use needs authentication, unless you set a `timeout`. Biometry is the only factor: the device
   passcode cannot unlock the key. As with `.biometryCurrentSet`, enrolling a new fingerprint or face invalidates it.
5. `sign` shows the system prompt and signs once the user is authenticated.
6. `unlockPrompt` sets the prompt's text.

## Digests, MACs and Key Derivation

| Apple | Signum | Notes |
| --- | --- | --- |
| `SHA256.hash(data:)`, `SHA384`, `SHA512` (CryptoKit) | `Digest.SHA256.digest(…)` | [Digest calculation](supreme.md#digest-calculation). |
| `HMAC<SHA256>.authenticationCode(for:using:)` | `HMAC.SHA256.mac(key, data)` | [HMAC calculation](supreme.md#hmac-calculation). |
| `HKDF<SHA256>.deriveKey(…)` | `HKDF` | [Key derivation](supreme.md#key-derivation-key-stretching). |
| `CCKeyDerivationPBKDF` (CommonCrypto) | `PBKDF2` | Same section. |

## Encryption and Key Agreement

| Apple | Signum | Notes |
| --- | --- | --- |
| `SymmetricKey` (CryptoKit) | `SymmetricKey` | Typed: a key is bound to its algorithm, and a key with a dedicated MAC key carries both. |
| `AES.GCM.seal`, `AES.GCM.open` | `SymmetricEncryptionAlgorithm.AES_….GCM`, `encrypt`, `decrypt` | [Symmetric encryption](supreme.md#symmetric-encryption). |
| `ChaChaPoly.seal`, `ChaChaPoly.open` | `SymmetricEncryptionAlgorithm.ChaCha20Poly1305` | The same API as AES-GCM. |
| `AES.GCM.SealedBox`, `ChaChaPoly.SealedBox` | `SealedBox` | One type for every algorithm; it knows its algorithm. [Sealed boxes](supreme.md#sealed-boxes-and-decryption). |
| `CCCrypt` with AES-CBC (CommonCrypto) | `SymmetricEncryptionAlgorithm.AES_….CBC` | With HMAC, or unauthenticated behind the `HazardousMaterials` opt-in. [Algorithms](supreme.md#algorithms). |
| `AES.KeyWrap` | `SymmetricEncryptionAlgorithm.AES_….WRAP.RFC3394` | RFC 3394. |
| `SecKeyCreateEncryptedData` with RSA-OAEP | `AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA…` | [Asymmetric encryption](supreme.md#asymmetric-encryption). |
| `P256.KeyAgreement.PrivateKey.sharedSecretFromKeyAgreement` | Key agreement | Software, Keychain and Secure Enclave keys alike, given the `keyAgreement` purpose. [Key agreement](supreme.md#key-agreement). |
| `HPKE.Sender`, `HPKE.Recipient` | HPKE | NIST curves only. [HPKE](supreme.md#hpke). |

## What Has No Counterpart

A few things CryptoKit and the Security framework do have no Signum equivalent (yet):

* **Curve25519.** Signum supports neither Ed25519 nor X25519. The X25519 and X448 HPKE KEMs are declared, but unsupported.
* **Importing private keys into the Keychain.** Signum creates Keychain keys, but cannot import existing private keys
  into it ([Private Key Management](supreme.md#private-key-management)).
* **Arbitrary Keychain items.** Signum manages keys, not passwords or other generic Keychain items. Keep using the
  Security framework for those.

# Migration from Signum 3.x / Supreme 0.x

## Overview

Signum 4.0 and Supreme 1.0 open Signum to third-party extensions for algorithms, providers and platforms, with breaking changes to existing APIs. Most changes are mechanical: rename types, update imports and remove `KmmResult` handling. JOSE, certificates and PKIX, and ASN.1 have been reworked. The ASN.1 engine is now awesn1.

| 3.x / 0.x | 4 / 1 | Note |
| --- | --- | --- |
| `at.asitplus.signum:indispensable` | `at.asitplus.signum:indispensable` | Exposes awesn1 `crypto`, `oids` and `kxs-io` as API dependencies. |
| `at.asitplus.signum:indispensable-asn1` | `at.asitplus.awesn1:crypto`, `at.asitplus.awesn1:oids`, `at.asitplus.awesn1:kxs-io` | The old artefact is no longer published. _Indispensable_ brings the replacements as API dependencies. |
| `at.asitplus.signum:indispensable-oids` | `at.asitplus.awesn1:oids` | The old artefact is no longer published. |
| `at.asitplus.signum:indispensable-josef` | `at.asitplus.signum:indispensable-josef` | The old JWT and attestation payload models are removed. |
| `at.asitplus.signum:indispensable-cosef` | `at.asitplus.signum:indispensable-cosef` | The coordinates are unchanged. |
| None | `at.asitplus.signum:indispensable-pkix` | Adds typed extensions, names, attributes, trust anchors and validation interfaces. |
| `at.asitplus.signum:supreme` | `at.asitplus.signum:supreme` | `JKSProvider` is also available on Android. |

Signum 4.0 and Supreme 1.0 are built with Kotlin 2.4.21. See the [changelog](CHANGELOG.md) for the complete list of changes.

!!! tip
    Deprecated typealiases keep many old names compiling. Follow the IDE's replacement suggestions first; this guide covers everything they cannot.

<!-- migration:core:start -->

## Startup

`Signum.installSupreme()` must run before any Supreme operation. Call `Signum.installPkix()` before decoding typed PKIX values. Indispensable installs lazily; call `Signum.installIndispensable()` explicitly only when you need to register overrides in a particular order ([registration and ordering](extensibility.md#registration-and-ordering)).

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-startup"
    ```

    1. The ephemeral signer was used without an explicit setup call.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/ProviderInitExamples.kt:supreme-init"
    ```

    1. Install Supreme before its first operation; installation is idempotent.

## No More KmmResult

No Signum API returns `KmmResult` anymore. Former `KmmResult` APIs now return their value and throw on failure. Remove `getOrThrow()` and use `try` or `catching { }` when failure is expected. This affects:

* Key and algorithm conversions.
* Signer creation, private-key export, and provider key creation, loading, and deletion.
* Verifier creation and verification.
* Signing results, signature input conversion, and signing certificates and certification requests.
* JOSE codecs and COSE codecs.
* Symmetric and asymmetric encryption and decryption.
* Key derivation, MAC, and digest operations.
* Key agreement.
* HPKE operations became `suspend` (they did not return `KmmResult` before).
* Platform-specific operations, including provider key lifecycle calls.

This applies throughout Signum: no Signum API returns `KmmResult` anymore.

## Renamed Types

The redundant `Crypto` prefixes are gone, and keys, signatures, and algorithms are interfaces that allow provider-defined implementations. Concrete key, signature, and signature-algorithm types moved to `at.asitplus.signum.indispensable.sign`; several deprecated aliases remain to ease migration.

| 3.x / 0.x | 4 / 1 | Deprecated alias remains |
| --- | --- | --- |
| `CryptoPublicKey` | `PublicKey` | Yes |
| `CryptoPublicKey.EC` / `.RSA` | `EcdsaPublicKey` / `RsaPublicKey` | Yes, as `PublicKey.EC` / `.RSA` |
| `CryptoPrivateKey` | `PrivateKey` | Yes |
| `CryptoPrivateKey.EC` / `.RSA` | `EcdsaPrivateKey` / `RsaPrivateKey` | Yes, as `PrivateKey.EC` / `.RSA` |
| `CryptoPrivateKey.WithPublicKey<T>` | `PrivateKey.WithPublicKey` | No |
| `CryptoSignature` | `Signature` | Yes |
| `CryptoSignature.EC` / `.RSA` | `EcdsaSignature` / `RsaSignature` | Yes, as `Signature.EC` / `.RSA` |
| `SignatureAlgorithm` in `…indispensable` | `SignatureAlgorithm` in `…indispensable.sign` | No; update the import |
| `SignatureAlgorithm.ECDSA` / `.RSA` | `EcdsaAlgorithm` / `RsaAlgorithm` | Yes |
| `SignatureAlgorithm.ECDSAwithSHA256/384/512` | `EcdsaAlgorithm.withSHA256/384/512` | Yes |
| `SignatureAlgorithm.RSAwithSHA…` | `RsaAlgorithm.withSHA…and…Padding` | Yes |
| `RSAPadding` for signatures | `RsaAlgorithm.Padding` | No |
| Supreme `Signer` | `indispensable.sign.Signer` | Yes, in `…supreme.sign` |
| Supreme `Verifier` | `SignatureVerifier` | No |
| `Verifier.EC` / `.RSA` | `EcdsaVerifier` / `RsaVerifier` | Yes, as `SignatureVerifier.ECDSA` / `.RSA` |
| `SignatureResult` | `indispensable.sign.SignatureResult` | Yes, in Supreme |
| `UserInitiatedCancellationReason` | `UserInitiatedCancellation` | No |
| Supreme `InvalidSignature` | `indispensable.sign.InvalidSignature` | Yes |
| `SignatureInput` / `SignatureInputFormat` in Supreme | Same names in `indispensable.sign` | No; update the import |
| `X509SignatureAlgorithm` and its conversion helpers | `SignatureAlgorithm.asn1` / `SignatureAlgorithm.fromAsn1(…)` | No |
| `Digest` enum | `Digest` interface and `WellKnownDigest` | No; constants such as `Digest.SHA256` remain |
| `MessageAuthenticationCode` / `HMAC` | Open `MessageAuthenticationCode` / class `HMAC` in `…indispensable.mac` | No |
| `HKDF` / `PBKDF2` / `KDF` enums and sealed type | Data classes for `HKDF` / `PBKDF2`; open `KDF` interface | No |
| `DataIntegrityAlgorithm` | Use `SignatureAlgorithm` or `MessageAuthenticationCode` | No |
| `SpecializedCryptoPublicKey` / `toCryptoPublicKey()` | `SpecializedPublicKey` / `toPublicKey()` | Yes; deprecated alias and member remain |
| `CryptoPrivateKey.fromIosEncoded(…)` | `SecKeyRef?.toPrivateKey()` | Deprecated throwing `PrivateKey.WithPublicKey.fromIosEncoded` remains |
| `EncryptedPrivateKey` | awesn1 `EncryptedPrivateKeyInfo` | No |
| `CryptoSignature.RawByteEncodable` / `.NotRawByteEncodable` / `.rawByteArray` | `Signature.joseBytes` / `.coseBytes`; algorithm-specific raw-byte properties | No |
| `CryptoSignature.EC.fromRawBytes` / `.parseFromJca` | `EcdsaSignature.DefiniteLength.fromP1363Bytes` / `.fromRawSignatureValue` | Deprecated methods remain for some names |
| `CryptoSignature.CryptoSignatureSerializer` | No kotlinx-serialization replacement; keys and signatures are not serializable | No |
| `SignatureAlgorithm.RSA(digest, padding)` | `RsaAlgorithm` and its `Parameters.Pkcs1Padded` / `.PssPadded` | Yes, deprecated nested alias remains |
| `SignatureAlgorithm.entries` | Provider-backed `Set<SignatureAlgorithm>` | Not applicable |
| `SignatureAlgorithm.preHashedSignatureFormat` extension | `SignatureAlgorithm.preHashedSignatureFormat` member | No |
| `X509SignatureAlgorithm` and its helper types | Use `SignatureAlgorithm` with `.asn1` / `fromAsn1(…)` | No |
| `ECCurve` enum | Open `ECCurve` and `ShortWeierstrassCurve` interfaces | No |
| `ECCurve.entries` / `values()` / `valueOf()` / `ordinal` | Provider-backed `Set` entries; `valueOf(name)` remains; `values()` and `ordinal` are gone | Partial; `name` and `valueOf` remain |
| `ECCurve.jwkName` | JOSE `JwkCurveSerializer` for built-in curve names | No |
| Nullable `ECCurve.withOid(…)` | Non-null `ECCurve.withOid(…)`, which throws when unknown | No |
| `ECPoint` sealed class and nested point classes | `ShortWeierstrassCurve.Point`; `ECPoint` is now a marker interface | No |
| `ECPoint` arithmetic receivers | Same operations on `ShortWeierstrassCurve.Point` | No |
| JCA `Digest.jcaName` and related public extensions | Internal mappings; use `Digest.getJCAMessageDigestInstance(…)` | No |
| `HMAC.entries` / `byOID` / `invoke(Digest)` | `HMAC` class with constants and `byDigest(WellKnownDigest)` | No |
| `AsymmetricEncryptionAlgorithm` sealed interface | Open `Identifiable` interface, allowing provider-defined algorithms | No |
| Attestation certificate chains and public keys using legacy types | `Certificate` and `PublicKey`; iOS client data uses a custom versioned serializer | No |
| `CryptoException` | `UnsupportedCryptoException` and `CryptoOperationFailed` with standard exception superclasses | No |
| `KnownOIDs` in the old ASN.1 module | `at.asitplus.awesn1.KnownOIDs` | No |
| Supreme `Verifier.EC` / `.RSA` implementations | `EcdsaVerifier` / `RsaVerifier` interfaces | Deprecated `SignatureVerifier.ECDSA` / `.RSA` aliases remain |
| `PlatformVerifier`, `KotlinVerifier`, and their configuration | Provider selection through `VerifierConfiguration` | No |
| `SignatureAlgorithm.verifierFor(…)` in Supreme | `indispensable.sign.verifierFor(…)` returning `SignatureVerifier` | Deprecated `platformVerifierFor` forwards to it |
| `Signer.makeVerifier` / `makePlatformVerifier` | `makeVerifier` with `VerifierConfiguration`; `makePlatformVerifier` was removed | No |
| `SignatureAlgorithm.signerFor(CryptoPrivateKey…)` | `signerFor(PrivateKey.WithPublicKey)` returning `Signer.WithExportableKey` | No |
| `EphemeralKey` and its `signer()` / `exportPrivateKey()` | `Signer.Ephemeral` creates one signer; export its key to use it with other algorithms | No |
| `EphemeralSigningKeyConfiguration` and related legacy configuration types | `EphemeralSignerConfiguration` in the DSL package | No |
| `SignatureResult.Error` and its conversion helpers | `SignatureResult.Success` / `.Failure`; unexpected failures throw | Supreme `SignatureResult` typealias remains |
| `UserInitiatedCancellationReason` | `UserInitiatedCancellation` | No alias for the old name |
| Supreme `SignatureInput` / `SignatureInputFormat` | Same types in `indispensable.sign` | No |
| `Signer.sign(TbsCertificate/TbsCertificationRequest)` in Supreme | Same suspend operations in `indispensable.sign`, returning `Certificate` / `CertificationRequest` | No |
| Signing-provider types in `…supreme.os` | Same types and packages, with unwrapped results | Not applicable |
| `JKSProvider` on JVM only | `JKSProvider` on JVM and Android | Not applicable |
| Platform signers' `exportPrivateKey()` | Removed; platform signers are not `WithExportableKey` | No |
| Supreme `Digest.digest`, `MessageAuthenticationCode.mac`, `KDF.deriveKey`, and key agreement | Suspending operations in `indispensable.digest`, `.mac`, `.kdf`, and `.agree` | No |
| `KeyAgreementPrivateValue.ECDH.Ephemeral(…)` returning `KmmResult` | Suspending factory returning the ECDH value directly | No |

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-renames"
    ```

    1. The public key type carried the `Crypto` prefix and the EC implementation was nested.
    2. The example obtained a legacy EC public key from a signer.
    3. ECDSA with SHA-256 was a nested `SignatureAlgorithm` variant.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationExamples.kt:migration-renames"
    ```

    1. Use the concrete public-key type from `indispensable.sign`.
    2. Use `EcdsaAlgorithm` for the concrete signature algorithm.

## Moved Packages

Most moved types follow the package boundaries below. ASN.1 engine types moved to awesn1; the package-level OID properties also need new imports.

| Old package | New package | Types |
| --- | --- | --- |
| `…indispensable` | `…indispensable.sign` | `SignatureAlgorithm`, `SpecializedSignatureAlgorithm`, `CryptoPublicKey.EC/RSA`, `CryptoPrivateKey.EC/RSA`, `CryptoSignature.EC/RSA`; `RSAPadding` becomes `RsaAlgorithm.Padding` |
| `…supreme.sign` | `…indispensable.sign` | `Signer`, `SignatureInput`, `SignatureInputFormat`, `SignatureResult`, `UserInitiatedCancellation`, `UnlockFailed`, `InvalidSignature`, `verifierFor`, `signerFor`, `makeVerifier` |
| `…supreme` | `…indispensable.sign` | Signing extensions for `TbsCertificate` and `TbsCertificationRequest` |
| `…supreme.hash` | `…indispensable.digest` | `Digest.digest(…)` |
| `…indispensable` | `…indispensable.digest` | `Digest` and `WellKnownDigest` |
| `…indispensable` / `…supreme.mac` | `…indispensable.mac` | `MessageAuthenticationCode`, `SpecializedMessageAuthenticationCode`, `HMAC`, `mac(…)` |
| `…supreme.kdf` | `…indispensable.kdf` | `KDF.deriveKey(…)`; `HKDF.expandStep` and `extractStep` stay in Supreme |
| `…indispensable` / `…supreme.agree` | `…indispensable.agree` | `KeyAgreementPrivateValue`, `KeyAgreementPublicValue`, `UsableECDHPrivateValue`, `keyAgreement(…)`; `ECDH.Ephemeral(…)` stays in `…supreme.agree` |
| `…supreme.dsl` | `at.asitplus.signum.dsl` | `DSL`, `DSLConfigureFn`, `FeaturePreference`, `REQUIRED`, `PREFERRED`, `DISCOURAGED` |
| `…supreme.os` / `…supreme.sign` | `at.asitplus.signum.dsl` | Signer, signing-provider, platform, Android, and iOS configuration types |
| `…supreme.sign` | `at.asitplus.signum.dsl` | `EphemeralSignerConfiguration`; `EphemeralSigningKeyConfiguration` was removed |
| (new) | `at.asitplus.signum.dsl` | `InMemorySignerConfiguration`, `VerifierConfiguration`, `JVMEphemeralConfiguration`, `JCAProviderRef`, and platform signer configurations |
| `at.asitplus.signum.indispensable.asn1` | `at.asitplus.awesn1` | ASN.1 values, OIDs, tags, bit sets, and identifiers |
| `…indispensable.asn1.encoding` | `at.asitplus.awesn1.encoding` | `Asn1.Sequence` builder, `Asn1Element.parse`, and ASN.1 encoding helpers |
| `…indispensable.asn1` OID properties | `at.asitplus.awesn1` | OID extension properties such as `rsaEncryption` |
| `at.asitplus.signum.Enumerable` / ASN.1 `Enumeration` | `at.asitplus.signum.Enumeration` | `Enumerable` was removed; `Enumeration<out T>` remains in Indispensable |
| `…indispensable.asn1` wire types | `at.asitplus.awesn1.crypto[.pki]` | `SubjectPublicKeyInfo`, `Pkcs8PrivateKeyInfo`, `X509Certificate`, `X509AlgorithmIdentifier`, and `X500Name` |

## Keys, Signers and Verifiers

### Ephemeral Signers

`Signer.Ephemeral` is now `suspend` and returns `Signer.WithExportableKey`.

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-ephemeral"
    ```

    1. Ephemeral signer creation returned a `KmmResult`.
    2. The EC signer configuration accepted the chosen curve and digest.
    3. The selected curve was P-384.
    4. The allowed signature digest was SHA-384.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/SignerExamples.kt:supreme-ephemeral"
    ```

    1. Ephemeral signer creation is suspending and directly returns an exportable signer.
    2. Configure the EC signer with the imported `ec` DSL accessor.
    3. The selected curve is provider-backed rather than a closed enum.
    4. The digest selects the signature hash.
    5. The same call creates an RSA signer.
    6. Configure its RSA options with the `rsa` accessor.
    7. The RSA modulus size is expressed in bits.
    8. PSS is selected as the padding.

### Signing and Verifying

`SignatureResult.Error` is gone and unexpected failures throw. `UserInitiatedCancellationReason` became `UserInitiatedCancellation`. `SignatureVerifier.verify` is `suspend` and throws `InvalidSignature` from `at.asitplus.signum.indispensable.sign` for an invalid signature.

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-sign-verify"
    ```

    1. Signing returned a `SignatureResult`.
    2. The result was inspected before reading its signature.
    3. A successful result carried the signature.
    4. A failure returned a problem to throw.
    5. Other signing errors could be represented by `SignatureResult.Error`.
    6. Verifier creation returned a `KmmResult`.
    7. Verification returned a `KmmResult`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/SignerExamples.kt:supreme-sign"
    ```

    1. Signing still returns `SignatureResult`.
    2. A successful result contains the signature.
    3. Cancellation remains a non-throwing failure result.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/SignerExamples.kt:supreme-verify"
    ```

    1. Create a verifier directly; failures are thrown.
    2. Verification is suspending.
    3. A valid signature returns `SignatureVerifier.Success`.
    4. The mismatched message is rejected.
    5. A verification that unexpectedly returns is not a rejection.
    6. Invalid signatures throw `InvalidSignature`.

### Signers from Private Keys

!!! danger "For demonstration purposes only"
    The following example loads a private key from a PEM string and creates a signer from it. This shows the API; it is not how you should obtain a signer.
    Directly handling a private key is almost always a security smell: once the key is in your process memory, it can be copied, logged or leaked.
    Prefer a key-store-backed signer (hardware-backed on Android and iOS, `JKSProvider` on the JVM).
    If all you need is a throwaway key, use an [ephemeral signer](#ephemeral-keys-and-ephemeral-signers) instead.

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-privkey-signer"
    ```

    1. The private key was passed through as a key with its public key attached.
    2. `signerFor` returned a `KmmResult`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/SignerExamples.kt:supreme-privkey-signer"
    ```

    1. Import a private key with its public key attached.
    2. `signerFor` now returns a signer directly and throws on failure.

### Exporting Private Keys

!!! warning "Exporting private keys is a security smell"
    Exported private key material is no longer protected by the platform: whoever holds the bytes holds the key.
    Prefer keys that never leave the secure hardware or key store they were created in, and design your protocols so that they never need to export them.
    Export only ephemeral keys, and only when you have a concrete reason to.

Export is available only on `Signer.WithExportableKey`; platform-key-store signers cannot export. `exportPrivateKey()` is suspending and carries the `SecretExposure` opt-in.

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-privkey-export"
    ```

    1. Exporting a key returned a `KmmResult`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/SignerExamples.kt:supreme-privkey-export"
    ```

    1. Create an ephemeral signer.
    2. Exporting its key requires `SecretExposure` opt-in.
    3. The exported key can be used to create a signer for another algorithm.
    4. The assertion demonstrates that both signers use the same public key.

### Platform Key Stores

Provider names and creation, loading, and deletion calls are unchanged; their results are now returned directly and failures are thrown. `JKSProvider` is available on Android as well as the JVM.

#### JVM

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyJvmKeyStoreExamples.kt:legacy-keygen-jvm"
    ```

    1. Key creation returned a `KmmResult`.
    2. The JKS configuration used the imported `ec` DSL accessor.
    3. The selected digest constrained the key's signing configuration.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/JksProviderExamples.kt:supreme-keygen-jvm"
    ```

    1. Key creation returns the signer directly.
    2. Configure the key through the `ec` DSL accessor.
    3. The allowed digest is part of the key configuration.
    4. A password may protect the private key in the keystore.
    5. The certificate validity period is configurable.
    6. RSA keys can be created through the same provider.

Key loading and deletion use the same calls without `KmmResult`.

#### Android

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyAndroidExamples.kt:legacy-keygen-android"
    ```

    1. Android key creation returned a `KmmResult`.
    2. The configuration selected an EC key.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/AndroidKeyStoreExamples.kt:supreme-keygen-android"
    ```

    1. Android key creation returns a signer directly.
    2. The configuration selects an EC key.
    3. Signing and key agreement can be enabled as key purposes.
    4. Hardware and user-protection settings are configured through imported DSL accessors.
    5. StrongBox preference is configured here.
    6. Authentication factors and timeout are configured here.

Key loading and deletion use the same calls without `KmmResult`.

#### iOS

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyIosExamples.kt:legacy-keygen-ios"
    ```

    1. Key creation returned a `KmmResult`.
    2. The configuration selected an EC key.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/IosKeychainExamples.kt:supreme-keygen-ios"
    ```

    1. iOS key creation returns a signer directly.
    2. The configuration selects an EC key.
    3. Signing and key agreement can be enabled as key purposes.
    4. Hardware and user-protection settings are configured through imported DSL accessors.
    5. Availability controls when the key is usable.
    6. Authentication factors and timeout are configured here.

Key loading and deletion use the same calls without `KmmResult`.

### EphemeralKey

`EphemeralKey` was removed. Create a separate `Signer.Ephemeral` for each algorithm, or export the private key from one exportable ephemeral signer and call `signerFor` for each additional algorithm. Exporting has the [security implications described above](#exporting-private-keys).

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-ephemeralkey"
    ```

    1. An `EphemeralKey` held key material for reuse.
    2. It created a signer for the requested algorithm.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationExamples.kt:migration-ephemeralkey"
    ```

    1. Create one ephemeral signer.
    2. Export its private key with the required opt-in.
    3. Create another signer from that key for the second algorithm.

### Verifier Configuration

`PlatformVerifier`, `KotlinVerifier`, and their configuration types were removed. Verifier choice is provider-based. Configure a JVM provider with `VerifierConfiguration`, for example `jvm { provider = JCAProviderRef.Of("BC") }`.

### DSL Imports

DSL types moved to `at.asitplus.signum.dsl`. The accessors `ec`, `rsa`, `hardware`, `purposes`, `attestation`, `protection`, `factors`, `signer`, `unlockPrompt`, and `jvm` are extension properties; import each accessor you use.

### Suspending Operations

The following operations became `suspend`:

* `Signer.Ephemeral` and `Signer.WithExportableKey.exportPrivateKey()`.
* `Signer.sign(TbsCertificate)` and `Signer.sign(TbsCertificationRequest)`.
* `SignatureVerifier.verify` and `SignatureInput.convertTo`.
* `Signer.trySetupUninterruptedSigning` and platform signing-provider setup.
* `Digest.digest`, `MessageAuthenticationCode.mac`, and `KDF.deriveKey`.
* ECDH `keyAgreement` operations and `KeyAgreementPrivateValue.ECDH.Ephemeral`.
* All HPKE operations, including KDF, KEM, AEAD, context, setup, seal, open, and export operations. Custom HPKE implementations must also add `suspend` to the affected methods.

## Algorithms, Curves and Entries

`Enumerable` was removed. `Enumeration<out T>.entries` is now a `Set` of currently known values, including registered providers' contributions; it is not an exhaustive closed list. Digests are represented by the `Digest` interface and the built-in `WellKnownDigest` types, so exhaustive `when` expressions over digests no longer work. HMAC and KDF types are open/provider-extensible, and their former enum iteration APIs were removed.

`ECCurve` is an open interface, not an enum. Replace exhaustive `when` branches with `is` checks or identity checks such as `curve === ECCurve.SECP_256_R_1`. Curve entries can include provider-defined curves; `values()`, `ordinal`, and `of(bits)` are gone. Signature algorithms are open as well: use `EcdsaAlgorithm`/`RsaAlgorithm` and type or identity checks instead of enum-style exhaustive handling. Block-cipher modes are interfaces with `friendlyName` and `acronym`; enum-only members such as `values()`, `valueOf()`, `ordinal`, and `name` are gone.

`entries` is a `Set` for `SignatureAlgorithm`, `EcdsaAlgorithm`, `RsaAlgorithm`, `ECCurve`, `WellKnownDigest`, `RSAPadding`, `JwsAlgorithm`, `JweAlgorithm`, `CoseAlgorithm`, `SymmetricEncryptionAlgorithm`, and `BlockCipher.ModeOfOperation`.

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-algorithms"
    ```

    1. Digest enum entries represented the full built-in set.
    2. `when` over the curve enum was exhaustive.
    3. The P-256 branch selected its label.
    4. The P-384 branch selected its label.
    5. The P-521 branch selected its label.
    6. ECDSA was a nested `SignatureAlgorithm` data class.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationExamples.kt:migration-algorithms"
    ```

    1. `WellKnownDigest.entries` lists the built-in digests.
    2. Built-in curve constants remain available.
    3. Identity checks work for built-in curves without assuming the interface is closed.
    4. Construct an ECDSA algorithm directly.

## Encryption, MACs, Digests and Key Derivation

Symmetric types now take two algorithm parameters: `SymmetricEncryptionAlgorithm<A, I>`. `SymmetricKey<E>` and `SealedBox<E>` take the algorithm type, and `KeyType` was removed. Update explicit generic signatures and star projections accordingly. `secretKey` is now a `@SecretExposure` property returning bytes and throwing if the key does not expose raw material. HPKE operations are now `suspend`.

### Symmetric Encryption

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-sym-gcm"
    ```

    1. Generate a random AES-GCM key.
    2. Encryption returned a `KmmResult`.
    3. Decryption returned a `KmmResult`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/SymmetricExamples.kt:supreme-sym-gcm"
    ```

    1. Generate a random AES-GCM key.
    2. Encrypting returns a sealed box directly.
    3. Decrypting returns the cleartext directly.
    4. The decrypted bytes match the original message.

### Digests

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-digest"
    ```

    1. The digest operation was synchronous.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/DigestMacExamples.kt:supreme-digest"
    ```

    1. Digest operations are now suspending.
    2. The result is the SHA-256 digest of `abc`.

### MACs

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-hmac"
    ```

    1. MAC creation was a Supreme extension and returned a `KmmResult`.
    2. The key and message are passed to HMAC.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/DigestMacExamples.kt:supreme-hmac"
    ```

    1. The key is supplied as bytes.
    2. The message is supplied as bytes.
    3. MAC operations are now suspending and return bytes directly.
    4. The resulting tag matches the RFC 4231 test vector.

### Key Derivation

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-kdf-hkdf"
    ```

    1. HKDF returned a `KmmResult`.
    2. The requested output length is in bytes.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/KdfExamples.kt:supreme-kdf-hkdf"
    ```

    1. HKDF uses the selected hash and context information.
    2. Key derivation is now suspending and returns bytes directly.
    3. The result matches the RFC 5869 test vector.

### Asymmetric Encryption

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-rsa-enc"
    ```

    1. Select the RSA-OAEP SHA-256 algorithm.
    2. Encryption returned a `KmmResult`.
    3. Decryption returned a `KmmResult`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/AsymmetricEncryptionExamples.kt:supreme-rsa-enc"
    ```

    1. Select the RSA-OAEP SHA-256 algorithm.
    2. Encrypting returns bytes directly.
    3. Decrypting returns bytes directly.
    4. The decrypted bytes match the original message.

### Key Agreement

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-ecdh-ephemeral"
    ```

    1. Ephemeral ECDH key creation returned a `KmmResult`.
    2. The second peer used the same curve.
    3. Key agreement returned a `KmmResult`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/supreme/KeyAgreementExamples.kt:supreme-ecdh-ephemeral"
    ```

    1. Create an ephemeral ECDH private value.
    2. Derive a shared secret from the peer's public value.
    3. Both peers derive the same secret.
    4. The equality check confirms the shared secret.

<!-- migration:core:end -->

<!-- migration:asn1pkix:start -->

## ASN.1 and awesn1

### Keys: DER, PEM and TLV

### Algorithm Identifiers

### Embedding in ASN.1 Structures

### Certificates

## Certificates, CSRs and PKIX

### Creating Certificates

### Certification Requests

### Extensions

### Names

<!-- migration:asn1pkix:end -->

<!-- migration:jc:start -->

## JOSE (Indispensable Josef)

### Headers

### Signing

### Parsing

### JWT Claims

### JSON Web Keys

## COSE (Indispensable Cosef)

### Creating COSE_Sign1

### Verifying COSE_Sign1

### Header Parameters

### COSE Keys

<!-- migration:jc:end -->

<!-- migration:core:start -->

## Serialization Details

`Base64Strict` and `Base64UrlStrict` no longer accept lenient input: decoding no longer ignores padding, character-set, or line-break irregularities. `InstantLongSerializer` now decodes every JSON and CBOR NumericDate representation allowed by RFC 7519 and RFC 8392, including fractions and exponents; decoded fractional seconds are retained, while encoding still writes whole seconds. Non-finite or out-of-range values throw `SerializationException`. `ECCurveSerializer` and `ECPointSerializer` were removed, as was `ListSerializerTemplate`; certificate-chain serializers now delegate to `ListSerializer`. `IosHomebrewAttestation.ClientData` writes version 2 with a DER public key for unsupported legacy key forms, while continuing to decode the legacy form.

## Platform Notes

* Signum 4.0 and Supreme 1.0 are built with Kotlin 2.4.21 and use nested typealiases throughout their API.
* On Android, a throwing `initKeyGenSpec` is treated as a provider decline. Failed key generation rolls back created entries; StrongBox behaviour from Supreme 0.16.0 is unchanged.
* iOS Keychain continues to find and delete legacy bundle-id-tagged keys created before Supreme 0.14.0. Apps and extensions sharing an access group must coordinate concurrent creation of the same alias; failed key creation is rolled back.
* `@SignumInternals` marks declarations that are public only for technical reasons and requires an explicit opt-in. PKIX validators use `@ExperimentalPkiApi`.
* `@Throws(Throwable::class)` is added to codec and conversion functions so Swift and Objective-C callers can observe thrown failures.

## Dependency Updates

The following consumer-visible dependencies were updated:

* Kotlin 2.4.21
* Bouncy Castle 1.87
* kotlinx.serialization 1.13.0
* kotlinx-io 0.9.3
* multibase 1.4.1
* bignum 0.4.0

<!-- migration:core:end -->

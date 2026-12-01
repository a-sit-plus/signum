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

Signum's ASN.1 engine became [awesn1](indispensable-asn1.md) and moved from `at.asitplus.signum.indispensable.asn1` to `at.asitplus.awesn1`. Semantic types no longer encode themselves with methods such as `encodeToDer()`, `encodeToTlv()` and `encodeToPEM()`, or decode themselves with `decodeFromDer()` and related methods. Instead, `X.fromAsn1(…)` accepts DER bytes, PEM text or an awesn1 model, and `x.asn1.toDer()`, `.toPem()` and `.toTlv()` encode; `toPem()` exists only for PEM-capable types. See [ASN.1 and awesn1](indispensable-asn1.md) for the full details.

### Keys: DER, PEM and TLV

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/asn1/LegacyAsn1Examples.kt:legacy-asn1-key"
    ```
    1. `legacyPublicKeyDer` and `legacyPublicKeyPem` are fixed encodings of the same public key.
    2. Decodes the key from PEM; `decodeFromPem` returned a `KmmResult`.
    3. Decodes the key from an `Asn1Element`.
    4. Encodes the key to DER bytes.
    5. Encodes the key to PEM; `encodeToPEM` returned a `KmmResult`.
    6. Encodes the key to an `Asn1Element`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/core/Asn1InteropExamples.kt:asn1-seam-pem"
    ```
    1. Encodes a public key to PEM; `.asn1.toPem()` is available for PEM-capable types.
    2. Encodes the key to DER bytes.
    3. Encodes the key to an awesn1 `Asn1Element`.
    4. Exposes the awesn1 wire representation.
    5. Decodes the key from PEM. `PublicKey.fromAsn1(…)` also accepts DER bytes, TLV and the wire representation.

### Algorithm Identifiers

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/asn1/LegacyAsn1Examples.kt:legacy-asn1-algorithm"
    ```
    1. Selects the legacy X.509 signature algorithm identifier.
    2. Encodes the identifier to an ASN.1 TLV element.
    3. Decodes the identifier from TLV.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/core/Asn1InteropExamples.kt:asn1-seam-nopem"
    ```
    1. Gets the current ECDSA-with-SHA-256 algorithm.
    2. Decodes the algorithm from DER. Algorithm identifiers have no PEM form.

### Embedding in ASN.1 Structures

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/asn1/LegacyAsn1Examples.kt:legacy-asn1-builder"
    ```
    1. Signum values implemented the legacy `Asn1Encodable` interface and could be added directly to a sequence.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/core/Asn1InteropExamples.kt:asn1-seam-builder"
    ```
    1. Converts the Signum key to an awesn1 `Asn1Element` before adding it to the sequence.

### Certificates

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/asn1/LegacyAsn1Examples.kt:legacy-asn1-certificate"
    ```
    1. `legacyCertificatePem` is a fixed certificate fixture; PEM decoding returned a `KmmResult`.
    2. Decodes the same certificate from DER bytes.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/core/CertificateExamples.kt:core-cert-parse"
    ```
    1. Decodes a certificate from PEM with `Certificate.fromAsn1(…)`; it returns the value directly.

## Certificates, CSRs and PKIX

The new `indispensable-pkix` module provides typed extensions, names and attributes, trust anchors and validation interfaces. Call `Signum.installPkix()` before parsing certificates, CSRs, extensions or names when you need typed PKIX values; without it, values remain generic. These types and trust or validation interfaces had no counterpart in Signum 3.x / Supreme 0.x.

| 3.x / 0.x | 4 / 1 |
| --- | --- |
| `X509Certificate` encoded and decoded itself; its constructor accepted a TBS certificate, an X.509 signature algorithm description and a signature. | `Certificate(tbsCertificate, signatureValue)` carries the certificate and source representation. |
| `TbsCertificate` used a `ByteArray` serial, `X509SignatureAlgorithmDescription`, lists of RDNs, `Asn1Time` values and `CryptoPublicKey`; it also had `version`, `issuerUniqueID` and `subjectUniqueID` fields. | `TbsCertificate` uses a `BigInteger` serial, `SignatureAlgorithm`, `Name`, `kotlin.time.Instant` and `PublicKey`; it has no `version`, `rawPublicKey` or `decodedPublicKey`. |
| `Pkcs10CertificationRequest(tbsCsr, algorithm, signature)` represented a request. | `CertificationRequest(tbsCsr, signatureAlgorithm, signatureValue)` represents a request. |
| `TbsCertificationRequest` used a version, a list of RDNs, a public key and `Pkcs10CertificationRequestAttribute`s. | `TbsCertificationRequest` uses a `Name`, `PublicKey` and `CsrAttribute`s, with a convenience constructor for requested extensions. |
| `Pkcs10CertificationRequestAttribute` represented request attributes. | `CsrAttribute` is the interface; `ExtensionRequest` represents requested extensions. |
| `X509CertificateExtension(oid, critical, value)` held an untyped ASN.1 value. | `CertificateExtension` is typed where a provider is installed; unknown values are retained as `CertificateExtension.Unknown`. |
| `CertificateChain` was a list of `X509Certificate`s, with `.leaf` and `.root`. | `CertificateChain` is a list of `Certificate`s, with `.leaf` and `.root`. |
| Subject and issuer names were `List<RelativeDistinguishedName>`; an RDN held a list of attributes. | `Name` contains the RDNs and supports RFC 2253 parsing and formatting; an RDN holds a set of attributes. |
| `AttributeTypeAndValue` was a sealed class with `CommonName`, `Country`, `Organization`, `OrganizationalUnit` and `Other`. | `AttributeTypeAndValue` is an interface; typed attributes such as `CommonName`, `Country` and `Organization` are in `indispensable-pkix`. |
| `AlternativeNames` exposed separate collections of DNS names, email addresses, URIs, IP addresses and other names. | `AlternativeNames` contains `GeneralName`s; PKIX supplies typed names such as `DNSName`, `RFC822Name`, `UriName` and `IPAddressName`. |
| `SubjectAltNameImplicitTags`, `Asn1BitStringSerializer` and `ListSerializerTemplate` were Signum helpers. | Those helpers are removed; awesn1 provides `X509GeneralName`, and kotlinx.serialization provides `ListSerializer`. |
| JCA conversions used `X509Certificate.toJcaCertificate()` and `java.security.cert.X509Certificate.toKmpCertificate()`. | `Certificate.toJcaCertificate()` and `java.security.cert.Certificate.toKmpCertificate()` convert the current type. |

### Creating Certificates

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/pkix/LegacyPkixExamples.kt:legacy-cert-create"
    ```
    1. The old TBS model used a byte-array serial, algorithm description, RDN lists, `Asn1Time` and `CryptoPublicKey`.
    2. `sign(tbs)` returned a `KmmResult`; `getOrThrow()` extracted the certificate.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationPkixExamples.kt:migration-cert-create"
    ```
    1. The current TBS model uses a `BigInteger` serial, `SignatureAlgorithm`, `Name`, `Instant` and `PublicKey`.
    2. Signing is suspending and returns the certificate directly; unexpected failures throw.

### Certification Requests

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/pkix/LegacyPkixExamples.kt:legacy-csr-create"
    ```
    1. The old request used a list of RDNs and the public key.
    2. `sign(tbs)` returned a `KmmResult`; `getOrThrow()` extracted the request.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationPkixExamples.kt:migration-csr-create"
    ```
    1. The TBS request uses a `Name` and `PublicKey`; the convenience constructor accepts requested extensions.
    2. Signing returns the `CertificationRequest` directly.

### Extensions

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/pkix/LegacyPkixExamples.kt:legacy-cert-extensions"
    ```
    1. Decodes the fixed certificate fixture from PEM.
    2. Names the basic constraints extension by its OID.
    3. Searches the raw extension list by OID; the result was an untyped `X509CertificateExtension`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/pkix/PkixExamples.kt:pkix-ext-read"
    ```
    1. Reads the leaf certificate from a PEM chain.
    2. Looks up the typed `KeyUsage` extension.
    3. Looks up the typed `BasicConstraints` extension.

### Names

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/pkix/LegacyPkixExamples.kt:legacy-names"
    ```
    1. A distinguished name was a list of RDNs.
    2. `CommonName` held an ASN.1 string value.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/pkix/PkixExamples.kt:pkix-dn-rfc2253"
    ```
    1. Parses an RFC 2253 string into a `Name` of typed attributes.
    2. Writes the name back as an RFC 2253 string.
    3. Collects the `CommonName` attributes.
    4. Reads the typed country attribute.

!!! tip "New in Signum 4"
    `indispensable-pkix` also adds [`TrustAnchor` and `TrustStore`](indispensable-pkix.md#trust-anchors-and-trust-stores) and [certificate validation interfaces](indispensable-pkix.md#validation-interfaces). These have no legacy counterpart.

<!-- migration:asn1pkix:end -->

<!-- migration:jc:start -->

## JOSE (Indispensable Josef)

In Signum 3.x, `JwsHeader` was a data class; in Signum 4, it is an interface that an application implements. Decoded views (`JwsCompact`, `JwsFlattened` and `JwsGeneral`) are now separate from their raw wire forms (`JwsRaw` and each form's `.Raw` type). Signing now goes through `JwsSigner`. `JwsSigned`, `JsonWebToken` and the JWT and attestation models were removed.

| 3.x | 4 |
|---|---|
| `JwsSigned<P>(header, payload, signature, plainSignatureInput)`; `JwsSigned.deserialize(…)` returned `KmmResult`; `serialize()` emitted compact form | `JwsCompact<H, P>` holds a typed header, payload, `Signature`, input and raw form; use `toString()` for compact form |
| `JWS` (`plainPayload`, `getPayload`, `SerialNames`, `JwsSerializer`) | `JwsRaw` keeps the wire-level members; source file renamed from `Jws.kt` to `JwsRaw.kt` |
| `JwsCompact` combined wire fields and typed values (`plainProtectedHeader`, `plainPayload`, `plainSignature`, `jwsHeader`, `signature`, `signatureInput`) | `JwsCompact.Raw` is the wire object; `JwsCompact<H, P>` is its typed view |
| `JwsFlattened` combined wire fields and typed values | `JwsFlattened.Raw` is the wire object; `JwsFlattened<H, P>` is its typed view |
| `JwsGeneral` exposed `signatureElements`, `jwsHeaders`, `signatures`, `signatureInputs` and `appendSignature(JwsFlattened)` | `JwsGeneral.Raw` and `JwsGeneral<H, P>` expose the wire form and typed view; `Raw.appendSignature` takes `JwsFlattened.Raw` |
| `SignatureElement` exposed `jwsHeader`, `unprotectedHeader: JwsHeader.Part?` and `protectedHeader` | `unprotectedHeader` is a `JsonObject?`; use `.typed` to decode a typed view |
| `JwsHeader` was the data class containing the standard header fields, including timestamps and attestation fields; `publicKey` was derived from the JWK | `JwsHeader` is an interface; implement it with a serializable data class. It retains the standard fields listed in its API, including `crit`; use `jsonWebKey?.toPublicKey()` for the key |
| `JwsHeader.Part`, `fromParts`, `toPart` and protected-header constructor parameters | `JwsHeaderWrapped<H>` combines the typed header with protected and unprotected JSON; use its constructors and `fromParts` / `fromJsonObjects` |
| `JwsTyped<J, P>` wrapped a `JWS`; the `JWS.typed()` extension was declared with generic parameters `<P, J : JWS>` and returned `JwsTyped<J, P>` | `JwsTyped<J, H, P>` is a sealed typed view; call `typed<H, P>()` on a raw concrete form |
| `JwsCompactTyped<P>`, `JwsFlattenedTyped<P>`, `JwsGeneralTyped<P>` | `JwsCompact<H, P>`, `JwsFlattened<H, P>`, `JwsGeneral<H, P>` |
| `JwsProtectedHeaderSerializer` | Removed |
| `JwsHeader.publicKey`, `keyAttestationParsed`, `verifierAttestationParsed` | Removed from the interface; use `header.jsonWebKey?.toPublicKey()` for the key |
| `JsonWebToken` and the JWT attestation models | Removed; implement `JwtPayload` with an application claims type and use `JwtClaimNames` |
| `CryptoPublicKey.jwkId` | `PublicKey.jwkId` and `SymmetricKey<*>.jwkId` |
| `JsonWebKey.toCryptoPublicKey()` / `CryptoPublicKey.toJsonWebKey()` | `JsonWebKey.toPublicKey()` / `PublicKey.toJsonWebKey()`; conversion returns a value or throws |
| `JsonWebKey.curve` used `ECCurveSerializer` | Use `JwkCurveSerializer`; supported curves are P-256, P-384 and P-521, and unsupported custom curves fail during encoding |
| `JwsAlgorithm.Signature.algorithm` lived on the sealed base type | The algorithm is on `.EC` and `.RSA` subclasses; ES256 is curve-bound to P-256 and compare algorithms with `equalsCryptographically` |
| JOSE algorithms implemented `Enumerable`; `entries` was `Iterable`, `List` or `Collection` | Enumeration markers were removed; `entries` is a `Set` of currently known values |
| `JwsAlgorithm.Signature.ES256.algorithm` was `SignatureAlgorithm.ECDSAwithSHA256` | It is `EcdsaAlgorithm(SHA256, SECP_256_R_1)` |
| `JweAlgorithm.Symmetric.algorithm` had three symmetric type parameters | `SymmetricEncryptionAlgorithm` has two type parameters |
| `JweEncrypted.deserialize` returned `KmmResult`; `JweEncryptedSerializer` lived in `ConfirmationClaim.kt` | Deserialization returns a value or throws; `JweEncryptedSerializer` has its own file |
| `JweEncryption.text` | Deprecated alias retained; use `JweEncryption.identifier` |
| `JwsTyped(protectedHeader, payload, signer)` or `JwsCompact(protectedHeader, payload, signer)` constructed signed output | `JwsSigner(signers).signCompact(header, payload)` returns `JwsCompact<H, P>` |
| `JwsTyped(protectedHeader, unprotectedHeader, payload, signer)` or `JwsFlattened(protectedHeader, unprotectedHeader, payload, signer)` | `JwsSigner(signers).signFlattened(header, payload, unprotectedHeaderMembers = …)` returns `JwsFlattened<H, P>` |
| `JwsGeneral(listOfFlattened)` / `List<JwsFlattened>.toJwsGeneral()` | Use `JwsSigner(signers).signGeneral(…)` or `List<JwsFlattened.Raw>.toGeneral()` |
| `JwsCompact(base64UrlString)` decoded an untyped compact value; `JwsCompact.parse<P>` and `JwsTyped<P>(string)` returned `KmmResult` | Parse as `JwsCompact.Raw(string)`, then call `raw.typed<H, P>()`, or construct `JwsCompact<H, P>(string)`; malformed input throws `SerializationException` |
| `jws.getPayload<P>(serialFormat)` returned `KmmResult<P>` | `raw.getPayload<P>(payloadFormat)` returns `P` or throws |
| `toJwsFlattened()`, `toJwsCompact()`, `toJwsGeneral()` and typed conversion variants | Use `toFlattened()`, `toCompact()` and `toGeneral()` on raw or typed values |
| None | `JwsTypedSerializerTemplate(headerSerializer, payloadSerializer)` with `jwsCompactSerializer()`, `jwsFlattenedSerializer()` and `jwsGeneralSerializer()` |
| Typed constructors and `copy()` were public | Internal |
| Wire objects exposed `jwsHeader` and `signature` | Typed views expose `header` and `signature`; decoding does not verify the signature |
| `JwsCompactStringSerializer` | Removed |
| `InstantLongSerializer` was in `josef.io` | The JOSE-specific serializer was deleted; use the shared `indispensable.io.InstantLongSerializer` where needed |

### Headers

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/josef/LegacyJoseExamples.kt:legacy-jws-header"
    ```
    1. `JwsHeader` was a concrete data class whose standard fields could be supplied to its constructor.
    2. The constructor was replaced by implementing `JwsHeader` and supplying its interface properties.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jws-custom-header"
    ```
    1. Add application-specific fields to the implementing serializable type.
    2. Supply the standard interface properties that the application does not serialize.

### Signing

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/josef/LegacyJoseExamples.kt:legacy-jws-sign"
    ```
    1. The typed payload was encoded into the signing input and passed to the signer callback.
    2. The raw signature bytes were interpreted using the header algorithm.
    3. `JwsSigned` carried the header, payload, signature and signing input.
    4. `JwsSigned.serialize()` was replaced by `JwsCompact.toString()` for compact output.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jws-sign-minimal"
    ```
    1. `JwsSigner` selects the signer and creates the JWS.
    2. The result is a typed `JwsCompact`.
    3. `toString()` returns its compact representation.
    4. The typed result exposes the selected algorithm for later verification.

### Parsing

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/josef/LegacyJoseExamples.kt:legacy-jws-parse"
    ```
    1. Deserialization returned `KmmResult`, so callers unwrapped it.
    2. The typed payload access was replaced by decoding a raw form with `typed<H, P>()`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jws-raw-parse"
    ```
    1. Parse the compact token as a raw wire form; invalid input throws.
    2. The raw form exposes protected-header and payload bytes before typed decoding.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jws-typed"
    ```
    1. Resolve the raw form to a typed view using the header and payload types.

### JWT Claims

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/josef/LegacyJoseExamples.kt:legacy-jwt"
    ```
    1. `JsonWebToken` was replaced by an application type implementing `JwtPayload`.
    2. The old claims were encoded with the JOSE serializer.
    3. This concrete model was replaced by an application `JwtPayload` implementation.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/josef/JwtExample.kt:josef-jwt-claims"
    ```
    1. Use the shared NumericDate serializer for time claims.
    2. Add application-specific claims to the type implementing `JwtPayload`.

### JSON Web Keys

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/josef/LegacyJoseExamples.kt:legacy-jwk"
    ```
    1. The public key was converted to JWK with `toJsonWebKey()`.
    2. `toCryptoPublicKey()` and its `KmmResult` were replaced by `toPublicKey()` returning a value or throwing.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jwk-from-key"
    ```
    1. `PublicKey.toJsonWebKey()` returns the JWK directly.
    2. The result can be encoded with the JOSE serializer.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jwk-to-key"
    ```
    1. `toPublicKey()` returns the key or throws; its `jwkId` carries the key identifier.


## COSE (Indispensable Cosef)

For received COSE messages, protected header bytes are retained and used to reconstruct the signature input, as required by RFC 9052 §4.4. `CoseBytes` equality now compares these bytes. `CoseSigned` changed from `val (protectedHeader, unprotectedHeader, payload, signature, wireFormat) = signed` to `val (payload, signature, wireFormat) = signed`; `CoseMac` similarly changed from `val (protectedHeader, unprotectedHeader, payload, tag, wireFormat) = mac` to `val (payload, tag, wireFormat) = mac`. The header properties remain available as getters. `CoseSigned.create` now accepts `Signature` and encodes its COSE representation. `criticalHeaders` changed from `String?` to `List<CoseHeaderLabel>?`, and `contentType` from `String?` to `CoseContentType?`. `CoseKey` conversion now uses `PublicKey` and returns plain values; `fromIosEncoded` was removed. `CoseAlgorithm` no longer implements `Enumerable`, and its `entries` is a `Set`; signature algorithms use the curve-bound Signum algorithm types. Custom curves are not supported by `ECCurve.toCoseCurve()`. COSE codecs return values directly and throw on failure. The COSE `InstantLongSerializer` is deprecated and delegates to `indispensable.io.InstantLongSerializer`.

### Creating COSE_Sign1

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/cosef/LegacyCoseExamples.kt:legacy-cose-sign1"
    ```
    1. Preparation returned `CoseInput` from the protected header and payload; the `CoseSigned.prepare()` flow was retained.
    2. The signer returned `CryptoSignature.RawByteEncodable`; the `CoseSigned.create()` parameter was replaced by `Signature`.
    3. The old signature argument was replaced by `Signature` in `CoseSigned.create()`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-prepare"
    ```
    1. Prepare the bytes to sign using the current API.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-create"
    ```
    1. `sign` returns a signature directly; `CoseSigned.create` takes `Signature`.
    2. Create the signed structure.
    3. Serialize it.

### Verifying COSE_Sign1

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/cosef/LegacyCoseExamples.kt:legacy-cose-verify"
    ```
    1. Deserialization returned `KmmResult`; this was replaced by the direct `CoseSigned.deserialize()` result.
    2. The input preparation was replaced by `verifier.verify(received.prepareCoseSignatureInput(), received.signature)`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-verify"
    ```
    1. Deserialization returns the message directly.
    2. Narrow the algorithm and select a verifier.

### Header Parameters

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/cosef/LegacyCoseExamples.kt:legacy-cose-header"
    ```
    1. These string fields were replaced by `List<CoseHeaderLabel>` and `CoseContentType`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-header-crit"
    ```
    1. Critical headers are typed labels; RFC 9052 requires a non-empty list.
    2. Build the set of labels understood by the application.

### COSE Keys

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/cosef/LegacyCoseExamples.kt:legacy-cose-key"
    ```
    1. `toCoseKey()` returned `KmmResult`.
    2. `toCryptoPublicKey()` returned `KmmResult`; it was replaced by `toPublicKey()` returning a value or throwing.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-key-from-key"
    ```
    1. `PublicKey.toCoseKey()` returns the COSE key directly.
    2. Encoding the key is handled by the COSE serializer.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-key-to-key"
    ```
    1. `toPublicKey()` returns the key or throws.

!!! tip "New in Signum 4"
    COSE can now retain and authenticate the exact protected-header bytes received on the wire. The new header parameters include `x5t` (`CoseCertificateHash`), `x5u` (`certificateUrl`) and `CWT Claims` (`cwtClaims`).

    ```kotlin
    --8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-raw-protected-header"
    ```
    1. `foreignBytes` holds a `COSE_Sign1` written by a sender that encodes its protected header differently from _Signum_ (entries in a different order).
    2. The bytes exactly as they were transferred.
    3. `publicKey` is the sender's public key. The cast assumes a signature algorithm; check it as shown in [COSE_Sign1](#verifying-cose_sign1).
    4. Verification runs over the received bytes, not over a re-encoding of the parsed header.
    5. Forwarding the structure writes the received bytes unchanged.
    6. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.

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

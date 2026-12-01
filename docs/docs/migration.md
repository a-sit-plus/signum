# Migration from Signum 3.x / Supreme 0.x

## Overview

Signum 4.0 and Supreme 1.0 open Signum to third-party extensions for algorithms, providers and platforms, with breaking changes to existing APIs. Most changes involve renaming types, updating imports and removing `KmmResult` handling. JOSE, certificates and PKIX, and ASN.1 have been reworked.
The ASN.1 engine has been externalized into its own library, [Awesome Syntax Notation One (awesn1)](https://a-sit-plus.github.io/awesn1/).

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
    Nested old spellings such as `CryptoPublicKey.EC` do not compile, though; see [Renamed Types](#renamed-types).

<!-- migration:core:start -->

## Startup

Signum 3.x and Supreme 0.x needed no startup call. In Signum 4, `Signum.installSupreme()` must run before the first Supreme operation. Calling it more than once does no harm.
_Indispensable_ installs itself lazily. Call `Signum.installIndispensable()` explicitly only when you need to register overrides in a particular order ([registration and ordering](extensibility.md#registration-and-ordering)).
If you use _Indispensable PKIX_, call `Signum.installPkix()` before decoding typed PKIX values; otherwise, extensions, names and attributes are retained as generic values.

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-startup"
    ```

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationExamples.kt:migration-startup"
    ```

## No More KmmResult

No Signum API returns `KmmResult` anymore. Former `KmmResult` APIs now return their value directly and throw on failure, so remove the `getOrThrow()` calls. The affected areas include the following.

* Key and algorithm conversions.
* Signer creation, private-key export, and provider key creation, loading and deletion.
* Verifier creation and verification.
* Signing results, signature input conversion, and signing certificates and certification requests.
* JOSE codecs.
* COSE codecs.
* Symmetric and asymmetric encryption and decryption.
* Key derivation, MAC and digest operations.
* Key agreement.
* Platform-specific operations, including provider key lifecycle calls.

HPKE operations already returned values directly; they became `suspend`.

Where a failure is expected and you want to handle it as a value, wrap the call in `catching { }`, which returns a `KmmResult`, or in `catchingUnwrapped { }`, which returns a `kotlin.Result`.
Both come from the `at.asitplus` package of [KmmResult](https://github.com/a-sit-plus/kmmresult), which _Indispensable_ still exposes as an API dependency, so you need no extra dependency.

!!! warning "Do not use `runCatching`"
    The standard library's `runCatching` catches every `Throwable`, including `CancellationException` and fatal errors such as `OutOfMemoryError`.
    Most Signum operations are `suspend`, and swallowing a `CancellationException` breaks structured concurrency: a cancelled coroutine simply keeps running.
    **`catching` and `catchingUnwrapped` rethrow `CancellationException` and fatal errors, and capture only the rest.**

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyJvmMigrationExamples.kt:legacy-kmmresult"
    ```

    1. `toJcaPublicKey()` returned a `KmmResult` wrapping the JCA public key.
    2. `verifierFor(key)` returned a `KmmResult` as well.
    3. Verification returned a `KmmResult`, so a failed verification was a value.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationJvmExamples.kt:migration-kmmresult"
    ```

    1. `toJcaPublicKey()` returns the JCA public key directly and throws if the conversion fails.
    2. `verifierFor(key)` returns the verifier directly and throws if no provider can create one.
    3. `verify` throws `InvalidSignature` for an invalid signature. To keep handling the failure as a value, wrap the call in `catching { }`.

### Return Value Checker Instead of KmmResult

`KmmResult` was there so that failures could not go unnoticed. Signum 4 achieves the same with Kotlin's
[return value checker](https://kotlinlang.org/docs/unused-return-value-checker.html) instead: every Signum module is compiled with `-Xreturn-value-checker=full`, which marks Signum's API as must-use.
Calling a Signum function and dropping its result, for example a digest or a decrypted plaintext, is then reported as a warning, while failures are thrown.
Functions whose result may safely be ignored, such as `SignatureVerifier.verify` (which throws `InvalidSignature` on failure), are annotated with `@IgnorableReturnValue`.

To get these warnings in your own code, enable the checker in your build: add `-Xreturn-value-checker=check` to the Kotlin compiler options, for example with `freeCompilerArgs.add("-Xreturn-value-checker=check")` inside `kotlin { compilerOptions { … } }`.

!!! tip "Found a function that should be ignorable?"
    If the checker warns about a Signum function whose result you can safely ignore, we have probably forgotten to annotate it with `@IgnorableReturnValue`.
    We very much welcome such reports: [open an issue on GitHub](https://github.com/a-sit-plus/signum/issues/new?title=Missing%20%40IgnorableReturnValue%3A%20%3Cfunction%3E&body=%2A%2AFunction%2A%2A%0A%3C%21--%20Fully%20qualified%20name%20and%20signature%2C%20e.g.%20at.asitplus.signum.indispensable.sign.SignatureVerifier.verify%28...%29%20--%3E%0A%0A%2A%2AModule%20and%20version%2A%2A%0A%3C%21--%20e.g.%20at.asitplus.signum%3Aindispensable%3A4.0.0%20--%3E%0A%0A%2A%2AWhy%20its%20return%20value%20can%20safely%20be%20ignored%2A%2A%0A%3C%21--%20e.g.%20the%20function%20throws%20on%20failure%20and%20returns%20its%20input%20only%20for%20chaining%20--%3E%0A%0A%2A%2ACall%20site%20that%20triggers%20the%20warning%2A%2A%0A%60%60%60kotlin%0A%0A%60%60%60%0A).

## Renamed Types

The redundant `Crypto` prefixes are gone, and keys, signatures and algorithms are interfaces, so that providers can add their own implementations.
The concrete key, signature, signature-algorithm, signer and verifier types live in `at.asitplus.signum.indispensable.sign`.
The example below shows the most common renames side by side.

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-renames"
    ```

    1. `Signer` lived in `at.asitplus.signum.supreme.sign`, with the ECDSA signer nested as `Signer.ECDSA`.
    2. The EC public key was nested as `CryptoPublicKey.EC`.
    3. The EC private key was nested as `CryptoPrivateKey.EC.WithPublicKey`.
    4. ECDSA was the nested `SignatureAlgorithm.ECDSA`, with constants such as `SignatureAlgorithm.ECDSAwithSHA256`.
    5. The EC signature was nested as `CryptoSignature.EC`.
    6. Verifiers had the Supreme type `Verifier`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationExamples.kt:migration-renames"
    ```

    1. `Signer` lives in `at.asitplus.signum.indispensable.sign`. An ephemeral ECDSA signer is an `ExportableECDSASigner`: an `ECDSASigner` whose private key can be exported.
    2. `CryptoPublicKey.EC` is now `EcdsaPublicKey`.
    3. `CryptoPrivateKey.EC.WithPublicKey` is now `EcdsaPrivateKey.WithPublicKey`.
    4. `SignatureAlgorithm.ECDSA` is now `EcdsaAlgorithm`, with constants such as `EcdsaAlgorithm.withSHA256`.
    5. `CryptoSignature.EC` is now `EcdsaSignature`.
    6. `Verifier` is now `SignatureVerifier`.

!!! warning "Nested old spellings do not compile"
    Deprecated typealiases keep `CryptoPublicKey`, `CryptoPrivateKey` and `CryptoSignature` compiling, and the nested aliases `PublicKey.EC`, `PrivateKey.EC`, `Signature.EC` (and their `RSA` counterparts) remain as well.
    Kotlin cannot reach a nested alias through another typealias, though: **`CryptoPublicKey.EC` fails with "Unresolved reference 'EC'"**.
    The same holds for `CryptoPublicKey.RSA`, `CryptoPrivateKey.EC`/`.RSA`, `CryptoPrivateKey.WithPublicKey` and `CryptoSignature.EC`/`.RSA`, and for types nested in an aliased class, such as `PrivateKey.EC.WithPublicKey`.
    Replace these with the new names, for example `EcdsaPublicKey`.

The third column states what happens to code that still uses the old name: it either compiles with a deprecation warning, compiles unchanged, or breaks.

| 3.x / 0.x | 4 / 1 | Old spelling |
| --- | --- | --- |
| `CryptoPublicKey` | `PublicKey` | Deprecated alias |
| `CryptoPublicKey.EC` / `.RSA` | `EcdsaPublicKey` / `RsaPublicKey` | Breaks. The deprecated aliases `PublicKey.EC` / `.RSA` compile |
| `CryptoPrivateKey` | `PrivateKey` | Deprecated alias |
| `CryptoPrivateKey.EC` and its `WithPublicKey` and `WithoutPublicKey` variants | `EcdsaPrivateKey`, `EcdsaPrivateKey.WithPublicKey` and `EcdsaPrivateKey.WithoutPublicKey` | Breaks. The deprecated alias `PrivateKey.EC` compiles, but `PrivateKey.EC.WithPublicKey` does not |
| `CryptoPrivateKey.RSA` | `RsaPrivateKey` | Breaks. The deprecated alias `PrivateKey.RSA` compiles |
| `CryptoPrivateKey.WithPublicKey<T>` | `PrivateKey.WithPublicKey`, without a type parameter | Breaks |
| `CryptoSignature` | `Signature` | Deprecated alias |
| `CryptoSignature.EC` / `.RSA` | `EcdsaSignature` / `RsaSignature` | Breaks. The deprecated aliases `Signature.EC` / `.RSA` compile |
| `CryptoSignature.EC.fromRawBytes`, `parseFromJca` and `parseFromJcaP1363` | `EcdsaSignature.fromP1363Bytes` and `EcdsaSignature.fromRawSignatureValue` | Breaks. The deprecated `EcdsaSignature.fromRawBytes`, `parseFromJca` and `parseFromJcaP1363` compile |
| `CryptoSignature.RawByteEncodable` / `.NotRawByteEncodable` / `.rawByteArray` | `Signature.joseBytes` and `.coseBytes`, `EcdsaSignature.DefiniteLength.p1363Bytes` and `RsaSignature.rawBytes` | Breaks |
| `CryptoSignature.CryptoSignatureSerializer` | None. Keys and signatures are not kotlinx-serializable | Breaks |
| `SpecializedCryptoPublicKey` / `toCryptoPublicKey()` | `SpecializedPublicKey` / `toPublicKey()` | Deprecated alias and member. `toCryptoPublicKey()` no longer returns a `KmmResult` |
| `CryptoPrivateKey.fromIosEncoded(…)` | `SecKeyRef?.toPrivateKey()` on iOS | Deprecated `PrivateKey.fromIosEncoded`, which throws instead of returning a `KmmResult` |
| `EncryptedPrivateKey` | awesn1 `EncryptedPrivateKeyInfo` | Breaks |
| `SignatureAlgorithm` in `…indispensable` | `SignatureAlgorithm` in `…indispensable.sign` | Breaks. Update the import |
| `SignatureAlgorithm.ECDSA(digest, requiredCurve)` | `EcdsaAlgorithm(digest, requiredCurve = null)` | Deprecated alias `SignatureAlgorithm.ECDSA` |
| `SignatureAlgorithm.ECDSAwithSHA256/384/512` | `EcdsaAlgorithm.withSHA256/384/512` | Deprecated alias |
| `SignatureAlgorithm.RSA(digest, padding)` | `RsaAlgorithm(padding, digest)`, or `RsaAlgorithm` with `RsaAlgorithm.Parameters.Pkcs1Padded` / `.PssPadded` | Deprecated alias `SignatureAlgorithm.RSA`. Note the swapped parameter order |
| `SignatureAlgorithm.RSAwithSHA…` | `RsaAlgorithm.withSHA…and…Padding` | Deprecated alias |
| `RSAPadding` for signatures | `RsaAlgorithm.Padding` | Breaks |
| `SignatureAlgorithm.entries` | Provider-backed `Set<SignatureAlgorithm>` | Compiles, now a `Set` |
| `SignatureAlgorithm.preHashedSignatureFormat` extension in Supreme | `SignatureAlgorithm.preHashedSignatureFormat` member | Compiles. Remove the old import |
| `X509SignatureAlgorithm` and its helper types | `SignatureAlgorithm` with `.asn1` and `SignatureAlgorithm.fromAsn1(…)` | Breaks |
| `DataIntegrityAlgorithm` and `SpecializedDataIntegrityAlgorithm` | `SignatureAlgorithm` or `MessageAuthenticationCode` | Breaks |
| Supreme `Signer`, `Signer.ECDSA` and `Signer.RSA` | `Signer`, `ECDSASigner` and `RSASigner` in `…indispensable.sign`. Exportable signers are `ExportableECDSASigner` and `ExportableRSASigner` | Deprecated aliases `…supreme.sign.Signer` and `…indispensable.sign.Signer.ECDSA` / `.RSA`. `…supreme.sign.Signer.ECDSA` breaks |
| `Signer.ECDSA.curve` | `ECDSASigner.curve` extension in `…indispensable.sign` | Breaks |
| Platform signers' `exportPrivateKey()` | Removed. Only `Signer.WithExportableKey` exports its key | Breaks |
| `EphemeralKey` and its `signer()` / `exportPrivateKey()` | `Signer.Ephemeral` creates one signer; see [EphemeralKey](#ephemeralkey) | Breaks |
| `Signer.Ephemeral` returning `KmmResult<Signer>` | Suspending `Signer.Ephemeral` returning `Signer.WithExportableKey` | Compiles without `getOrThrow()`, from a coroutine |
| `EphemeralSigningKeyConfiguration` and related configuration types | `EphemeralSignerConfiguration` in `at.asitplus.signum.dsl` | Breaks |
| `SignatureAlgorithm.signerFor(CryptoPrivateKey.WithPublicKey<*>)` | `signerFor(PrivateKey.WithPublicKey)` returning `Signer.WithExportableKey` | Compiles without `getOrThrow()`. Update the import |
| Supreme `Verifier` | `SignatureVerifier` | Breaks |
| `Verifier.EC` / `.RSA` | `EcdsaVerifier` / `RsaVerifier` | Breaks. The deprecated aliases `SignatureVerifier.ECDSA` / `.RSA` compile |
| `PlatformVerifier`, `KotlinVerifier` and their configuration | Provider selection through `VerifierConfiguration`; see [Verifier Configuration](#verifier-configuration) | Breaks |
| `SignatureAlgorithm.verifierFor(…)` in Supreme | `verifierFor(…)` in `…indispensable.sign`, returning `SignatureVerifier` | Compiles without `getOrThrow()`. Update the import |
| `SignatureAlgorithm.platformVerifierFor(…)` | `verifierFor(…)` | Deprecated, forwards to `verifierFor` |
| `Signer.makeVerifier` / `makePlatformVerifier` | `makeVerifier` with `VerifierConfiguration`. `makePlatformVerifier` was removed | `makeVerifier` compiles. Update the import |
| `SignatureResult` with `Success`, `Failure` and `Error` in `…supreme` | `SignatureResult` with `Success` and `Failure` in `…indispensable.sign`. Unexpected failures throw | Deprecated alias `…supreme.SignatureResult`. Branches on `Error` break |
| `UserInitiatedCancellationReason` and `UnlockFailed` in `…supreme` | `UserInitiatedCancellation` and `UnlockFailed` in `…indispensable.sign` | `UserInitiatedCancellationReason` breaks. Deprecated aliases `…supreme.UserInitiatedCancellation` and `…supreme.UnlockFailed` |
| `InvalidSignature` in `…supreme.sign` | `InvalidSignature` in `…indispensable.sign` | Deprecated alias |
| `SignatureInput` / `SignatureInputFormat` in `…supreme.sign` | Same names in `…indispensable.sign`. `SignatureInput.convertTo` suspends and returns `SignatureInput` directly | Breaks. Update the import |
| `Signer.sign(TbsCertificate)` / `Signer.sign(TbsCertificationRequest)` in `…supreme` | Functions of the same name in `…indispensable.sign`, returning `Certificate` / `CertificationRequest` | Breaks. Update the import |
| `Digest` enum | `Digest` interface and the sealed `WellKnownDigest` in `…indispensable.digest` | Breaks. Update the import. Constants such as `Digest.SHA256` remain |
| Supreme `Digest.digest` | Suspending `Digest.digest` in `…indispensable.digest` | Breaks. Update the import |
| JCA `Digest.jcaName` and related public extensions | Internal. Use `Digest.getJCAMessageDigestInstance(…)` | Breaks |
| `MessageAuthenticationCode` and `SpecializedMessageAuthenticationCode` | Open `MessageAuthenticationCode` and `SpecializedMessageAuthenticationCode` in `…indispensable.mac` | Breaks. Update the import |
| `HMAC` enum with `entries`, `byOID` and `invoke(Digest)` | `HMAC` class in `…indispensable.mac`, with constants and `byDigest(WellKnownDigest)`. Use `MessageAuthenticationCode.asn1` and `MessageAuthenticationCode.fromAsn1(…)` for ASN.1 | Breaks. Update the import. Constants such as `HMAC.SHA256` remain |
| Supreme `MessageAuthenticationCode.mac` | Suspending `mac` in `…indispensable.mac`, returning `ByteArray` directly | Breaks. Update the import |
| `HKDF` and `PBKDF2` enums, sealed `KDF` | `HKDF` and `PBKDF2` data classes with companion constants. `KDF` is an open interface | Compiles. `entries` and `values()` are gone |
| Supreme `KDF.deriveKey` | `deriveKey` in `…indispensable.kdf`, returning `ByteArray` directly | Breaks. Update the import |
| `KeyAgreementPrivateValue` / `KeyAgreementPublicValue` in `…indispensable` | Same names in `…indispensable.agree` | Deprecated aliases |
| Supreme `keyAgreement(…)` | `keyAgreement(…)` in `…indispensable.agree`, returning `ByteArray` directly | Breaks. Update the import |
| `KeyAgreementPrivateValue.ECDH.Ephemeral(…)` returning `KmmResult` | Suspending factory returning the ECDH value directly, still in `…supreme.agree` | Compiles without `getOrThrow()`, from a coroutine |
| `ECCurve` enum | Open `ECCurve` and `ShortWeierstrassCurve` interfaces | Compiles. Constants such as `ECCurve.SECP_256_R_1` remain |
| `ECCurve.entries` / `values()` / `valueOf()` / `ordinal` / `name` | Provider-backed `Set` of entries. `valueOf(name)` and `name` remain | `values()` and `ordinal` break |
| `ECCurve.of(bits)` | Removed. Search `ECCurve.entries` by `scalarLength` | Breaks |
| `ECCurve.jwkName` | JOSE `JwkCurveSerializer` for built-in curve names | Breaks |
| `ECPoint` sealed class and its nested point classes | `ShortWeierstrassCurve.Point`. `ECPoint` is now a marker interface | Breaks |
| `ECPoint` arithmetic receivers | Same operations on `ShortWeierstrassCurve.Point` | Breaks |
| `AsymmetricEncryptionAlgorithm` and encryption `RSAPadding` | Same names. Provider-defined algorithms can implement `AsymmetricEncryptionAlgorithm`, and encryption `RSAPadding.entries` returns a `Set` | Compiles |
| Attestation certificate chains and public keys using the old types | `Certificate` and `PublicKey`. The iOS client data uses a custom versioned serializer | Breaks |
| `CryptoException` | `UnsupportedCryptoException` and `CryptoOperationFailed`, with standard exception superclasses | Breaks |
| `KnownOIDs` in the old ASN.1 module | `at.asitplus.awesn1.KnownOIDs` | Breaks. Update the import |
| Signing-provider types in `…supreme.os` | Same types and packages, with unwrapped results | Compiles without `getOrThrow()` |
| `JKSProvider` on the JVM only | `JKSProvider` on the JVM and Android | Compiles |

## Moved Packages

Most moved types follow the package boundaries below. ASN.1 engine types moved to awesn1. The package-level OID properties also need new imports.

| Old package | New package | Types |
| --- | --- | --- |
| `…indispensable` | `…indispensable.sign` | `SignatureAlgorithm`, `SpecializedSignatureAlgorithm`, and the former `CryptoPublicKey.EC/RSA`, `CryptoPrivateKey.EC/RSA` and `CryptoSignature.EC/RSA`. Signature `RSAPadding` becomes `RsaAlgorithm.Padding` |
| `…supreme.sign` | `…indispensable.sign` | `Signer`, `SignatureInput`, `SignatureInputFormat`, `InvalidSignature`, `verifierFor`, `signerFor`, `makeVerifier` |
| `…supreme` | `…indispensable.sign` | `SignatureResult`, `UnlockFailed`, and `UserInitiatedCancellationReason` as `UserInitiatedCancellation`. Signing extensions for `TbsCertificate` and `TbsCertificationRequest` |
| `…supreme.hash` | `…indispensable.digest` | `Digest.digest(…)` |
| `…indispensable` | `…indispensable.digest` | `Digest`, and the new `WellKnownDigest` |
| `…indispensable` / `…supreme.mac` | `…indispensable.mac` | `MessageAuthenticationCode`, `SpecializedMessageAuthenticationCode`, `HMAC`, `mac(…)` |
| `…supreme.kdf` | `…indispensable.kdf` | `KDF.deriveKey(…)`. `HKDF.expandStep` and `extractStep` stay in Supreme |
| `…indispensable` / `…supreme.agree` | `…indispensable.agree` | `KeyAgreementPrivateValue`, `KeyAgreementPublicValue`, `UsableECDHPrivateValue`, `keyAgreement(…)`. `ECDH.Ephemeral(…)` stays in `…supreme.agree` |
| `…supreme.dsl` | `at.asitplus.signum.dsl` | `DSL`, `DSLConfigureFn`, `FeaturePreference`, `REQUIRED`, `PREFERRED`, `DISCOURAGED` |
| `…supreme.os` / `…supreme.sign` | `at.asitplus.signum.dsl` | Signer, signing-provider, platform, Android and iOS configuration types |
| `…supreme.sign` | `at.asitplus.signum.dsl` | `EphemeralSignerConfiguration`. `EphemeralSigningKeyConfiguration` was removed |
| None | `at.asitplus.signum.dsl` | The new `InMemorySignerConfiguration`, `VerifierConfiguration`, `JVMEphemeralConfiguration`, `JCAProviderRef`, and platform signer configurations |
| `…indispensable.pki` | `…indispensable.pki` | `X509Certificate` and `Pkcs10CertificationRequest` become `Certificate` and `CertificationRequest`. The TBS classes, name types, `AlternativeNames` and `CertificateChain` are reshaped in the same package |
| `…indispensable.josef.io` | `…indispensable.io` | Use the shared `InstantLongSerializer`; the JOSE-specific one was removed |
| `…indispensable.cosef` | `…indispensable.io` | The deprecated COSE `InstantLongSerializer` delegates to the shared serializer |
| `at.asitplus.signum.indispensable.asn1` | `at.asitplus.awesn1` | ASN.1 values, OIDs, tags, bit sets and identifiers |
| `…indispensable.asn1.encoding` | `at.asitplus.awesn1.encoding` | `Asn1.Sequence` builder, `Asn1Element.parse`, and ASN.1 encoding helpers |
| `…indispensable.asn1` OID properties | `at.asitplus.awesn1` | OID extension properties such as `rsaEncryption` |
| `at.asitplus.signum.Enumerable` / ASN.1 `Enumeration` | `at.asitplus.signum.Enumeration` | `Enumerable` was removed. `Enumeration<out T>` remains in _Indispensable_ |
| None | `at.asitplus.awesn1.crypto[.pki]` | The new awesn1 wire models, such as `SubjectPublicKeyInfo`, `Pkcs8PrivateKeyInfo`, `X509Certificate`, `X509AlgorithmIdentifier` and `X500Name` |

## Keys, Signers and Verifiers

<a id="ephemeral-keys-and-ephemeral-signers"></a>

### Ephemeral Signers

`Signer.Ephemeral` is now `suspend` and returns a `Signer.WithExportableKey` directly.
A signer's algorithm is fixed when it is created, so the EC and RSA configurations now take a single `digest` (and, for RSA, a single `padding`) instead of sets of allowed values.

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-ephemeral"
    ```

    1. Ephemeral signer creation returned a `KmmResult`.
    2. `ec` was a member of the configuration.
    3. The key allowed a set of digests, from which the signer picked one.
    4. The same call created an RSA signer.
    5. `rsa` was a member of the configuration as well.
    6. The RSA modulus size was expressed in bits.
    7. The key allowed a set of paddings, from which the signer picked one.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationExamples.kt:migration-ephemeral"
    ```

    1. Ephemeral signer creation is suspending and returns an exportable signer directly.
    2. `ec` is an extension property; import `at.asitplus.signum.dsl.ec`.
    3. The digest selects the signature hash.
    4. The same call creates an RSA signer.
    5. Import `at.asitplus.signum.dsl.rsa` for the RSA options.
    6. The RSA modulus size is expressed in bits.
    7. The padding is `RsaAlgorithm.Padding` instead of `RSAPadding`.

### Signing and Verifying

`SignatureResult.Error` is gone and unexpected failures throw. `UserInitiatedCancellationReason` became `UserInitiatedCancellation`. `SignatureVerifier.verify` is `suspend` and throws `InvalidSignature` from `at.asitplus.signum.indispensable.sign` for an invalid signature.

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-sign-verify"
    ```

    1. Signing returned a `SignatureResult`.
    2. A successful result carried the signature.
    3. A failure, such as a cancelled unlock prompt, carried a `UserInitiatedCancellationReason`.
    4. Any other signing error was represented by `SignatureResult.Error`.
    5. Verifier creation returned a `KmmResult`.
    6. Verification returned a `KmmResult`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationExamples.kt:migration-sign-verify"
    ```

    1. Signing still returns a `SignatureResult`.
    2. A successful result carries the signature.
    3. A failure, such as a cancelled unlock prompt, carries a `UserInitiatedCancellation`. There is no `Error` branch anymore: other signing errors are thrown.
    4. Verifier creation returns the verifier directly and throws on failure.
    5. Verification is suspending and throws `InvalidSignature` for an invalid signature.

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

    1. Decoding PEM returned a `KmmResult`, and the key had to be cast to a key with its public key attached.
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

Export is available only on `Signer.WithExportableKey`, which excludes platform-key-store signers. `exportPrivateKey()` suspends and requires the `SecretExposure` opt-in, as before.

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-privkey-export"
    ```

    1. An ephemeral signer was created.
    2. Exporting its key returned a `KmmResult`.
    3. The exported key could be used to create a signer for another algorithm.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationExamples.kt:migration-privkey-export"
    ```

    1. Create an ephemeral signer.
    2. Exporting its key returns the key directly.
    3. The exported key can be used to create a signer for another algorithm.

### Platform Key Stores

The providers keep their names and use the same key creation calls, which now return the signer directly. `JKSProvider` is available on Android as well as the JVM.
Loading and deleting a key use the same calls as before: `getSignerForKey` returns the signer directly, `deleteSigningKey` returns nothing, and both throw on failure.
The configuration accessors (`ec`, `rsa`, `purposes`, `hardware`, `protection`, `factors`) are extension properties now; see [DSL Imports](#dsl-imports).

#### JVM

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyJvmKeyStoreExamples.kt:legacy-keygen-jvm"
    ```

    1. Key creation returned a `KmmResult`.
    2. `ec` was a member of the JKS configuration.
    3. The allowed digests were part of the key configuration.
    4. A password could protect the private key in the keystore.
    5. The certificate validity period was configurable.
    6. RSA keys were created through the same provider.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationJvmExamples.kt:migration-keygen-jvm"
    ```

    1. Key creation returns the signer directly.
    2. Configure the key through the imported `ec` accessor.
    3. The allowed digests are part of the key configuration.
    4. A password may protect the private key in the keystore.
    5. The certificate validity period is configurable.
    6. RSA keys are created through the same provider, with `RsaAlgorithm.Padding` instead of `RSAPadding`.

#### Android

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyAndroidExamples.kt:legacy-keygen-android"
    ```

    1. Android key creation returned a `KmmResult`.
    2. The configuration selected an EC key.
    3. Signing and key agreement could be enabled as key purposes.
    4. Hardware and user-protection settings were members of the configuration.
    5. StrongBox preference was configured here.
    6. Authentication factors and timeout were configured here.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationAndroidExamples.kt:migration-keygen-android"
    ```

    1. Android key creation returns the signer directly.
    2. The configuration selects an EC key.
    3. Signing and key agreement can be enabled as key purposes.
    4. Hardware and user-protection settings are configured through imported DSL accessors.
    5. StrongBox preference is configured here.
    6. Authentication factors and timeout are configured here.

#### iOS

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyIosExamples.kt:legacy-keygen-ios"
    ```

    1. iOS key creation returned a `KmmResult`.
    2. The configuration selected an EC key.
    3. Signing and key agreement could be enabled as key purposes.
    4. Hardware and user-protection settings were members of the configuration.
    5. Availability controlled when the key was usable.
    6. Authentication factors and timeout were configured here.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationIosExamples.kt:migration-keygen-ios"
    ```

    1. iOS key creation returns the signer directly.
    2. The configuration selects an EC key.
    3. Signing and key agreement can be enabled as key purposes.
    4. Hardware and user-protection settings are configured through imported DSL accessors.
    5. Availability controls when the key is usable.
    6. Authentication factors and timeout are configured here.

### EphemeralKey

`EphemeralKey` was removed. In Supreme 0.x, one ephemeral key could hand out several signers with different digests (and, for RSA, different paddings), and it restricted them through a key-level policy of allowed algorithms.

In Signum 4, `Signer.Ephemeral` creates the key and its signer together, and the signer's algorithm is fixed. This is deliberate: using one key with several algorithms is key reuse that protocols usually avoid. For RSA in particular, using the same key with both PKCS#1 v1.5 and PSS padding is advised against.

Create one ephemeral signer per algorithm instead.
Exporting the private key and creating further signers from it with `signerFor` is technically possible, but it exposes the key material to your code; see [Exporting Private Keys](#exporting-private-keys).

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-ephemeralkey"
    ```

    1. An `EphemeralKey` created a key pair and kept the private key to itself. By default, its policy allowed every digest.
    2. `signer` created a signer for this key with SHA-256.
    3. A second call created another signer for the **same** key, this time with SHA-384. In Signum 4, this is two separate ephemeral signers.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationExamples.kt:migration-ephemeralkey"
    ```

    1. An ephemeral signer is created together with its key, and its algorithm (here ECDSA with SHA-256) is fixed.
    2. A second algorithm gets its own ephemeral signer, and thereby its own key.

### Verifier Configuration

`PlatformVerifier`, `KotlinVerifier`, and their configuration types were removed, and so was the distinction between platform and pure-Kotlin verifiers. Verifiers are selected through providers.
On the JVM and Android, Supreme 0.x selected a JCA provider with `verifierFor(publicKey) { provider = "BC" }`. With `VerifierConfiguration`, this is now `verifierFor(publicKey) { jvm { provider = JCAProviderRef.Of("BC") } }`.

### DSL Imports

DSL types moved to `at.asitplus.signum.dsl`. The accessors `ec`, `rsa`, `hardware`, `purposes`, `attestation`, `protection`, `factors`, `signer`, `unlockPrompt` and `jvm` are extension properties now, so import each accessor you use, for example `import at.asitplus.signum.dsl.ec`.

### Suspending Operations

The operations below became `suspend`. Signing certificates and certification requests, `KDF.deriveKey`, `keyAgreement` and `Signer.trySetupUninterruptedSigning` were `suspend` before already.

* `Signer.Ephemeral` and `Signer.WithExportableKey.exportPrivateKey()`.
* `SignatureVerifier.verify` and `SignatureInput.convertTo`.
* `Digest.digest` and `MessageAuthenticationCode.mac`.
* `KeyAgreementPrivateValue.ECDH.Ephemeral`.
* All HPKE operations, including KDF, KEM, AEAD, context, setup, seal, open and export operations. Custom HPKE implementations must also add `suspend` to the affected methods.

## Algorithms, Curves and Entries

`Enumerable` was removed. `Enumeration<out T>.entries` is now a `Set` of the currently known values, including those contributed by registered providers. It is not exhaustive, and it may grow at runtime.
`entries` is a `Set` for `SignatureAlgorithm`, `EcdsaAlgorithm`, `RsaAlgorithm`, `ECCurve`, `WellKnownDigest`, `RSAPadding`, `JwsAlgorithm`, `JweAlgorithm`, `CoseAlgorithm`, `SymmetricEncryptionAlgorithm` and `BlockCipher.ModeOfOperation`.

* **Digests:** `Digest` is an interface, and the built-in digests are the sealed `WellKnownDigest` types. An exhaustive `when` works over a `WellKnownDigest`, but not over a `Digest`.
* **Curves:** `ECCurve` is an open interface, so `when` over a curve needs an `else` branch, or identity checks (`===`) against the built-in constants. Curve entries can include provider-defined curves. `values()`, `ordinal` and `of(bits)` are gone.
* **Signature algorithms:** use `EcdsaAlgorithm` and `RsaAlgorithm` with type or identity checks. `EcdsaAlgorithm` equality compares the required curve by identity; `SignatureAlgorithm.equalsCryptographically` ignores format-specific metadata such as the required curve, which X.509 cannot express.
* **MACs and KDFs:** `HMAC`, `HKDF` and `PBKDF2` are classes, and `MessageAuthenticationCode` and `KDF` are open interfaces. Their former enum iteration APIs were removed.
* **Block-cipher modes:** `BlockCipher.ModeOfOperation` is an interface with `friendlyName` and `acronym`. Enum-only members such as `values()`, `valueOf()`, `ordinal` and `name` are gone.

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-algorithms"
    ```

    1. `Digest.entries` listed the enum's constants.
    2. `when` over the `Digest` enum was exhaustive.
    3. ECDSA was a nested `SignatureAlgorithm` data class. Here, it is bound to the curve of a public key.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationExamples.kt:migration-algorithms"
    ```

    1. `WellKnownDigest.entries` lists the built-in digests.
    2. `when` over the sealed `WellKnownDigest` is exhaustive, with type checks instead of constants. Over a `Digest`, it needs an `else` branch.
    3. Construct `EcdsaAlgorithm` directly.

## Encryption, MACs, Digests and Key Derivation

`SymmetricEncryptionAlgorithm<A, I>` now takes two type parameters. `SymmetricKey<E>` and `SealedBox<E>` take the algorithm type, and `KeyType` was removed. Update explicit generic signatures and star projections accordingly.
`secretKey` is a `@SecretExposure` extension property that returns the bytes directly and throws if the key does not expose raw material. HPKE operations are now `suspend`.

### Symmetric Encryption

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-sym-gcm"
    ```

    1. A random AES-GCM key was generated.
    2. Encryption returned a `KmmResult`.
    3. Decryption returned a `KmmResult`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationExamples.kt:migration-sym-gcm"
    ```

    1. Generate a random AES-GCM key.
    2. Encryption returns the sealed box directly.
    3. Decryption returns the plaintext directly.

### Digests

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-digest"
    ```

    1. The digest operation was synchronous and lived in `at.asitplus.signum.supreme.hash`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationExamples.kt:migration-digest"
    ```

    1. The digest operation is suspending and lives in `at.asitplus.signum.indispensable.digest`.

### MACs

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-hmac"
    ```

    1. The key was supplied as bytes.
    2. The message was supplied as bytes.
    3. MAC creation was a Supreme extension and returned a `KmmResult`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationExamples.kt:migration-hmac"
    ```

    1. The key is supplied as bytes.
    2. The message is supplied as bytes.
    3. MAC creation is suspending, lives in `at.asitplus.signum.indispensable.mac` and returns the tag directly.

### Key Derivation

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-kdf-hkdf"
    ```

    1. HKDF used the selected hash and context information.
    2. Key derivation returned a `KmmResult`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationExamples.kt:migration-kdf-hkdf"
    ```

    1. HKDF uses the selected hash and context information.
    2. Key derivation lives in `at.asitplus.signum.indispensable.kdf` and returns the bytes directly.

### Asymmetric Encryption

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-rsa-enc"
    ```

    1. The RSA-OAEP SHA-256 algorithm was selected.
    2. Encryption returned a `KmmResult`.
    3. Decryption returned a `KmmResult`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationExamples.kt:migration-rsa-enc"
    ```

    1. Select the RSA-OAEP SHA-256 algorithm.
    2. Encryption returns the ciphertext directly.
    3. Decryption returns the plaintext directly.

### Key Agreement

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-ecdh-ephemeral"
    ```

    1. Ephemeral ECDH private values were created on the default curve and returned a `KmmResult`.
    2. Key agreement returned a `KmmResult`.
    3. The peer derived the same secret.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationExamples.kt:migration-ecdh-ephemeral"
    ```

    1. Ephemeral ECDH private values are created on the default curve. The factory is suspending and returns the value directly.
    2. Key agreement lives in `at.asitplus.signum.indispensable.agree` and returns the shared secret directly.
    3. The peer derives the same secret.

<!-- migration:core:end -->

<!-- migration:asn1pkix:start -->

## ASN.1 and awesn1

Signum's ASN.1 engine became [awesn1](indispensable-asn1.md) and moved from `at.asitplus.signum.indispensable.asn1` to `at.asitplus.awesn1`. Semantic types previously encoded themselves with `encodeToDer()`, `encodeToTlv()` and `encodeToPEM()` and decoded themselves with `decodeFromDer()` and related methods. `X.fromAsn1(…)` now accepts DER bytes, PEM text or an awesn1 model. Encode with `x.asn1.toDer()`, `.toTlv()` or `.toPem()` for PEM-capable types. See [ASN.1 and awesn1](indispensable-asn1.md) for details.

### Keys: DER, PEM and TLV

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/asn1/LegacyAsn1Examples.kt:legacy-asn1-key"
    ```

    1. The parser decoded DER bytes. `legacyPublicKeyDer` and `legacyPublicKeyPem` are fixtures for the same key.
    2. `decodeFromPem` decoded the key from PEM and returned a `KmmResult`.
    3. The key decoded from an `Asn1Element`.
    4. The key encoded itself to DER bytes.
    5. `encodeToPEM` returned the PEM encoding as a `KmmResult`.
    6. The key encoded itself to an `Asn1Element`. The current key exposes that operation as `key.asn1.toTlv()`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/core/Asn1InteropExamples.kt:asn1-seam-pem"
    ```

    1. Encodes a public key to PEM. `.asn1.toPem()` is available for PEM-capable types.
    2. Encodes the key to DER bytes.
    3. Encodes the key to an awesn1 `Asn1Element`.
    4. Exposes the awesn1 wire representation.
    5. Decodes the key from PEM. `PublicKey.fromAsn1(…)` also accepts DER bytes, TLV and the wire representation.

### Algorithm Identifiers

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/asn1/LegacyAsn1Examples.kt:legacy-asn1-algorithm"
    ```

    1. `X509SignatureAlgorithm.ES256` selected the X.509 signature algorithm identifier.
    2. The identifier encoded itself as an ASN.1 TLV element.
    3. The identifier decoded directly from TLV. Use `SignatureAlgorithm.fromAsn1(…)` now.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/core/Asn1InteropExamples.kt:asn1-seam-nopem"
    ```

    1. `toRepresentation()` exposes the awesn1 wire model for the algorithm identifier.
    2. `SignatureAlgorithm.fromAsn1(…)` accepts DER, TLV and the wire model for an algorithm identifier.

### Embedding in ASN.1 Structures

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/asn1/LegacyAsn1Examples.kt:legacy-asn1-builder"
    ```

    1. The key encoded itself to TLV for the sequence. Use `key.asn1.toTlv()` with the awesn1 builder now.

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

    1. Decoding the fixed `legacyCertificatePem` fixture returned a `KmmResult`.
    2. The certificate also decoded from DER bytes. `Certificate.fromAsn1(…)` accepts both formats now.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/core/CertificateExamples.kt:core-cert-parse"
    ```

    1. Decodes a certificate from PEM with `Certificate.fromAsn1(…)`. It returns the value directly.

## Certificates, CSRs and PKIX

The new `indispensable-pkix` module provides typed extensions, names and attributes, trust anchors and validation interfaces. Call `Signum.installPkix()` before parsing certificates, CSRs, extensions or names when you need typed PKIX values. Parsing uses generic values until the module is installed.

| 3.x / 0.x | 4 / 1 |
| --- | --- |
| `X509Certificate` encoded and decoded itself. Its constructor accepted a TBS certificate, an X.509 signature algorithm description and a signature. | `Certificate(tbsCertificate, signatureValue)` carries the certificate and source representation. |
| `TbsCertificate` used a `ByteArray` serial, `X509SignatureAlgorithmDescription`, lists of RDNs, `Asn1Time` values and `CryptoPublicKey`. It also had `version`, `issuerUniqueID` and `subjectUniqueID` fields. | `TbsCertificate` uses a `BigInteger` serial, `SignatureAlgorithm`, `Name`, `kotlin.time.Instant` and `PublicKey`. It has no `version`, `rawPublicKey` or `decodedPublicKey`. |
| `Pkcs10CertificationRequest(tbsCsr, algorithm, signature)` represented a request. | `CertificationRequest(tbsCsr, signatureAlgorithm, signatureValue)` represents a request. |
| `TbsCertificationRequest` used a version, a list of RDNs, a public key and `Pkcs10CertificationRequestAttribute`s. | `TbsCertificationRequest` uses a `Name`, `PublicKey` and `CsrAttribute`s, with a convenience constructor for requested extensions. |
| `Pkcs10CertificationRequestAttribute` represented request attributes. | `CsrAttribute` is the interface. `ExtensionRequest` represents requested extensions. |
| `X509CertificateExtension(oid, critical, value)` held an untyped ASN.1 value. | `CertificateExtension` is typed where a provider is installed. Unknown values are retained as `CertificateExtension.Unknown`. |
| `CertificateChain` was a list of `X509Certificate`s, with `.leaf` and `.root`. | `CertificateChain` is a list of `Certificate`s, with `.leaf` and `.root`. |
| Subject and issuer names were `List<RelativeDistinguishedName>`. An RDN held a list of attributes. | `Name` contains the RDNs and supports RFC 2253 parsing and formatting. An RDN holds a set of attributes. |
| `AttributeTypeAndValue` was a sealed class with `CommonName`, `Country`, `Organization`, `OrganizationalUnit` and `Other`. | `AttributeTypeAndValue` is an interface. Typed attributes such as `CommonName`, `Country` and `Organization` are in `indispensable-pkix`. |
| `AlternativeNames` exposed separate collections of DNS names, email addresses, URIs, IP addresses and other names. | `AlternativeNames` contains `GeneralName`s. PKIX supplies typed names such as `DNSName`, `RFC822Name`, `UriName` and `IPAddressName`. |
| `SubjectAltNameImplicitTags`, `Asn1BitStringSerializer` and `ListSerializerTemplate` were Signum helpers. | Those helpers are removed. Awesn1 provides `X509GeneralName`, and kotlinx.serialization provides `ListSerializer`. |
| JCA conversions used `X509Certificate.toJcaCertificate()`, `toJcaCertificateBlocking()` and `java.security.cert.X509Certificate.toKmpCertificate()`. | `Certificate.toJcaCertificate()` and `toJcaCertificateBlocking()` return the JCA certificate directly. `java.security.cert.Certificate.toKmpCertificate()` converts it back. |

### Creating Certificates

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/pkix/LegacyPkixExamples.kt:legacy-cert-create"
    ```

    1. The old TBS model used a byte-array serial, algorithm description, RDN lists, `Asn1Time` and `CryptoPublicKey`.
    2. `sign(tbs)` returned a `KmmResult`. The current suspending call returns the `Certificate` directly.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationPkixExamples.kt:migration-cert-create"
    ```

    1. The current TBS model uses a `BigInteger` serial, `SignatureAlgorithm`, `Name`, `Instant` and `PublicKey`.
    2. Signing is suspending and returns the certificate directly. Unexpected failures throw.

### Certification Requests

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/pkix/LegacyPkixExamples.kt:legacy-csr-create"
    ```

    1. The old request used a list of RDNs and the public key.
    2. `sign(tbs)` returned a `KmmResult`. The current suspending call returns the `CertificationRequest` directly.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationPkixExamples.kt:migration-csr-create"
    ```

    1. The TBS request uses a `Name` and `PublicKey`. The convenience constructor accepts requested extensions.
    2. Signing returns the `CertificationRequest` directly.

### Extensions

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/pkix/LegacyPkixExamples.kt:legacy-cert-extensions"
    ```

    1. The parser decoded the fixed `legacyCertificatePem` fixture from PEM.
    2. The basic constraints extension was identified by its OID.
    3. The lookup returned an untyped `X509CertificateExtension`. Use `findExtension<BasicConstraints>()` now.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/pkix/PkixExamples.kt:pkix-ext-read"
    ```

    1. Reads the leaf certificate from a PEM chain.
    2. Looks up the typed `KeyUsage` extension.
    3. The lookup returns `null` because the certificate has no `BasicConstraints` extension.

### Names

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/pkix/LegacyPkixExamples.kt:legacy-names"
    ```

    1. A distinguished name was a list of RDNs.
    2. `CommonName` held an ASN.1 string value. The current `Name` supports RFC 2253 parsing into typed attributes.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/pkix/PkixExamples.kt:pkix-dn-rfc2253"
    ```

    1. Parses an RFC 2253 string into a `Name` of typed attributes.
    2. Writes the name back as an RFC 2253 string.
    3. Collects the `CommonName` attributes.
    4. Reads the typed country attribute.

!!! tip "New in Signum 4"
    `indispensable-pkix` also adds [`TrustAnchor` and `TrustStore`](indispensable-pkix.md#trust-anchors-and-trust-stores) and [certificate validation interfaces](indispensable-pkix.md#validation-interfaces).

<!-- migration:asn1pkix:end -->

<!-- migration:jc:start -->

## JOSE (Indispensable Josef)

Implement the `JwsHeader` interface in place of the former data class. Decoded views (`JwsCompact`, `JwsFlattened` and `JwsGeneral`) are now separate from their raw wire forms (`JwsRaw` and each form's `.Raw` type). Signing now goes through `JwsSigner`. `JwsSigned`, `JsonWebToken` and the JWT and attestation models were removed.

| 3.x | 4 |
|---|---|
| `JwsSigned<P>(header, payload, signature, plainSignatureInput)`. `JwsSigned.deserialize(…)` returned `KmmResult`. `serialize()` emitted compact form | `JwsCompact<H, P>` holds a typed header, payload, `Signature`, input and raw form. Use `toString()` for compact form |
| `JWS` (`plainPayload`, `getPayload`, `SerialNames`, `JwsSerializer`) | `JwsRaw` keeps the wire-level members. Source file renamed from `Jws.kt` to `JwsRaw.kt` |
| `JwsCompact` combined wire fields and typed values (`plainProtectedHeader`, `plainPayload`, `plainSignature`, `jwsHeader`, `signature`, `signatureInput`) | `JwsCompact.Raw` is the wire object. `JwsCompact<H, P>` is its typed view |
| `JwsFlattened` combined wire fields and typed values | `JwsFlattened.Raw` is the wire object. `JwsFlattened<H, P>` is its typed view |
| `JwsGeneral` exposed `signatureElements`, `jwsHeaders`, `signatures`, `signatureInputs` and `appendSignature(JwsFlattened)` | `JwsGeneral.Raw` and `JwsGeneral<H, P>` expose the wire form and typed view. `Raw.appendSignature` takes `JwsFlattened.Raw` |
| `SignatureElement` exposed `jwsHeader`, `unprotectedHeader: JwsHeader.Part?` and `protectedHeader` | `unprotectedHeader` is a `JsonObject?`. Use `.typed` to decode a typed view |
| `JwsHeader` was the data class containing the standard header fields, including timestamps and attestation fields. `publicKey` was derived from the JWK | `JwsHeader` is an interface. Implement it with a serializable data class. It retains the standard fields listed in its API, including `crit`. Use `jsonWebKey?.toPublicKey()` for the key |
| `JwsHeader.Part`, `fromParts`, `toPart` and protected-header constructor parameters | `JwsHeaderWrapped<H>` combines the typed header with protected and unprotected JSON. Use its constructors and `fromParts` / `fromJsonObjects` |
| `JwsTyped<J, P>` wrapped a `JWS`. The `JWS.typed()` extension was declared with generic parameters `<P, J : JWS>` and returned `JwsTyped<J, P>` | `JwsTyped<J, H, P>` is a sealed typed view. Call `typed<H, P>()` on a raw concrete form |
| `JwsCompactTyped<P>`, `JwsFlattenedTyped<P>`, `JwsGeneralTyped<P>` | `JwsCompact<H, P>`, `JwsFlattened<H, P>`, `JwsGeneral<H, P>` |
| `JwsProtectedHeaderSerializer` | Removed |
| `JwsHeader.publicKey`, `keyAttestationParsed`, `verifierAttestationParsed` | Removed from the interface. Use `header.jsonWebKey?.toPublicKey()` for the key |
| `JsonWebToken` and the JWT attestation models | Removed. Implement `JwtPayload` with an application claims type and use `JwtClaimNames` |
| `CryptoPublicKey.jwkId` | `PublicKey.jwkId` and `SymmetricKey<*>.jwkId` |
| `JsonWebKey.toCryptoPublicKey()` / `CryptoPublicKey.toJsonWebKey()` | `JsonWebKey.toPublicKey()` / `PublicKey.toJsonWebKey()`. Conversion returns a value or throws |
| `JsonWebKey.curve` used `ECCurveSerializer` | Use `JwkCurveSerializer`. Supported curves are P-256, P-384 and P-521, and unsupported custom curves fail during encoding |
| `JwsAlgorithm.Signature.algorithm` lived on the sealed base type | The algorithm is on `.EC` and `.RSA` subclasses. ES256 is curve-bound to P-256 and compare algorithms with `equalsCryptographically` |
| JOSE algorithms implemented `Enumerable`. `entries` was `Iterable`, `List` or `Collection` | Enumeration markers were removed. `entries` is a `Set` of currently known values |
| `JwsAlgorithm.Signature.ES256.algorithm` was `SignatureAlgorithm.ECDSAwithSHA256` | It is `EcdsaAlgorithm(SHA256, SECP_256_R_1)` |
| `JweAlgorithm.Symmetric.algorithm` had three symmetric type parameters | `SymmetricEncryptionAlgorithm` has two type parameters |
| `JweEncrypted.deserialize` returned `KmmResult`. `JweEncryptedSerializer` lived in `ConfirmationClaim.kt` | Deserialization returns a value or throws. `JweEncryptedSerializer` has its own file |
| `JweEncryption.text` | Deprecated alias retained. Use `JweEncryption.identifier` |
| `JwsTyped(protectedHeader, payload, signer)` or `JwsCompact(protectedHeader, payload, signer)` constructed signed output | `JwsSigner(signers).signCompact(header, payload)` returns `JwsCompact<H, P>` |
| `JwsTyped(protectedHeader, unprotectedHeader, payload, signer)` or `JwsFlattened(protectedHeader, unprotectedHeader, payload, signer)` | `JwsSigner(signers).signFlattened(header, payload, unprotectedHeaderMembers = …)` returns `JwsFlattened<H, P>` |
| `JwsGeneral(listOfFlattened)` / `List<JwsFlattened>.toJwsGeneral()` | Use `JwsSigner(signers).signGeneral(…)` or `List<JwsFlattened.Raw>.toGeneral()` |
| `JwsCompact(base64UrlString)` decoded an untyped compact value. `JwsCompact.parse<P>` and `JwsTyped<P>(string)` returned `KmmResult` | Parse as `JwsCompact.Raw(string)`, then call `raw.typed<H, P>()`, or construct `JwsCompact<H, P>(string)`. Malformed input throws `SerializationException` |
| `jws.getPayload<P>(serialFormat)` returned `KmmResult<P>` | `raw.getPayload<P>(payloadFormat)` returns `P` or throws |
| `toJwsFlattened()`, `toJwsCompact()`, `toJwsGeneral()` and typed conversion variants | Use `toFlattened()`, `toCompact()` and `toGeneral()` on raw or typed values |
| None | `JwsTypedSerializerTemplate(headerSerializer, payloadSerializer)` with `jwsCompactSerializer()`, `jwsFlattenedSerializer()` and `jwsGeneralSerializer()` |
| Typed constructors and `copy()` were public | Internal |
| Wire objects exposed `jwsHeader` and `signature` | Typed views expose `header` and `signature`. Decoding does not verify the signature |
| `JwsCompactStringSerializer` | Removed |
| `InstantLongSerializer` was in `josef.io` | The JOSE-specific serializer was deleted. Use the shared `indispensable.io.InstantLongSerializer` where needed |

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

    1. Parse the compact token as a raw wire form. Invalid input throws.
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

    1. `JsonWebToken` provided the standard claims model.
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

    1. `toPublicKey()` returns the key or throws. Its `jwkId` carries the key identifier.


## COSE (Indispensable Cosef)

For received COSE messages, protected header bytes are retained and used to reconstruct the signature input, as required by RFC 9052 §4.4. `CoseBytes` equality now compares these bytes. `CoseSigned` changed from `val (protectedHeader, unprotectedHeader, payload, signature, wireFormat) = signed` to `val (payload, signature, wireFormat) = signed`. `CoseMac` similarly changed from `val (protectedHeader, unprotectedHeader, payload, tag, wireFormat) = mac` to `val (payload, tag, wireFormat) = mac`. The header properties remain available as getters. `CoseSigned.create` now accepts `Signature` and encodes its COSE representation. `criticalHeaders` changed from `String?` to `List<CoseHeaderLabel>?`, and `contentType` from `String?` to `CoseContentType?`. `CoseKey` conversion now uses `PublicKey` and returns plain values. `fromIosEncoded` was removed. `CoseAlgorithm` no longer implements `Enumerable`, and its `entries` is a `Set`. Signature algorithms use the curve-bound Signum algorithm types. `ECCurve.toCoseCurve()` supports built-in curves. COSE codecs return values directly and throw on failure. The COSE `InstantLongSerializer` is deprecated and delegates to `indispensable.io.InstantLongSerializer`.

### Creating COSE_Sign1

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/cosef/LegacyCoseExamples.kt:legacy-cose-sign1"
    ```

    1. Preparation returned `CoseInput` from the protected header and payload. The `CoseSigned.prepare()` flow was retained.
    2. The signer returned `CryptoSignature.RawByteEncodable`. The `CoseSigned.create()` parameter was replaced by `Signature`.
    3. `CoseSigned.create()` built the signed structure and `serialize()` produced its bytes. The current `create()` takes `Signature` directly.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-prepare"
    ```

    1. Prepare the bytes to sign using the current API.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-create"
    ```

    1. `sign` returns a signature directly. `CoseSigned.create` takes `Signature`.
    2. Create the signed structure.
    3. Serialize it.

### Verifying COSE_Sign1

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/cosef/LegacyCoseExamples.kt:legacy-cose-verify"
    ```

    1. Deserialization returned `KmmResult`. This was replaced by the direct `CoseSigned.deserialize()` result.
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

    1. Critical headers are typed labels. RFC 9052 requires a non-empty list.
    2. Build the set of labels understood by the application.

### COSE Keys

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/cosef/LegacyCoseExamples.kt:legacy-cose-key"
    ```

    1. `toCoseKey()` returned `KmmResult`.
    2. `toCryptoPublicKey()` returned `KmmResult`. It was replaced by `toPublicKey()` returning a value or throwing.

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
    The new header parameters include `x5t` (`CoseCertificateHash`), `x5u` (`certificateUrl`) and `CWT Claims` (`cwtClaims`).

    ```kotlin
    --8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-raw-protected-header"
    ```

    1. `foreignBytes` holds a `COSE_Sign1` written by a sender that encodes its protected header differently from _Signum_ (entries in a different order).
    2. The bytes exactly as they were transferred.
    3. `publicKey` is the sender's public key. The cast assumes a signature algorithm. Check it as shown in [COSE_Sign1](#verifying-cose_sign1).
    4. Verification runs over the received bytes, not over a re-encoding of the parsed header.
    5. Forwarding the structure writes the received bytes unchanged.
    6. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.

<!-- migration:jc:end -->

<!-- migration:core:start -->

## Serialization Details

* `Base64Strict` and `Base64UrlStrict` are no longer lenient: decoding enforces the expected padding, character set and line breaks.
* `InstantLongSerializer` decodes every JSON and CBOR NumericDate representation allowed by RFC 7519 and RFC 8392, including fractions and exponents. Decoded fractional seconds are retained, while encoding still writes whole seconds. Non-finite or out-of-range values throw `SerializationException`.
* `ECCurveSerializer`, `ECPointSerializer` and `ListSerializerTemplate` were removed. Certificate-chain serializers delegate to `ListSerializer`.
* `IosHomebrewAttestation.ClientData` writes version 2, with a DER-encoded public key, for keys that the legacy form cannot express. It continues to decode the legacy form.

## Platform Notes

* On Android, a throwing `initKeyGenSpec` is treated as a provider decline, and failed key generation rolls back the entries it created.
* The iOS Keychain continues to find and delete legacy bundle-id-tagged keys created before Supreme 0.14.0. Apps and extensions sharing an access group must coordinate concurrent creation of the same alias. Failed key creation is rolled back.
* `@SignumInternals` marks declarations that are public only for technical reasons and requires an explicit opt-in. PKIX validators use `@ExperimentalPkiApi`.
* `@Throws(Throwable::class)` is added to codec and conversion functions, so that Swift and Objective-C callers can observe thrown failures.

## Dependency Updates

The release uses these updated dependency versions.

* Kotlin 2.4.21
* Bouncy Castle 1.87
* kotlinx.serialization 1.13.0
* kotlinx-io 0.9.3
* multibase 1.4.1
* bignum 0.4.0

_Indispensable_ newly depends on awesn1 0.10.1 (`crypto`, `oids` and `kxs-io`), and _Indispensable PKIX_ depends on cidre 0.4.0 and uri-kmp 0.0.21.

<!-- migration:core:end -->

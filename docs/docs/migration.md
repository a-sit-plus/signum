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
| `CryptoSignature.RawByteEncodable` / `.NotRawByteEncodable` / `.rawByteArray` | The extension properties `Signature.joseBytes` (import from `at.asitplus.signum.indispensable.josef`) and `Signature.coseBytes` (from `…indispensable.cosef`), `EcdsaSignature.DefiniteLength.p1363Bytes` and `RsaSignature.rawBytes` | Breaks |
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
| `SignatureAlgorithm.signerFor(CryptoPrivateKey.WithPublicKey<*>)` | Suspending `signerFor(PrivateKey.WithPublicKey)` returning `Signer.WithExportableKey` | Compiles without `getOrThrow()`, from a coroutine. Update the import |
| Supreme `Verifier` | `SignatureVerifier` | Breaks |
| `Verifier.EC` / `.RSA` | `EcdsaVerifier` / `RsaVerifier` | Breaks. The deprecated aliases `SignatureVerifier.ECDSA` / `.RSA` compile |
| `PlatformVerifier`, `KotlinVerifier` and their configuration | Provider selection through `VerifierConfiguration`; see [Verifier Configuration](#verifier-configuration) | Breaks |
| `SignatureAlgorithm.verifierFor(…)` in Supreme | Suspending `verifierFor(…)` in `…indispensable.sign`, returning `SignatureVerifier` | Compiles without `getOrThrow()`, from a coroutine. Update the import |
| `SignatureAlgorithm.platformVerifierFor(…)` | `verifierFor(…)` | Deprecated, forwards to `verifierFor` |
| `Signer.makeVerifier` / `makePlatformVerifier` | Suspending `makeVerifier` with `VerifierConfiguration`. `makePlatformVerifier` was removed | `makeVerifier` compiles from a coroutine. Update the import |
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

Signum's ASN.1 engine moved to awesn1, from `at.asitplus.signum.indispensable.asn1` to `at.asitplus.awesn1`. With it, Signum's semantic types stopped being `Asn1Encodable` themselves:

* **Decoding:** Signum 3.x decoded through the companions, with `decodeFromDer()`, `decodeFromTlv()` and `decodeFromPem()`. Now, `X.fromAsn1(…)` accepts DER bytes, PEM text, an `Asn1Element` or the awesn1 wire model.
* **Encoding:** Signum 3.x values encoded themselves with `encodeToDer()`, `encodeToTlv()` and `encodeToPEM()`. Now, `x.asn1` offers `toDer()`, `toTlv()`, `toRepresentation()` and, for [PEM-capable types](indispensable-asn1.md#pem-capable-types), `toPem()`.
* **Results:** the PEM functions returned a `KmmResult`. Both directions now return the value directly and throw on failure.

See [ASN.1 and awesn1](indispensable-asn1.md) for the full picture.

### Keys: DER, PEM and TLV

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/asn1/LegacyAsn1Examples.kt:legacy-asn1-key"
    ```

    1. `decodeFromDer` decoded DER bytes.
    2. `decodeFromPem` returned a `KmmResult`.
    3. `decodeFromTlv` required an `Asn1Sequence`, so the parsed element had to be cast.
    4. The key encoded itself to DER.
    5. `encodeToPEM` returned a `KmmResult`.
    6. The key encoded itself to an `Asn1Element`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationAsn1Examples.kt:migration-asn1-key"
    ```

    1. `PublicKey.fromAsn1(…)` decodes DER bytes.
    2. The same function decodes PEM text and returns the key directly.
    3. It also decodes any `Asn1Element`. No cast is needed.
    4. All encodings are reached through `.asn1`.
    5. `toPem()` returns the PEM text directly.
    6. `toTlv()` returns an awesn1 `Asn1Element`. `toRepresentation()` returns the awesn1 wire model, a `SubjectPublicKeyInfo`.

### Algorithm Identifiers

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/asn1/LegacyAsn1Examples.kt:legacy-asn1-algorithm"
    ```

    1. X.509 signature algorithms had a type of their own, `X509SignatureAlgorithm`.
    2. The algorithm encoded itself as an `AlgorithmIdentifier`.
    3. Its companion decoded it again.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationAsn1Examples.kt:migration-asn1-algorithm"
    ```

    1. X.509 uses the regular `SignatureAlgorithm`s of _Indispensable_.
    2. `.asn1` encodes the algorithm as an `AlgorithmIdentifier`. Algorithms have no PEM form.
    3. `SignatureAlgorithm.fromAsn1(…)` decodes it again.

### Embedding in ASN.1 Structures

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/asn1/LegacyAsn1Examples.kt:legacy-asn1-builder"
    ```

    1. The key was `Asn1Encodable`, so the builder accepted it as is.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationAsn1Examples.kt:migration-asn1-builder"
    ```

    1. Signum types are no longer `Asn1Encodable`. Convert the key to an `Asn1Element` first.

### Certificates

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/asn1/LegacyAsn1Examples.kt:legacy-asn1-certificate"
    ```

    1. `decodeFromPem` returned a `KmmResult`.
    2. `decodeFromDer` decoded DER bytes.
    3. The certificate encoded itself to DER.
    4. `encodeToPEM` returned a `KmmResult`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationAsn1Examples.kt:migration-asn1-certificate"
    ```

    1. `Certificate.fromAsn1(…)` decodes PEM text and returns the certificate directly. For a PEM bundle, use `Certificate.fromAsn1.list(…)`.
    2. The same function decodes DER bytes.
    3. `.asn1` encodes the certificate to DER.
    4. Certificates are PEM-capable, so `toPem()` is available.

## Certificates, CSRs and PKIX

The certificate model in _Indispensable_ is now built from semantic types: `SignatureAlgorithm`, `PublicKey`, `Name` and typed extensions take the place of X.509-specific descriptions and raw ASN.1 values.
Typed extensions, names and attributes live in the new _Indispensable PKIX_ module, which also adds trust anchors and validation interfaces.

!!! warning
    Call `Signum.installPkix()` before parsing certificates, CSRs, extensions or names if you need typed values! Without it, parsing still succeeds, but extensions, general names and attributes stay generic: `findExtension<BasicConstraints>()` returns `null`, for example.
    Signing certificates and CSRs additionally needs `Signum.installSupreme()`. See [Installation and Registry Ordering](indispensable-pkix.md#installation-and-registry-ordering).

| 3.x / 0.x | 4 / 1 |
| --- | --- |
| `X509Certificate(tbsCertificate, signatureAlgorithm, signature)` took an `X509SignatureAlgorithmDescription` and a `CryptoSignature`. | `Certificate(tbsCertificate, signatureValue)` takes the signature algorithm from the TBS certificate. |
| `TbsCertificate` used a `ByteArray` serial, an `X509SignatureAlgorithmDescription`, `List<RelativeDistinguishedName>` names, `Asn1Time` validity and a `CryptoPublicKey`. It also had `version`, `rawPublicKey` and `decodedPublicKey`. | `TbsCertificate` uses a `BigInteger` serial, a `SignatureAlgorithm`, `Name`s, `kotlin.time.Instant` validity and a `PublicKey`. `version`, `rawPublicKey` and `decodedPublicKey` are gone: read the key from `publicKey`. By default, the serial must be positive and at most 20 octets long. |
| `Pkcs10CertificationRequest(tbsCsr, signatureAlgorithm, signature)` took an `X509SignatureAlgorithmDescription` and a `CryptoSignature`. | `CertificationRequest(tbsCsr, signatureAlgorithm, signatureValue)` takes a `SignatureAlgorithm`. |
| `TbsCertificationRequest` used a `version`, `List<RelativeDistinguishedName>` names, a `CryptoPublicKey` and `Pkcs10CertificationRequestAttribute`s. Its convenience constructor took `X509CertificateExtension`s. | `TbsCertificationRequest` uses a `Name`, a `PublicKey` and `CsrAttribute`s. Its convenience constructor takes `CertificateExtension`s. |
| `Pkcs10CertificationRequestAttribute(oid, value)` held untyped ASN.1 values. | `CsrAttribute` is an interface. `ExtensionRequest` holds the requested extensions. |
| `X509CertificateExtension(oid, critical, value)` held an untyped ASN.1 value. Only the subject and issuer alternative names were interpreted. | `CertificateExtension` is an interface. With _Indispensable PKIX_ installed, extensions decode to typed values such as `BasicConstraints` and `KeyUsage`. Look them up with `findExtension<T>()`. |
| `CertificateChain` was a `List<X509Certificate>`, with `.leaf` and `.root`. | `CertificateChain` is a `List<Certificate>`, with `.leaf` and `.root`. |
| Names were `List<RelativeDistinguishedName>`. An RDN held a `List` of attributes. | `Name` wraps the RDNs and adds RFC 2253 parsing (`Name.fromString(…)`) and formatting (`toRfc2253String()`). An RDN holds a `Set` of attributes. |
| `AttributeTypeAndValue` was a sealed class with `CommonName`, `Country`, `Organization`, `OrganizationalUnit` and `Other`, each holding an ASN.1 value. | `AttributeTypeAndValue` is an interface. _Indispensable PKIX_ adds typed attributes, such as `CommonName`, `Country` and `Organization`, which take plain strings. |
| `AlternativeNames` was a read-only view of a certificate's alternative names, with separate lists for DNS names, email addresses, URIs, IP addresses and others. | `AlternativeNames` holds a list of `GeneralName`s. _Indispensable PKIX_ adds typed names, such as `DNSName`, `RFC822Name`, `UriName` and `IPAddressName`, and the `SubjectAlternativeName` and `IssuerAlternativeName` extensions to create them. |
| `SubjectAltNameImplicitTags`, `Asn1BitStringSerializer` and `ListSerializerTemplate` were public helpers. | Removed. Typed general names replace the implicit tags. Use `ListSerializer` from kotlinx.serialization in place of `ListSerializerTemplate`. |
| On the JVM and Android, `X509Certificate.toJcaCertificate()`, `toJcaCertificateBlocking()` and `java.security.cert.X509Certificate.toKmpCertificate()` returned `KmmResult`s. | `Certificate.toJcaCertificate()` and `toJcaCertificateBlocking()` return the JCA certificate directly. `java.security.cert.Certificate.toKmpCertificate()` returns a `Certificate` and requires an X.509 certificate. |

### Creating Certificates

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/pkix/LegacyPkixExamples.kt:legacy-cert-create"
    ```

    1. Names were plain lists of RDNs, and attributes held ASN.1 strings.
    2. The TBS certificate used a byte-array serial, an `X509SignatureAlgorithm` and `Asn1Time` validity.
    3. `sign(tbs)` returned a `KmmResult`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationPkixExamples.kt:migration-cert-create"
    ```

    1. `Name` wraps the RDNs, and attributes take plain strings.
    2. The TBS certificate uses a `BigInteger` serial, a `SignatureAlgorithm` and `Instant` validity. The algorithm must match the signer's.
    3. `sign(tbs)` returns the `Certificate` directly.

### Certification Requests

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/pkix/LegacyPkixExamples.kt:legacy-csr-create"
    ```

    1. The subject was a plain list of RDNs.
    2. Requested extensions were raw ASN.1, here an empty basic constraints extension (2.5.29.19), which marks an end entity.
    3. `sign(tbs)` returned a `KmmResult`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationPkixExamples.kt:migration-csr-create"
    ```

    1. The subject is a `Name`.
    2. Requested extensions are typed values.
    3. `sign(tbs)` returns the `CertificationRequest` directly.

### Extensions

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/pkix/LegacyPkixExamples.kt:legacy-cert-extensions"
    ```

    1. `decodeFromPem` returned a `KmmResult`.
    2. Extensions were found by their OID. The result was an untyped `X509CertificateExtension`, whose value had to be decoded by hand.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationPkixExamples.kt:migration-cert-extensions"
    ```

    1. `Certificate.fromAsn1(…)` returns the certificate directly.
    2. `findExtension<T>()` returns the typed extension, here with its `ca` and `pathLenConstraint` fields. It requires `Signum.installPkix()`.

### Names

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/pkix/LegacyPkixExamples.kt:legacy-names"
    ```

    1. A distinguished name was a list of RDNs, and each attribute held an ASN.1 string.
    2. Finding the common name meant filtering all attributes.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationPkixExamples.kt:migration-names"
    ```

    1. `Name` wraps the RDNs, and typed attributes take plain strings.
    2. `commonNames` collects the `CommonName` attributes.

`Name.fromString("CN=Example Issuing CA,O=Example PKI,C=AT")` creates the same name from its RFC 2253 string, and `toRfc2253String()` turns it back into one. See [Distinguished Names](indispensable-pkix.md#distinguished-names).

!!! tip "New in Signum 4"
    _Indispensable PKIX_ also adds [`TrustAnchor` and `TrustStore`](indispensable-pkix.md#trust-anchors-and-trust-stores) and [certificate validation interfaces](indispensable-pkix.md#validation-interfaces).

<!-- migration:asn1pkix:end -->

<!-- migration:jc:start -->

## JOSE (Indispensable Josef)

_Indispensable Josef_ was reworked around typed JWS views. In short:

* **Headers:** `JwsHeader` is an interface. Implement it with your own serializable class, with exactly the header members you need.
* **Wire forms and typed views:** every JWS serialization has a wire form (`JwsCompact.Raw`, `JwsFlattened.Raw` and `JwsGeneral.Raw`, all of them `JwsRaw`) and a typed view (`JwsCompact<H, P>`, `JwsFlattened<H, P>` and `JwsGeneral<H, P>`) that decodes header and payload.
* **Signing:** `JwsSigner` creates all three serializations from Signum `Signer`s.
* **JWT:** `JsonWebToken` and the attestation models were removed. Implement `JwtPayload` for your claims.
* **Results:** no function returns a `KmmResult` anymore. Malformed input throws.

| 3.x | 4 |
| --- | --- |
| `JwsSigned<P>`, already deprecated in 3.x, with `JwsSigned.deserialize(…)` and `serialize()`. | Removed. Use `JwsCompact<H, P>`. |
| `JWS` was the sealed base of the wire forms. `getPayload(…)` returned a `KmmResult`. | `JwsRaw` is the sealed base. `getPayload(…)` returns the payload, and its `serialFormat` parameter is called `payloadFormat`. |
| `JwsCompact`, `JwsFlattened` and `JwsGeneral` mixed wire fields with decoded values such as `jwsHeader` and `signature`. | The wire forms `JwsCompact.Raw`, `JwsFlattened.Raw` and `JwsGeneral.Raw` hold the encoded parts. The typed views `JwsCompact<H, P>`, `JwsFlattened<H, P>` and `JwsGeneral<H, P>` expose `header`, `payload` and `signature`. |
| `JwsTyped<J, P>` wrapped a `JWS` and its payload, created with `jws.typed<P>()`. `JwsCompactTyped<P>`, `JwsFlattenedTyped<P>` and `JwsGeneralTyped<P>` were typealiases. | `JwsTyped<J, H, P>` is the sealed base of the typed views. Call `raw.typed<H, P>()` on a wire form. Typed views are created by parsing or signing only: their constructors and `copy()` are internal. |
| `JwsHeader` was a data class with a fixed set of members, including `notBefore`, `issuedAt`, `expiration`, attestation members, `vcTypeMetadata` and `clientId`. | `JwsHeader` is an interface with the registered header parameters, including the new `crit`. Implement it with a serializable class. |
| `JwsHeader.Part`, `JwsHeader.fromParts(…)` and `toPart()` split a header into protected and unprotected members. | `JwsHeaderWrapped<H>` combines a typed header with its protected and unprotected JSON members. |
| `JwsHeader.publicKey`, `keyAttestationParsed` and `verifierAttestationParsed` decoded embedded values. | Removed. Use `header.jsonWebKey?.toPublicKey()`. |
| `SignatureElement` exposed `jwsHeader` and `signature`, and its `unprotectedHeader` was a `JwsHeader.Part?`. | `SignatureElement.unprotectedHeader` is a `JsonObject?`. Decode headers and signatures through `JwsGeneral<H, P>`. |
| `JwsTyped(protectedHeader, payload, signer)` and `JwsCompact(protectedHeader, payload, signer)` signed with a `suspend (ByteArray) -> ByteArray` function. | `JwsSigner(signers).signCompact(protectedHeader, payload)` signs with Signum `Signer`s. |
| `JwsTyped(…)` and `JwsFlattened(…)` with protected and unprotected `JwsHeader.Part`s created a flattened JWS. | `JwsSigner(signers).signFlattened(header, payload, unprotectedHeaderMembers = …)` names the header members to leave unprotected. |
| `JwsGeneral(listOfFlattened)` and `List<JwsFlattened>.toJwsGeneral()` | `JwsSigner(signers).signGeneral(…)` or `List<JwsFlattened.Raw>.toGeneral()`. |
| `JwsCompact(string)` parsed the wire form. `JwsTyped<P>(string)` and `JwsCompact.parse<P>(string)` also decoded the payload, and `parse` returned a `KmmResult`. | `JwsCompact.Raw(string)` parses the wire form. `JwsCompact<H, P>(string)` also decodes header and payload. Malformed input throws a `SerializationException`. |
| `toJwsFlattened()`, `toJwsCompact()`, `toJwsFlattenedTyped()` and `toJwsCompactTyped()` | `toFlattened()` and `toCompact()`, on wire forms and typed views alike. |
| `JwsProtectedHeaderSerializer` and `JwsCompactStringSerializer` | Removed. `JwsCompactRawStringSerializer` serializes a `JwsCompact.Raw` as a string. The new `JwsTypedSerializerTemplate(headerSerializer, payloadSerializer)` provides serializers for the typed views. |
| `JsonWebToken` and the attestation models, such as `KeyAttestationJwt` and `ConfirmationClaim` | Removed. Implement `JwtPayload` for your claims. `JwtClaimNames` lists the registered claim names. |
| `at.asitplus.signum.indispensable.josef.io.InstantLongSerializer` | Removed. Use `at.asitplus.signum.indispensable.io.InstantLongSerializer`. |
| `CryptoPublicKey.toJsonWebKey()`, `JsonWebKey.toCryptoPublicKey()` and `CryptoPublicKey.jwkId`. The conversion back returned a `KmmResult`, and so did the `SymmetricKey` conversions. | `PublicKey.toJsonWebKey()`, `JsonWebKey.toPublicKey()` and `PublicKey.jwkId`. All conversions return the value and throw on failure. |
| `JsonWebKey.fromIosEncoded(…)` | Removed. Use `PublicKey.toJsonWebKey()`. |
| `JsonWebKey.curve` used the serializer of `ECCurve`. | `JsonWebKey.curve` uses `JwkCurveSerializer`, which knows P-256, P-384 and P-521 only. Encoding a JWK on any other curve throws. |
| `ES256`, `ES384` and `ES512` mapped to ECDSA without a curve. | `ES256`, `ES384` and `ES512` map to `EcdsaAlgorithm`s bound to P-256, P-384 and P-521, as RFC 7518 requires. Compare algorithms with `equalsCryptographically`. |
| JOSE algorithms implemented `Enumerable`, and `entries` was a `Collection`. | `Enumerable` is gone, and `entries` is a `Set`. `JwsAlgorithm.entries`, `JwsAlgorithm.Signature.entries` and `JsonWebAlgorithm.entries` are computed on each access from the registered providers, MAC and JWE algorithms first. |
| `JwsAlgorithm`, `JwsAlgorithm.Signature`, `.EC`, `.RSA`, `.MAC` and `JweAlgorithm` were sealed, so `when` over them could be exhaustive. | They are open, since JWS signature algorithms come from providers (see [JOSE and COSE](extensibility.md#jose-and-cose)). Add an `else` branch to `when`. Values are compared by identity. |
| `JweEncryption` and `JwkType` were enums. | They are classes with the same constants and `name` on their companion. `values()` and `valueOf()` are deprecated in favour of `entries`; `ordinal`, `Comparable`, `EnumSet`/`EnumMap` and exhaustive `when` are gone. |
| `JweAlgorithm`s were equal if their identifiers were, so `JweAlgorithm.UNKNOWN("A128KW")` equalled `JweAlgorithm.A128KW`. | Known algorithms compare by identity. `UNKNOWN` only equals another `UNKNOWN` with the same identifier. |
| `SignatureAlgorithm.toJwsAlgorithm()` returned a `KmmResult<JwsAlgorithm>`. | It returns `JwsAlgorithm.Signature` and throws `UnsupportedCryptoException` for algorithms without a JWS identifier. |
| `JwsAlgorithmSerializer` threw `NoSuchElementException` for unknown identifiers. | It throws `SerializationException`. |
| `JwsAlgorithm.Signature.digest` | Deprecated. Use `algorithm.preHashedSignatureFormat`. |
| `JweAlgorithm.Symmetric.algorithm` and `JweEncryption.algorithm` had three type parameters. | They have two. |
| `JweEncrypted.deserialize(…)` returned a `KmmResult`. | It returns the value and throws on failure. |
| `JweEncryption.text` | Deprecated. Use `identifier`. |
| `serialize()` and `deserialize()` of `JsonWebKey`, `JsonWebKeySet` and `JweHeader` | Deprecated. Use `joseCompliantSerializer`. |

### Headers

`JwsHeader` is now an interface, and the example implements it with `AppHeader`, which adds a custom header member, `tenant`.
Signum 3.x could not do that at all: `JwsHeader` was a final data class with a fixed set of members, and every JWS type was bound to it.
See [Custom Headers and Typed Access](indispensable-josef.md#custom-headers-and-typed-access).

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/josef/LegacyJoseExamples.kt:legacy-jws-header"
    ```

    1. `JwsHeader` was a data class with a fixed set of members.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jws-custom-header"
    ```

    1. `tenant` is a custom header member.
    2. Members the application does not use are `@Transient` and `null`.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationJoseExamples.kt:migration-jws-header"
    ```

    1. The header is created like any data class.
    2. The custom member is serialized next to the registered ones.

### JWT Claims

`JsonWebToken` was removed. Implement `JwtPayload` with your own serializable class instead, with exactly the claims you need. See [JWT Payloads](indispensable-josef.md#jwt-payloads).

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/josef/LegacyJoseExamples.kt:legacy-jwt"
    ```

    1. `JsonWebToken` was Signum's model of the JWT claims.
    2. It was encoded with `joseCompliantSerializer`…
    3. …and decoded the same way.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/josef/JwtExample.kt:josef-jwt-claims"
    ```

    1. Time claims use the shared NumericDate serializer, `InstantLongSerializer`.
    2. Application-specific claims sit next to the registered ones.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationJoseExamples.kt:migration-jwt"
    ```

    1. The claims are created like any data class.
    2. They are encoded with `joseCompliantSerializer`…
    3. …and decoded the same way.

### Signing

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/josef/LegacyJoseExamples.kt:legacy-jws-sign"
    ```

    1. The signing function returned the raw signature bytes. For ECDSA, `rawByteArray` was the concatenation of `r` and `s`, as JWS requires.
    2. `JwsTyped(…)` signed the header and payload and returned a `JwsCompactTyped`.
    3. `toString()` returned the compact serialization.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationJoseExamples.kt:migration-jws-sign"
    ```

    1. `JwsSigner` takes Signum `Signer`s and picks the one that matches the header's `alg`. It also checks the header's `kid` and `jwk` against the signer's key.
    2. `signCompact(…)` signs the header and payload and returns a typed `JwsCompact`.
    3. `toString()` returns the compact serialization.

### Parsing

Parsing never verified the signature, and still does not. Verify it with `signatureInput` and `signature`, as shown in [Signing and Verification](indispensable-josef.md#signing-and-verification).

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/josef/LegacyJoseExamples.kt:legacy-jws-parse"
    ```

    1. `JwsTyped(…)` parsed the compact serialization and decoded the payload.
    2. The header was a member of the wrapped `JwsCompact`.
    3. The payload was a member of the wrapper.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationJoseExamples.kt:migration-jws-parse"
    ```

    1. `JwsCompact(…)` parses the compact serialization and decodes header and payload. To parse the wire form only, use `JwsCompact.Raw(…)`.
    2. The typed header is a member of the view.
    3. So is the payload.

### JSON Web Keys

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/josef/LegacyJoseExamples.kt:legacy-jwk"
    ```

    1. `toJsonWebKey(…)` returned the JWK directly.
    2. `toCryptoPublicKey()` returned a `KmmResult`.
    3. The key identifier was carried over as `jwkId`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationJoseExamples.kt:migration-jwk"
    ```

    1. `toJsonWebKey(…)` is unchanged, apart from its receiver type.
    2. `toPublicKey()` returns the key directly and throws on failure.
    3. The key identifier is carried over as `jwkId`, as before.

## COSE (Indispensable Cosef)

_Indispensable Cosef_ follows the reworked JOSE module: header models owned by your application with explicit placement of their parameters,
signing through a signer object, and raw messages with typed views on top that keep the received bytes. `CoseSigned`, `CoseMac`, `CoseBytes`, `CoseInput` and the `prepare`, `create`, `serialize` flow are gone.
`CoseKey` keeps its structure; only `KmmResult` is gone there. `CoseAlgorithm` and the COSE key types are no longer sealed or enums (see the table below).

### Changed Types and Functions

| 3.x | 4 |
| --- | --- |
| `CoseHeader` was a data class holding all standard parameters, with one instance per bucket. | `CoseHeader` is an interface. Your application declares one serializable model for both buckets, with a `@CborLabel` for every parameter, and names the labels to place in the unprotected bucket (`CoseHeaderWrapped`, like `JwsHeaderWrapped`). See [Header Models](indispensable-cosef.md#header-models). |
| `CoseSigned<P>` | `CoseSign1<H, P>`, a typed view of the raw message `CoseSign1.Raw`, which holds the unprotected header as a byte-exact `CborRaw`. |
| `CoseMac<P>` | `CoseMac0<H, P>`, a typed view of `CoseMac0.Raw`. |
| `CoseSigned.prepare(…)`, signing the encoded `CoseInput`, and `CoseSigned.create(…)` | `CoseSigner(signers).sign1(…)` builds the `Sig_structure`, signs it and assembles the structure. `CoseSigner.sign(…)` creates a `COSE_Sign` with several signatures. |
| `CoseMac.prepare(…)`, computing the tag, and `CoseMac.create(…)` | `CoseMacCreator(algorithm, key).mac0(…)` |
| `CoseSigned.serialize(…)` and `CoseSigned.deserialize(…)` | `encodeToByteArray()`, and `CoseSign1<H, P>(bytes)` or `CoseSign1.Raw(bytes).typed<H, P>()` to decode. Both are byte-exact. |
| `prepareCoseSignatureInput()` and `prepareCoseMacInput()` | `signatureInput()` and `macInput()`, built from the received protected-header bytes. |
| `CoseBytes.protectedHeader` was the parsed header, re-encoded for the signature input. | `raw.plainProtectedHeader` holds the protected header bytes as received; `protectedHeader` is the parsed model. |
| `CoseHeader.criticalHeaders` was a `String?`. | `criticalHeaders` is a `List<CoseHeaderLabel>?`, serialized with `CriticalHeadersSerializer`. RFC 9052 requires it to be non-empty, and signing requires you to process every critical parameter. |
| `CoseHeader.contentType` was a `String?`. | `contentType` is a `CoseContentType?`: either a `MediaType` or a CoAP `ContentFormat`. |
| `CoseHeader.certificateChain` was handled by `CoseHeaderSerializer`. | Annotate the property with `X5ChainSerializer`. |
| `deserialize(…)` of `CoseHeader`, `CoseInput`, `CoseBytes` and `CborWebToken` returned a `KmmResult`. | Decoding returns the value and throws on failure. The `serialize()` and `deserialize()` functions of `CoseKey` and `CborWebToken` are deprecated: use `coseCompliantSerializer`. |
| `CryptoPublicKey.toCoseKey(…)`, `CoseKey.toCryptoPublicKey()`, `CoseKey.fromDid(…)` and `CoseKey.fromCoordinates(…)` returned `KmmResult`s. | `PublicKey.toCoseKey(…)`, `CoseKey.toPublicKey()`, `CoseKey.fromDid(…)` and `CoseKey.fromCoordinates(…)` return the value and throw on failure. |
| `CoseKey.fromIosEncoded(…)` | Removed. Use `PublicKey.toCoseKey()`. |
| `toCoseAlgorithm()` returned a `KmmResult` and was also defined for `DataIntegrityAlgorithm`s. | `toCoseAlgorithm()` returns the `CoseAlgorithm` directly. The `DataIntegrityAlgorithm` variants were removed, and the new `Digest.toCoseAlgorithm()` returns a `CoseAlgorithm.Hash`. |
| `CoseAlgorithm` implemented `Enumerable`. | `Enumerable` is gone, and `entries` is a `Set`. `CoseAlgorithm.entries`, `DataIntegrity.entries` and `Signature.entries` are computed on each access from the registered providers, the algorithms that are not provider-based first. |
| `CoseAlgorithm` and its families (`Signature`, `MAC`, `SymmetricEncryption`, `Hash`, `HPKE`, …) and `CoseKeyParams` were sealed, so `when` over them could be exhaustive. | They are open, since COSE signature algorithms come from providers (see [JOSE and COSE](extensibility.md#jose-and-cose)). Add an `else` branch to `when`. Values are compared by identity. |
| `CoseKeyType`, `CoseEllipticCurve` and `CoseKeyOperation` were enums. | They are classes with the same constants and `name` on their companion. `values()` and `valueOf()` are deprecated in favour of `entries`; `ordinal`, `Comparable`, `EnumSet`/`EnumMap` and exhaustive `when` are gone. |
| `ECCurve.toCoseCurve()` covered every curve. | `ECCurve.toCoseCurve()` throws an `UnsupportedCryptoException` for curves without a COSE mapping, such as third-party curves. |
| `SpecializedPublicKey.toPublicKey()` and `SpecializedSymmetricKey.toSymmetricKey()` of `CoseKey` and `JsonWebKey` returned `KmmResult`s. | Both return the key and throw on invalid, missing or unsupported parameters. Cryptographic equality of a key that cannot be converted is `false`. |
| `CoseSigner` kept one signer per algorithm. | It keeps every registered signer and selects among those with the same algorithm by key ID. See [Key Selection](indispensable-cosef.md#key-selection). |
| ECDSA signatures were decoded independently of the curve. | The curve-specific ESP algorithms check the signature length against their curve. The generic ES algorithms do not, so verify with the curve of the key you trust. |
| `at.asitplus.signum.indispensable.cosef.InstantLongSerializer` | Deprecated. It delegates to `at.asitplus.signum.indispensable.io.InstantLongSerializer`, which decodes every RFC 8392 NumericDate, including floating-point values. |

### Received Protected Headers

Signatures and MACs cover the protected header bytes, so these bytes are now kept exactly as they were received:

* `raw.plainProtectedHeader` holds the received bytes.
* `signatureInput()` and `macInput()` build the input from these bytes, as RFC 9052, Section 4.4, requires. Signum 3.x re-encoded the parsed header instead, so verification failed for senders that encode their headers differently, for example in a different member order.
* `encodeToByteArray()` writes the received message unchanged, including unprotected parameters your model does not declare, so forwarding a message no longer breaks its signature or loses parameters.

See [Protected-Header Retention](indispensable-cosef.md#protected-header-retention) for an example.

Messages that were valid before keep their encoding: byte-array payloads, tag-24 payloads, empty protected headers, external AAD, and the
distinction between attached and detached payloads are unchanged. The read-only COSE views are covariant, and typed views have structural equality.

### Creating COSE_Sign1

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/cosef/LegacyCoseExamples.kt:legacy-cose-sign1"
    ```

    1. `prepare(…)` returned the `CoseInput` to sign.
    2. `.signature` was a `CryptoSignature`.
    3. `create(…)` took the signature as a `CryptoSignature.RawByteEncodable`.
    4. `serialize(…)` encoded the `COSE_Sign1`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationCoseExamples.kt:migration-cose-sign1"
    ```

    1. `CoseSigner` takes the signers it may choose from.
    2. `sign1(…)` builds the `Sig_structure`, signs it and assembles the `COSE_Sign1`. The header's algorithm selects the signer. `protectedHeader` is an `ExampleHeader`, see [Header Parameters](#header-parameters); all its parameters stay protected.
    3. `encodeToByteArray()` encodes the `COSE_Sign1`.

### Verifying COSE_Sign1

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/cosef/LegacyCoseExamples.kt:legacy-cose-verify"
    ```

    1. `deserialize(…)` returned a `KmmResult`.
    2. Only signature algorithms could be verified.
    3. `verifierFor(…)` returned a `KmmResult`.
    4. The signature input was built from the re-encoded protected header, and `verify(…)` returned a `KmmResult`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationCoseExamples.kt:migration-cose-verify"
    ```

    1. Decoding names the header model and the payload type, and returns the message directly.
    2. Only signature algorithms can be verified.
    3. `verifierFor(…)` returns the verifier directly.
    4. The signature input is built from the received protected header bytes, and `verify(…)` throws on an invalid signature.

### Header Parameters

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/cosef/LegacyCoseExamples.kt:legacy-cose-header"
    ```

    1. `criticalHeaders` was a plain string.
    2. So was `contentType`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationCoseExamples.kt:migration-cose-header"
    ```

    1. `CoseHeader` is an interface: the header model is yours, with a label for every parameter it declares. Where a parameter goes is chosen when signing.
    2. `criticalHeaders` is a non-empty list of `CoseHeaderLabel`s. Label 16 is `typ`.
    3. `contentType` is a `CoseContentType`.

!!! tip "New in Signum 4"
    `CoseHeader` gained the `x5t` (`certificateHash`), `x5u` (`certificateUrl`) and `CWT Claims` (`cwtClaims`) header parameters. See [Headers](indispensable-cosef.md#headers).

### COSE Keys

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/cosef/LegacyCoseExamples.kt:legacy-cose-key"
    ```

    1. `toCoseKey()` returned a `KmmResult`.
    2. So did `toCryptoPublicKey()`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationCoseExamples.kt:migration-cose-key"
    ```

    1. `toCoseKey()` returns the COSE key directly.
    2. `toPublicKey()` returns the key directly and throws on failure.

<!-- migration:jc:end -->

<!-- migration:core:start -->

## Serialization Details

* `Base64Strict` and `Base64UrlStrict` are no longer lenient: decoding enforces the expected padding, character set and line breaks.
* `InstantLongSerializer` decodes every JSON and CBOR NumericDate representation allowed by RFC 7519 and RFC 8392, including fractions and exponents. Decoded fractional seconds are retained, while encoding still writes whole seconds. Non-finite or out-of-range values throw `SerializationException`.
* `ECCurveSerializer`, `ECPointSerializer` and `ListSerializerTemplate` were removed. Certificate-chain serializers delegate to `ListSerializer`.
* `IosHomebrewAttestation.ClientData` writes version 2, with a DER-encoded public key, for keys that the legacy form cannot express. It continues to decode the legacy form.

## Platform Notes

* Implementations of `JavaKeyStoreOperationsProvider` must add `suspend` to `createKeyPair` and `getJKSSigner`.
* On Android, failed key creation rolls back the entries it created.
* The iOS Keychain continues to find and delete legacy bundle-id-tagged keys created before Supreme 0.14.0. Apps and extensions sharing an access group must coordinate concurrent creation of the same alias. Failed key creation is rolled back.
* `@SignumInternals` marks declarations that are public only for technical reasons and requires an explicit opt-in. PKIX validators use `@ExperimentalPkiApi`.
* `@Throws(Throwable::class)` is added to codec and conversion functions, so that Swift and Objective-C callers can observe thrown failures.
* Generating an RSA key with a public exponent of 3 or less (`publicExponent = RSAConfiguration.F0`) throws `IllegalArgumentException` on every platform before any key is generated; on some platforms the exponent used to be ignored. Use the default, `F4`. `F0` is deprecated. Existing keys with such exponents still decode and verify.

## Dependency Notes

_Indispensable_ newly depends on awesn1 0.10.1 (`crypto`, `oids` and `kxs-io`), and _Indispensable PKIX_ depends on cidre 0.4.0 and uri-kmp 0.0.21.

<!-- migration:core:end -->

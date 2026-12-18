# Migration from Signum 3.x / Supreme 0.x

## Overview

Signum 4.0 and Supreme 1.0 open _Signum_ up: third parties can now add algorithms, providers and platforms that work
just like the built-in ones. That took breaking changes, and we did not hold back where an old API stood in the way.
The good news: most of your migration is renaming types, fixing imports and deleting `getOrThrow()` calls.
JOSE, certificates and PKIX got a real rework, and the ASN.1 engine moved out into a library of its own,
[Awesome Syntax Notation One (awesn1)](https://a-sit-plus.github.io/awesn1/).

| 3.x / 0.x | 4 / 1 | Note |
| --- | --- | --- |
| `at.asitplus.signum:indispensable` | `at.asitplus.signum:indispensable` | Exposes awesn1 `crypto`, `oids` and `kxs-io` as API dependencies. |
| `at.asitplus.signum:indispensable-asn1` | `at.asitplus.awesn1:crypto`, `at.asitplus.awesn1:oids`, `at.asitplus.awesn1:kxs-io` | The old artefact is no longer published. _Indispensable_ brings the replacements as API dependencies. |
| `at.asitplus.signum:indispensable-oids` | `at.asitplus.awesn1:oids` | The old artefact is no longer published. |
| `at.asitplus.signum:indispensable-josef` | `at.asitplus.signum:indispensable-josef` | The old JWT and attestation payload models are removed. |
| `at.asitplus.signum:indispensable-cosef` | `at.asitplus.signum:indispensable-cosef` | The coordinates are unchanged. |
| None | `at.asitplus.signum:indispensable-pkix` | Adds typed extensions, names, attributes, trust anchors and validation interfaces. |
| `at.asitplus.signum:supreme` | `at.asitplus.signum:supreme` | `JKSProvider` is also available on Android. |

Signum 4.0 and Supreme 1.0 are built with Kotlin 2.4.21. The [changelog](CHANGELOG.md) lists every change; this guide
explains the ones you will actually trip over.

!!! tip "Let the IDE go first"
    Deprecated typealiases keep many old names compiling, and each one tells your IDE what to replace it with. Apply
    those quick fixes first; this guide covers everything they cannot.
    Nested old spellings such as `CryptoPublicKey.EC` do not compile at all, though; see [Renamed Types](#renamed-types).

### Reading This Guide

This guide has two audiences: you, and the coding assistant you may hand the migration to. We want AI-assisted
migration to be as effortless as doing it by hand, so the guide states everything explicitly, from the fate of every
old name to the package every type moved to, and it never relies on an IDE.

Each section covers one area. It opens with what changed and why, followed by tables and, where code changes, a pair
of tabs: **Signum 3.x / Supreme 0.x** shows the old code, **Signum 4 / Supreme 1** the same task in the new API. Both
tabs use the same data, key types and options, so the difference between them is exactly the migration. The old tab
always comes first: in a text-only rendering of this page, the first code block of a pair is the old API and the second
the new one.

Numbered markers in the code, such as (1), refer to the numbered list below the code block. Names such as `signer`,
`message` or `publicKey` come from the surrounding test and stand for your own values.

In the tables, **Breaks** means the old name no longer compiles. **Deprecated** (or **Deprecated alias**) means it
still compiles, with a warning that names the replacement. The compiler prints these warnings, so you need no IDE to
see them. An IDE quick fix also adds the imports the replacement needs; without one, look up the replacement's package
in [Moved Packages](#moved-packages). **Compiles** means the old code compiles unchanged, apart from
what the same cell lists. The [Feature Comparison](#feature-comparison) of the ASN.1 section defines its own status
words.

The exhaustive tables, listing every rename, every move and every changed function, are folded away below a summary
of what they contain. Expand them when you are looking for a particular name.

We suggest migrating in this order: dependencies, startup calls, renamed types and moved packages, the removal of
`KmmResult`, then the sections for the areas your project uses. Compile after each step.

??? info "For LLMs and agents: reading this page from its Markdown source"
    Every code block on this page is cut from a test that compiles and runs in CI: the old code against Signum 3.26.0 /
    Supreme 0.16.0 in `docs/migration-legacy`, the new code against the current release. Both live in the
    [GitHub repository](https://github.com/a-sit-plus/signum). In the Markdown source of this page, a code block holds
    no code, just a line that starts with `--8<--`, followed by a quoted `path:region`, for example
    `--8<-- "at/asitplus/signum/examples/migration/MigrationExamples.kt:migration-startup"`.

    * The path is relative to one of the source roots listed under `pymdownx.snippets` → `base_path` in
      `docs/mkdocs.yml`. The paths there are relative to `docs/`.
    * The region is the code between `// --8<-- [start:region]` and `// --8<-- [end:region]` in that file.
    * A marker `/* (n)! */` at the start of a code line belongs to the n-th item of the numbered list after the code
      block.
    * A line `=== "label"` starts a tab, and the block indented below it belongs to that tab.
    * A line `??? type "title"` or `!!! type "title"` starts a box, folded or open, and the block indented below it
      belongs to that box. The folded boxes hold the full tables: read them like any other part of the page.
    * Warning boxes whose titles say that code compiles but behaves differently, or that the compiler will not tell
      you, list changes a successful build does not prove you have handled, such as a plain `Cbor` that throws at
      runtime for COSE structures. Check each one against the code you migrate.

<!-- migration:core:start -->

## Startup

Operations now come from providers, and providers have to be registered before anyone can find them. So Signum 4
gains a startup call that 3.x never needed: run `Signum.installSupreme()` before the first _Supreme_ operation. Calling
it twice does no harm. This includes the operations that moved into _Indispensable_ packages, such as `Digest.digest`,
`mac`, `deriveKey`, `Signer.Ephemeral` and `verifierFor`: _Supreme_ still implements them. Forget the call, and they
throw `UnsupportedCryptoException`, because no provider is loaded.

_Indispensable_, _Indispensable Josef_ and _Indispensable Cosef_ install themselves lazily. Call
`Signum.installIndispensable()` yourself only when you register overrides and need them in a particular order
([Registration and Ordering](extensibility.md#registration-and-ordering)).
If you use _Indispensable PKIX_, call `Signum.installPkix()` before parsing any certificate, CSR, extension or name;
otherwise, extensions, names and attributes stay generic values.

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyCoreExamples.kt:legacy-startup"
    ```

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationExamples.kt:migration-startup"
    ```

## No More KmmResult

Say goodbye to `getOrThrow()`. No Signum API returns a `KmmResult` anymore: what used to be wrapped now comes back
directly, and failures are thrown, which keeps the happy path free of noise. The change touches almost every area:

* Key and algorithm conversions.
* Signer creation, private-key export, `trySetupUninterruptedSigning()`, and provider key creation, loading and deletion.
* Verifier creation and verification.
* Signing results, signature input conversion, and signing certificates and certification requests.
* JOSE codecs.
* COSE codecs.
* Symmetric and asymmetric encryption and decryption.
* Key derivation, MAC and digest operations.
* Key agreement.
* Platform-specific operations.

HPKE operations already returned values directly; they became `suspend`.

Where you expect a failure and want to handle it as a value, wrap the call in `catching { }`, which returns a
`KmmResult`, or in `catchingUnwrapped { }`, which returns a `kotlin.Result`. Both live in the `at.asitplus` package of
[KmmResult](https://github.com/a-sit-plus/kmmresult), which _Indispensable_ still exposes as an API dependency for
exactly this purpose.

!!! warning "Do not use `runCatching`"
    The standard library's `runCatching` catches every `Throwable`, including `CancellationException` and fatal errors such as `OutOfMemoryError`.
    Most Signum operations are `suspend`, and swallowing a `CancellationException` breaks structured concurrency: a cancelled coroutine happily keeps running.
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

`KmmResult` had one job: make sure no failure goes unnoticed. Signum 4 hands that job to Kotlin's
[return value checker](https://kotlinlang.org/docs/unused-return-value-checker.html). Every Signum module is compiled
with `-Xreturn-value-checker=full`, which marks Signum's API as must-use. Drop the result of a Signum call, say a
digest or a decrypted plaintext, and the compiler warns you. Failures are thrown, so they cannot slip by either.
Functions whose result you may safely ignore, such as `SignatureVerifier.verify` (which throws `InvalidSignature` on
failure), carry `@IgnorableReturnValue`.

To get these warnings in your own code, enable the checker in your build: add `-Xreturn-value-checker=check` to the
Kotlin compiler options, for example with `freeCompilerArgs.add("-Xreturn-value-checker=check")` inside
`kotlin { compilerOptions { … } }`.

!!! tip "Found a function that should be ignorable?"
    If the checker nags about a Signum function whose result you can safely ignore, we have most likely forgotten to
    annotate it with `@IgnorableReturnValue`. Tell us: [open an issue on GitHub](https://github.com/a-sit-plus/signum/issues/new?title=Missing%20%40IgnorableReturnValue%3A%20%3Cfunction%3E&body=%2A%2AFunction%2A%2A%0A%3C%21--%20Fully%20qualified%20name%20and%20signature%2C%20e.g.%20at.asitplus.signum.indispensable.sign.SignatureVerifier.verify%28...%29%20--%3E%0A%0A%2A%2AModule%20and%20version%2A%2A%0A%3C%21--%20e.g.%20at.asitplus.signum%3Aindispensable%3A4.0.0%20--%3E%0A%0A%2A%2AWhy%20its%20return%20value%20can%20safely%20be%20ignored%2A%2A%0A%3C%21--%20e.g.%20the%20function%20throws%20on%20failure%20and%20returns%20its%20input%20only%20for%20chaining%20--%3E%0A%0A%2A%2ACall%20site%20that%20triggers%20the%20warning%2A%2A%0A%60%60%60kotlin%0A%0A%60%60%60%0A).

## Renamed Types

The redundant `Crypto` prefixes are gone. Keys, signatures and algorithms are interfaces now, so that providers can
bring their own implementations, and the concrete key, signature, signature algorithm, signer and verifier types live
in `at.asitplus.signum.indispensable.sign`. Here are the most common renames side by side:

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
    4. `SignatureAlgorithm.ECDSA` is now `EcdsaAlgorithm`, with constants such as `EcdsaAlgorithm.withSHA384`. SHA-384, because an ephemeral EC key is on P-384 now ([Ephemeral Signers](#ephemeral-signers)).
    5. `CryptoSignature.EC` is now `EcdsaSignature`.
    6. `Verifier` is now `SignatureVerifier`.

!!! warning "Nested old spellings do not compile"
    Deprecated typealiases keep `CryptoPublicKey`, `CryptoPrivateKey` and `CryptoSignature` compiling, as well as the
    nested aliases `PublicKey.EC`, `PrivateKey.EC` and `Signature.EC` and their `RSA` counterparts.

    Kotlin cannot reach a nested alias through another typealias, though: **`CryptoPublicKey.EC` fails with
    "Unresolved reference 'EC'"**. The same goes for:

    * `CryptoPublicKey.RSA`, `CryptoPrivateKey.EC` / `.RSA`, `CryptoPrivateKey.WithPublicKey` and
      `CryptoSignature.EC` / `.RSA`
    * types nested in an aliased class, such as `PrivateKey.EC.WithPublicKey`
    * old imports of moved nested types: `SignatureResult.Success` (from `…supreme`), `Signer.ECDSA` and
      `Signer.WithAlias` (from `…supreme.sign`), and `KeyAgreementPrivateValue.ECDH` (from `…indispensable`)

    Use the new names, such as `EcdsaPublicKey`, and import moved types from their [new packages](#moved-packages).

??? abstract "Every renamed type and function, and whether old code still compiles"
    Every renamed or reshaped type, function and member. The third column tells you what happens to code that still
    uses the old name: it compiles with a deprecation warning, compiles unchanged, or breaks.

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
    | `CryptoSignature.EC.fromRawBytes`, `parseFromJca` and `parseFromJcaP1363` | `EcdsaSignature.fromP1363Bytes` and `EcdsaSignature.fromRawSignatureValue` | Breaks. The deprecated `EcdsaSignature.fromRawBytes`, `parseFromJca` and `parseFromJcaP1363` compile, and so do the deprecated `Signature.parseFromJca(input, algorithm)` and `RsaSignature.parseFromJca` |
    | `CryptoSignature.RawByteEncodable` / `.NotRawByteEncodable` / `.rawByteArray` | The extension properties `Signature.joseBytes` (import from `at.asitplus.signum.indispensable.josef`) and `Signature.coseBytes` (from `…indispensable.cosef`), `EcdsaSignature.DefiniteLength.p1363Bytes` and `RsaSignature.rawBytes` | Breaks |
    | `CryptoSignature.CryptoSignatureSerializer` | None. Keys and signatures are not kotlinx-serializable | Breaks |
    | `SpecializedCryptoPublicKey` / `toCryptoPublicKey()` | `SpecializedPublicKey` / `toPublicKey()` | Deprecated alias and member. `toCryptoPublicKey()` no longer returns a `KmmResult` |
    | `CryptoPrivateKey.fromIosEncoded(…)` | `SecKeyRef?.toPrivateKey()` on iOS | Deprecated `PrivateKey.fromIosEncoded`, which throws instead of returning a `KmmResult` |
    | `CryptoPublicKey.fromIosEncoded(…)`, `CryptoPublicKey.iosEncoded` and `CryptoPrivateKey.attributes` | `SecKeyRef?.toPublicKey()` on iOS, or the deprecated `EcdsaPublicKey.fromIosEncoded` / `RsaPublicKey.fromIosEncoded`; the extension `PublicKey.iosEncoded` (import from `at.asitplus.signum.indispensable`); PKCS#8 attributes are not kept | Breaks |
    | `SecKeyRef?.toCryptoPublicKey()` / `toCryptoPrivateKey()` and `CryptoSignature.iosEncoded` on iOS | `toPublicKey()` / `toPrivateKey()` and `Signature.secKeySignature` | Deprecated aliases. `toCryptoPrivateKey()` no longer returns a `KmmResult` |
    | JCA conversions `toJcaPublicKey()` and `toJcaPrivateKey()` on the JVM and Android, returning `KmmResult`s | `PublicKey.toJcaPublicKey()`, `EcdsaPublicKey.toJcaPublicKey()`, `RsaPublicKey.toJcaPublicKey()` and the `toJcaPrivateKey()` counterparts in `at.asitplus.signum.indispensable`, returning the JCA key directly | Breaks where the result is unwrapped. Remove `getOrThrow()` |
    | `java.security.PublicKey.toCryptoPublicKey()` and `java.security.PrivateKey.toCryptoPrivateKey()` (and their EC and RSA variants), returning `KmmResult`s | `toPublicKey()` and `toPrivateKey()` on the JCA keys, in `at.asitplus.signum.indispensable`, returning the key directly | Deprecated aliases, which no longer return a `KmmResult` |
    | `getJcaPublicKey()` and `CryptoPublicKey[.EC/.RSA].fromJcaPublicKey(…)`, already errors in 3.26.0 | `toJcaPublicKey()` and `toPublicKey()`, as above | Breaks |
    | `CryptoPublicKey.RSA.Size.RSA_3027` | `RsaPublicKey.Size.RSA_3072` | Breaks, like every nested old spelling. `RsaPublicKey.Size.RSA_3027` is a deprecated alias |
    | `EncryptedPrivateKey` | awesn1 `EncryptedPrivateKeyInfo` | Breaks |
    | `SignatureAlgorithm` in `…indispensable` | `SignatureAlgorithm` in `…indispensable.sign` | Breaks. Update the import |
    | `SignatureAlgorithm.ECDSA(digest, requiredCurve)` | `EcdsaAlgorithm(digest, requiredCurve = null)`, no longer a data class | Deprecated alias `SignatureAlgorithm.ECDSA`. `copy` and `componentN` break |
    | `SignatureAlgorithm.ECDSAwithSHA256/384/512` | `EcdsaAlgorithm.withSHA256/384/512` | Deprecated alias |
    | `SignatureAlgorithm.RSA(digest, padding)` | `RsaAlgorithm(padding, digest)` with an `RsaAlgorithm.Padding`, or `RsaAlgorithm` with `RsaAlgorithm.Parameters.Pkcs1Padded` / `.PssPadded` | Breaks. The deprecated alias `SignatureAlgorithm.RSA` remains, but the constructor takes the padding first, as an `RsaAlgorithm.Padding`. `padding` is now `parameters.type`, and `RsaAlgorithm` is no longer a data class |
    | `SignatureAlgorithm.RSAwithSHA…` | `RsaAlgorithm.withSHA…and…Padding` | Deprecated alias |
    | `RSAPadding` for signatures | `RsaAlgorithm.Padding` | Breaks |
    | `SignatureAlgorithm.entries`, `SignatureAlgorithm.ECDSA.entries`, `SignatureAlgorithm.RSA.entries` | Removed: providers can add algorithms at any time, so there is no list of all of them. Decode identifiers (`SignatureAlgorithm.fromAsn1`) or use the constants | Breaks |
    | `SignatureAlgorithm.preHashedSignatureFormat` extension in Supreme | `SignatureAlgorithm.preHashedSignatureFormat` member | Breaks at the import only. Remove the old import |
    | `X509SignatureAlgorithm` and its helper types | `SignatureAlgorithm` with `.asn1` and `SignatureAlgorithm.fromAsn1(…)` | Breaks |
    | `DataIntegrityAlgorithm` and `SpecializedDataIntegrityAlgorithm` | `SignatureAlgorithm` or `MessageAuthenticationCode` | Breaks |
    | Supreme `Signer`, `Signer.ECDSA` and `Signer.RSA` | `Signer`, `ECDSASigner` and `RSASigner` in `…indispensable.sign`. Exportable signers are `ExportableECDSASigner` and `ExportableRSASigner` | Deprecated aliases `…supreme.sign.Signer` and `…indispensable.sign.Signer.ECDSA` / `.RSA`. `…supreme.sign.Signer.ECDSA` breaks |
    | `Signer.ECDSA.curve` | `ECDSASigner.curve` extension in `…indispensable.sign` | Breaks |
    | Android Keystore and iOS Keychain signers' `exportPrivateKey()` | Removed. Only `Signer.WithExportableKey` exports its key; Java key store signers still do | Breaks |
    | `EphemeralKey` and its `signer()` / `exportPrivateKey()` | `Signer.Ephemeral` creates one signer; see [EphemeralKey](#ephemeralkey) | Breaks |
    | `Signer.Ephemeral` returning `KmmResult<Signer>` | Suspending `Signer.Ephemeral` returning `Signer.WithExportableKey` | Breaks. Remove `getOrThrow()`, call it from a coroutine and import the `ec` / `rsa` accessors; see [Ephemeral Signers](#ephemeral-signers) |
    | `EphemeralSigningKeyConfiguration` and related configuration types | `EphemeralSignerConfiguration` in `at.asitplus.signum.dsl` | Breaks |
    | `SignatureAlgorithm.signerFor(CryptoPrivateKey.WithPublicKey<*>)` | Suspending `signerFor(PrivateKey.WithPublicKey)` in `…indispensable.sign`, returning `Signer.WithExportableKey` | Breaks. Update the import, remove `getOrThrow()` and call it from a coroutine |
    | `Signer.sign(ByteArray)` and `sign(Sequence<ByteArray>)` members | Extension functions `sign` in `…indispensable.sign` | Breaks. Import `at.asitplus.signum.indispensable.sign.sign` |
    | Supreme `Verifier` | `SignatureVerifier` | Breaks |
    | `Verifier.EC` / `.RSA` | `EcdsaVerifier` / `RsaVerifier` | Breaks. The deprecated aliases `SignatureVerifier.ECDSA` / `.RSA` compile |
    | `PlatformVerifier`, `KotlinVerifier` and their configuration | Provider selection through `VerifierConfiguration`; see [Verifier Configuration](#verifier-configuration) | Breaks |
    | `SignatureAlgorithm.verifierFor(…)` in Supreme | Suspending `verifierFor(…)` in `…indispensable.sign`, returning `SignatureVerifier` | Breaks. Update the import, remove `getOrThrow()` and call it from a coroutine |
    | `SignatureAlgorithm.platformVerifierFor(…)` | `verifierFor(…)` | Deprecated. Now suspending, returns the verifier directly and forwards to `verifierFor` |
    | `Signer.makeVerifier` / `makePlatformVerifier` | Suspending `makeVerifier` with `VerifierConfiguration`. `makePlatformVerifier` was removed | Breaks. Update the import of `makeVerifier`, remove `getOrThrow()` and call it from a coroutine |
    | `SignatureResult` with `Success`, `Failure` and `Error` in `…supreme` | `SignatureResult` with `Success` and `Failure` in `…indispensable.sign`. Unexpected failures throw | Breaks. Update the import: the deprecated alias `…supreme.SignatureResult` does not reach `Success` and `Failure`. Branches on `Error` break |
    | `SignatureResult` helpers `signature`, `signatureOrNull`, `isSuccess`, `asKmmResult()`, `map`, `modify` and `FromException` in `…supreme` | `signature` and `map` in `…indispensable.sign`. The others were removed: use `catching { result.signature }`, or `is SignatureResult.Success` | Breaks. Update the import |
    | `UserInitiatedCancellationReason` and `UnlockFailed` in `…supreme` | `UserInitiatedCancellation` and `UnlockFailed` in `…indispensable.sign` | Deprecated aliases in `…supreme`. `UserInitiatedCancellationReason` was renamed as well |
    | `InvalidSignature` in `…supreme.sign` | `InvalidSignature` in `…indispensable.sign` | Deprecated alias |
    | `SignatureInput` / `SignatureInputFormat` in `…supreme.sign` | Same names in `…indispensable.sign`. `SignatureInput.convertTo` suspends and returns `SignatureInput` directly, and `SignatureInput.unsafeCreate` needs the `HazardousMaterials` opt-in | Breaks. Update the import |
    | `Signer.sign(TbsCertificate)` / `Signer.sign(TbsCertificationRequest)` in `…supreme` | Functions of the same name in `…indispensable.sign`, returning `Certificate` / `CertificationRequest` | Breaks. Update the import |
    | `Digest` enum | `Digest` interface and the sealed `WellKnownDigest` in `…indispensable.digest` | Breaks. Update the import. Constants such as `Digest.SHA256` remain |
    | Supreme `Digest.digest` | Suspending `Digest.digest` in `…indispensable.digest` | Breaks. Update the import |
    | JCA `Digest.jcaName` and related public extensions | Internal. Use `Digest.getJCAMessageDigestInstance(…)` | Breaks |
    | `MessageAuthenticationCode` and `SpecializedMessageAuthenticationCode` | Open `MessageAuthenticationCode` and `SpecializedMessageAuthenticationCode` in `…indispensable.mac` | Breaks. Update the import |
    | `HMAC` enum with `entries`, `byOID` and `invoke(Digest)` | `HMAC` class in `…indispensable.mac`, with constants and `byDigest(WellKnownDigest)`. Use `MessageAuthenticationCode.asn1` and `MessageAuthenticationCode.fromAsn1(…)` for ASN.1 | Breaks. Update the import. Constants such as `HMAC.SHA256` remain |
    | Supreme `MessageAuthenticationCode.mac` | Suspending `mac` in `…indispensable.mac`, returning `ByteArray` directly | Breaks. Update the import |
    | `HKDF` and `PBKDF2` enums, sealed `KDF` | `HKDF` and `PBKDF2` data classes with companion constants. `KDF` is an open interface | Compiles. Enum members such as `entries`, `values()`, `name` and `ordinal` are gone |
    | Supreme `KDF.deriveKey` | `deriveKey` in `…indispensable.kdf`, returning `ByteArray` directly | Breaks. Update the import |
    | `KeyAgreementPrivateValue` / `KeyAgreementPublicValue` in `…indispensable` | Same names in `…indispensable.agree` | Deprecated aliases. Their nested `ECDH` types break: update the import. `ECDH.asCryptoPublicKey()` is a deprecated alias of `asPublicKey()` |
    | Supreme `keyAgreement(…)` | `keyAgreement(…)` in `…indispensable.agree`, returning `ByteArray` directly | Breaks. Update the import |
    | `KeyAgreementPrivateValue.ECDH.Ephemeral(…)` returning `KmmResult` | Suspending factory returning the ECDH value directly, still in `…supreme.agree` | Breaks. Import `KeyAgreementPrivateValue` from `…indispensable.agree`, remove `getOrThrow()` and call it from a coroutine |
    | `ECCurve` enum | Open `ECCurve` and `PrimeFieldWeierstrassCurve` interfaces | Compiles. Constants such as `ECCurve.SECP_256_R_1` remain. `modulus`, `a`, `b`, `generator` and `coordinateLength` are members of `PrimeFieldWeierstrassCurve` only, which is what the constants and `EcdsaPublicKey.curve` return |
    | `ECCurve.entries` / `values()` / `valueOf()` / `ordinal` | Removed. Use the constants `ECCurve.SECP_256_R_1`, `SECP_384_R_1` and `SECP_521_R_1`. `name` remains | Breaks |
    | `ECCurve.withOid(oid)` | Removed: _Signum_ has no public curve lookup. Decode the key instead (`PublicKey.fromAsn1`), which yields its curve | Breaks |
    | `ECCurve.of(bits)` | Removed. Pick the constant with the `scalarLength` you need | Breaks |
    | `ECCurve.jwkName` | `JwkCurve` in _Indispensable Josef_, the JWK `crv` value (`JwkCurve.P256` and its siblings) | Breaks |
    | `ECCurve.cofactor: Int` | `ECCurve.cofactor: BigInteger`, so that large cofactors (e.g. of BLS12-381) fit. Compare with `BigInteger.ONE` instead of `1` | Breaks |
    | `ECPoint` sealed class and its nested point classes | `PrimeFieldWeierstrassCurve.Point`. `ECPoint` itself is removed | Breaks |
    | `ECPoint` arithmetic receivers | Same operations on `PrimeFieldWeierstrassCurve.Point` | Breaks |
    | `RFC9380.map_to_curve_simple_swu(curve)` returning an `ECPoint` | Returns `RFC9380.AffineCoordinates` (`x`, `y`), since `map_to_curve` output need not lie in the prime-order subgroup. The hash-to-curve suites still return points | Breaks |
    | `AsymmetricEncryptionAlgorithm` and encryption `RSAPadding` | Same names. `AsymmetricEncryptionAlgorithm` is no longer sealed, so that provider-defined algorithms can implement it. Encryption `RSAPadding.entries`, a closed set, returns a `Set`, and it and `RSAPadding.fromString` need the `HazardousMaterials` opt-in, because they include `PKCS1` and `NONE` | Breaks. Add an `else` branch to a `when` over an `AsymmetricEncryptionAlgorithm`, and opt in where you use `entries` or `fromString` |
    | Attestation certificate chains and public keys using the old types | `Certificate` and `PublicKey`. The iOS client data uses a custom versioned serializer. Decoding keeps the DER bytes in `SelfAttestation.rawCertificate` and `AndroidKeystoreAttestation.rawCertificateChain`; `certificate` and `certificateChain` parse them on first access and throw there if they are malformed. `SelfAttestation` takes the DER bytes or a `Certificate`, `AndroidKeystoreAttestation` the DER chain or a `CertificateChain`. Neither is a data class anymore, so `copy` and `componentN` are gone | Breaks |
    | `CryptoException` | `UnsupportedCryptoException` and `CryptoOperationFailed`, with standard exception superclasses | Breaks |
    | `KnownOIDs` in the old ASN.1 module | `at.asitplus.awesn1.KnownOIDs` | Breaks. Update the import |
    | Signing providers and their signers in `…supreme.os` | Same names and package, with unwrapped results. Android and iOS configuration types moved to `at.asitplus.signum.dsl` | Breaks. Remove `getOrThrow()`, import the DSL accessors and update the configuration imports; see [Platform Key Stores](#platform-key-stores) |
    | `JKSProvider` on the JVM only | `JKSProvider` on the JVM and Android | Compiles |

## Moved Packages

Types now live where they belong: data types and their operations in _Indispensable_, DSL configuration in
`at.asitplus.signum.dsl`, and the ASN.1 engine, OID properties included, in awesn1. Most moves follow the package
boundaries below, so a search-and-replace on the imports gets you most of the way:

* Keys, signatures, signature algorithms, signers and verifiers: `at.asitplus.signum.indispensable.sign`.
* Digests, MACs, key derivation and key agreement: `…indispensable.digest`, `…indispensable.mac`,
  `…indispensable.kdf` and `…indispensable.agree`, operations included.
* DSL configuration, from `FeaturePreference` to the platform signer configurations: `at.asitplus.signum.dsl`.
* ASN.1 and OIDs: `at.asitplus.awesn1`.

!!! warning "Star imports of old and new packages clash"
    Some moved types keep a deprecated alias of the same name in their old package. If you import both packages with a
    star, such as `at.asitplus.signum.supreme.sign.*` and `at.asitplus.signum.indispensable.sign.*`, names like `Signer`
    and `InvalidSignature` are ambiguous and do not compile. Drop the old star import, or import these types by name.

??? abstract "Every moved type, from its old package to its new one"
    | Old package | New package | Types |
    | --- | --- | --- |
    | `…indispensable` | `…indispensable.sign` | `SignatureAlgorithm`, `SpecializedSignatureAlgorithm`, and the former `CryptoPublicKey.EC/RSA`, `CryptoPrivateKey.EC/RSA` and `CryptoSignature.EC/RSA`. Signature `RSAPadding` becomes `RsaAlgorithm.Padding` |
    | `…supreme.sign` | `…indispensable.sign` | `Signer`, `SignatureInput`, `SignatureInputFormat`, `InvalidSignature`, `verifierFor`, `signerFor`, `makeVerifier`, the `verify` extensions, and `sign(ByteArray)`, now an extension too |
    | `…supreme` | `…indispensable.sign` | `SignatureResult` and its `signature` and `map` extensions, `UnlockFailed`, and `UserInitiatedCancellationReason` as `UserInitiatedCancellation`. Signing extensions for `TbsCertificate` and `TbsCertificationRequest` |
    | `…supreme.hash` | `…indispensable.digest` | `Digest.digest(…)` |
    | `…indispensable` | `…indispensable.digest` | `Digest`, and the new `WellKnownDigest` |
    | `…indispensable` / `…supreme.mac` | `…indispensable.mac` | `MessageAuthenticationCode`, `SpecializedMessageAuthenticationCode`, `HMAC`, `mac(…)` |
    | `…supreme.kdf` | `…indispensable.kdf` | `KDF.deriveKey(…)`. `HKDF.expandStep` and `extractStep` stay in Supreme |
    | `…indispensable` / `…supreme.agree` | `…indispensable.agree` | `KeyAgreementPrivateValue`, `KeyAgreementPublicValue`, `UsableECDHPrivateValue`, `keyAgreement(…)`. `ECDH.Ephemeral(…)` stays in `…supreme.agree` |
    | `…supreme.dsl` | `at.asitplus.signum.dsl` | `DSL`, `DSLConfigureFn`, `FeaturePreference`, `REQUIRED`, `PREFERRED`, `DISCOURAGED` |
    | `…supreme.os` / `…supreme.sign` | `at.asitplus.signum.dsl` | Signer, signing-provider, platform, Android and iOS configuration types. The `JKSProvider` configuration types stay in `…supreme.os` |
    | `…supreme.sign` | `at.asitplus.signum.dsl` | `EphemeralSignerConfiguration`. `EphemeralSigningKeyConfiguration` was removed |
    | None | `at.asitplus.signum.dsl` | The new `InMemorySignerConfiguration`, `VerifierConfiguration`, `JVMEphemeralConfiguration`, `JCAProviderRef`, and platform signer configurations |
    | `…indispensable.pki` | `…indispensable.pki` | `X509Certificate` and `Pkcs10CertificationRequest` become `Certificate` and `CertificationRequest`. The TBS classes, name types, `AlternativeNames` and `CertificateChain` are reshaped in the same package |
    | `…indispensable.josef.io` | `…indispensable.io` | Use the shared `InstantLongSerializer`; the JOSE-specific one was removed |
    | `…indispensable.cosef` | `…indispensable.io` | The deprecated COSE `InstantLongSerializer` delegates to the shared serializer |
    | `at.asitplus.signum.indispensable.asn1` | `at.asitplus.awesn1` | ASN.1 values, OIDs, tags, bit sets and identifiers |
    | `…indispensable.asn1.encoding` | `at.asitplus.awesn1.encoding` | `Asn1.Sequence` builder, `Asn1Element.parse`, and ASN.1 encoding helpers |
    | `…indispensable.asn1` OID properties | `at.asitplus.awesn1` | OID extension properties such as `rsaEncryption` |
    | `at.asitplus.signum` in `indispensable-asn1` | `at.asitplus.signum` in _Indispensable_ | `Enumerable` and `Enumeration` were removed, see [Algorithms, Curves and Known Values](#algorithms-curves-and-known-values) |
    | None | `at.asitplus.awesn1.crypto[.pki]` | The new awesn1 wire models, such as `SubjectPublicKeyInfo`, `Pkcs8PrivateKeyInfo`, `X509Certificate`, `X509AlgorithmIdentifier` and `X500Name` |

## Keys, Signers and Verifiers

<a id="ephemeral-keys-and-ephemeral-signers"></a>

### Ephemeral Signers

`Signer.Ephemeral` is now `suspend` and returns a `Signer.WithExportableKey` directly.
A signer's algorithm is fixed the moment it is created, so the EC and RSA configurations take a single `digest` (and,
for RSA, a single `padding`) instead of a set of allowed values. Without them, an RSA signer still signs with SHA-256
and PSS. An EC signer without a `curve` is on **P-384** now, and signs with SHA-384 unless you set a `digest`. Supreme
0.x used P-256. Set `curve` if your code depends on P-256: the tabs below create keys on different curves.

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

`SignatureResult` keeps what you can sensibly react to: a signature, or a user who cancelled the prompt
(`UserInitiatedCancellationReason` became `UserInitiatedCancellation`). `SignatureResult.Error` is gone, and
everything unexpected is thrown. `SignatureVerifier.verify` is `suspend` and throws `InvalidSignature` from
`at.asitplus.signum.indispensable.sign` for an invalid signature.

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
    The following example loads a private key from a PEM string and creates a signer from it. It shows the API, not how
    you should obtain a signer. Handling a private key directly is almost always a security smell: once the key is in
    your process memory, it can be copied, logged or leaked.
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

    1. `PrivateKey.fromAsn1` decodes the PEM directly and throws on failure. `PrivateKey.WithPublicKey` no longer takes a type parameter.
    2. `signerFor` now returns a signer directly and throws on failure.

### Exporting Private Keys

!!! warning "Exporting private keys is a security smell"
    Exported private key material is no longer protected by the platform: whoever holds the bytes holds the key.
    Prefer keys that never leave the secure hardware or key store they were created in, and design your protocols so that they never need to export them.
    Export only ephemeral keys, and only when you have a concrete reason to.

In 3.x, every signer had an `exportPrivateKey()`, which Android Keystore and iOS Keychain signers then refused. Now
only `Signer.WithExportableKey` has one, so those signers cannot even be asked. Signers of a Java key store still
implement it. `exportPrivateKey()` suspends and still requires the
`SecretExposure` opt-in.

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

The signing providers keep their names and their calls. Key creation returns the signer directly,
`getSignerForKey` does the same, `deleteSigningKey` returns nothing, and all of them throw on failure. `JKSProvider`
now runs on Android, too.
The configuration accessors (`ec`, `rsa`, `purposes`, `hardware`, `protection`, `factors`) are extension properties
now, so they need imports; see [DSL Imports](#dsl-imports).

#### JVM

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/core/LegacyJvmKeyStoreExamples.kt:legacy-keygen-jvm"
    ```

    1. Opening a key store file returned a `KmmResult`.
    2. `file` selected a key store on disk, here an existing PKCS#12 file, and `password` unlocked it.
    3. Key creation returned a `KmmResult`. Each new key was written to the file before the call returned.
    4. `ec` was a member of the JKS configuration.
    5. The allowed digests were part of the key configuration. Signers did not look at them: without a configured
       digest, they signed with SHA-256.
    6. A password could protect the private key in the keystore.
    7. The certificate validity period was configurable.
    8. RSA keys were created through the same provider.
    9. A second provider on the same file loaded the saved key.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationJvmExamples.kt:migration-keygen-jvm"
    ```

    1. Opening a key store file returns the provider directly.
    2. `file` selects a key store on disk, here an existing PKCS#12 file, and `password` unlocks it.
    3. Key creation returns the signer directly. Each new key is written to the file before the call returns.
    4. Configure the key through the imported `ec` accessor.
    5. The allowed digests are part of the key configuration, and **the key's certificate now records them**. Every
       signer for the key picks its digest from them, as on Android and iOS: this key signs with SHA-256 without being
       told. Keys created by Supreme 0.x have no such record and keep the old default; see
       [Platform Notes](#platform-notes).
    6. A password may protect the private key in the keystore.
    7. The certificate validity period is configurable.
    8. RSA keys are created through the same provider, with `RsaAlgorithm.Padding` instead of `RSAPadding`.
    9. A second provider on the same file loads the saved key, and its signer uses the recorded digest.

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

!!! warning "Keychain keys from Supreme 0.x do not load while the device is locked"
    Supreme 0.x stored the public key of every Keychain key with the default protection class,
    `kSecAttrAccessibleWhenUnlocked`, whatever `availability` said. The private key followed `availability`, but
    `getSignerForKey` reads the public key and its metadata first. So while the device is locked, it fails with
    `errSecInteractionNotAllowed` (-25308), and signing in background tasks breaks
    ([#498](https://github.com/a-sit-plus/signum/issues/498)).

    Supreme 1 gives the public key the configured availability, but only for keys it creates. We do not convert
    existing keys in place. **Re-create every Keychain key that must work while the device is locked.**

    Old keys still load while the device is unlocked, so you can roll over: create the new key under a new alias,
    register or certify it with the help of the old one where your protocol needs that, then delete the old key with
    `deleteSigningKey`. Without such a step, delete the old key first and create the new one under its alias.

### EphemeralKey

`EphemeralKey` is gone. In Supreme 0.x, one ephemeral key could hand out several signers with different digests
(and, for RSA, different paddings), restricted by a key-level policy of allowed algorithms.

We removed it on purpose. One key used with several algorithms is key reuse, which well-designed protocols avoid,
and using the same RSA key with both PKCS#1 v1.5 and PSS padding is explicitly advised against. In Signum 4,
`Signer.Ephemeral` creates the key and its signer together, and the signer's algorithm is fixed.

So create one ephemeral signer per algorithm. You could export the private key and create further signers from it with
`signerFor`, but that drags the key material into your code; see [Exporting Private Keys](#exporting-private-keys).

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

Platform verifiers and pure-Kotlin verifiers are no longer two worlds: `PlatformVerifier`, `KotlinVerifier` and their
configuration types are gone, and providers decide who verifies.
Picking a JCA provider on the JVM and Android still works. Supreme 0.x wrote `verifierFor(publicKey) { provider = "BC" }`;
with `VerifierConfiguration`, this becomes `verifierFor(publicKey) { jvm { provider = JCAProviderRef.Of("BC") } }`,
with `jvm` and `JCAProviderRef` imported from `at.asitplus.signum.dsl`.

### DSL Imports

DSL types moved to `at.asitplus.signum.dsl`. The accessors `ec`, `rsa`, `hardware`, `purposes`, `attestation`,
`protection`, `factors`, `signer`, `unlockPrompt` and `jvm` are extension properties now, which is what lets add-ons
such as ML-DSA contribute accessors of their own. The price is an import per accessor, for example
`import at.asitplus.signum.dsl.ec`.

### Suspending Operations

Operations now run through providers, and a provider may well need to suspend, for example to talk to a hardware
module. So the operations below became `suspend`. Signing certificates and certification requests, `KDF.deriveKey`, `keyAgreement`
and `Signer.trySetupUninterruptedSigning` already were.

* `Signer.Ephemeral` and `Signer.WithExportableKey.exportPrivateKey()`.
* `signerFor`, `verifierFor`, the deprecated `platformVerifierFor`, and `Signer.makeVerifier`.
* `SignatureVerifier.verify` and `SignatureInput.convertTo`.
* `Digest.digest` and `MessageAuthenticationCode.mac`.
* `KeyAgreementPrivateValue.ECDH.Ephemeral`.
* RFC 9380 hash-to-curve and hash-to-scalar: calling a `HashToEllipticCurve` or `HashToECScalar`, and the function
  `expand_message_xmd` returns.
* `encryptorFor` and `decryptorFor` for asymmetric encryption, and `Encryptor.encrypt` (`Decryptor.decrypt` already was).
* The HPKE KDF, KEM, AEAD, context, setup, seal, open and export operations. Key serialization stays synchronous. Custom HPKE implementations must also add `suspend` to the affected methods.

## Algorithms, Curves and Known Values

Signum 3.x kept its algorithms, digests and curves in closed sets, each with `entries`. That worked because nothing
outside Signum could add to them. In Signum 4, providers add algorithms, and some algorithms take parameters, so a
list of every value cannot exist. Open types have no `entries` anymore, and `Enumerable` and `Enumeration` are gone.
[Why Open Types Have No `entries`](#why-open-types-have-no-entries) makes the case with SHAKE256.

Instead, decode the identifier you received, map the algorithm you have, or compare against the constants you care
about.

* **Breaks:** `entries`, `values()`, `valueOf()` and `ordinal` on `SignatureAlgorithm`, `SignatureAlgorithm.ECDSA`
  (now `EcdsaAlgorithm`), `SignatureAlgorithm.RSA` (now `RsaAlgorithm`), `Digest`, `ECCurve`, `MessageAuthenticationCode`,
  `HMAC`, `HKDF`, `PBKDF2`, `DataIntegrityAlgorithm`, `X509SignatureAlgorithm`, `SymmetricEncryptionAlgorithm` and
  `BlockCipher.ModeOfOperation`, and on all JOSE and COSE identifier types (`JwsAlgorithm`, `JweAlgorithm`,
  `JsonWebAlgorithm`, `JweEncryption`, `JwkType`, `CoseAlgorithm`, `CoseKeyType`, `CoseEllipticCurve`,
  `CoseKeyOperation`, each with its families). The JOSE and COSE identifier types are classes with constants on their
  companions.
* **Compiles:** `WellKnownDigest.entries`, a closed set, stays, as a `Set`. Encryption `RSAPadding.entries` stays as
  well, but needs the `HazardousMaterials` opt-in now.

* **Digests:** `Digest` is an interface, and the built-in digests are the sealed `WellKnownDigest` types. An exhaustive `when` works over a `WellKnownDigest`, but not over a `Digest`.
* **Curves:** `ECCurve` is an open interface, so `when` over a curve needs an `else` branch, or identity checks (`===`) against the built-in constants. There is no curve lookup: `withOid`, `valueOf`, `values()`, `ordinal` and `of(bits)` are gone.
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

### Why Open Types Have No `entries`

In 3.x, `entries` worked because every algorithm was one of a handful of constants. That stops working once an
algorithm takes a parameter. SHAKE256 is the textbook case: it is an extendable-output function, so you pick the
output length. NIST registers `id-shake256-len` (2.16.840.1.101.3.4.2.18) for it, with the output length as an
INTEGER parameter. SHAKE256 with 256 bits of output and SHAKE256 with 384 bits are different digests, and so is every
other length.

_Signum_ has no SHAKE built in, but a provider can add; a semantic class carries the output length, and a
representation provider maps it to and from its `AlgorithmIdentifier`:

```kotlin
--8<-- "at/asitplus/signum/examples/migration/ShakeCounterexample.kt:migration-shake"
```

1. The semantic class. The output length is a constructor argument, so every length is an instance of its own.
2. SHAKE256 absorbs its input in blocks of 1088 bits: the 1600-bit state minus 512 bits of capacity (FIPS 202 Section 6.2).
3. Two instances are equal when their output lengths are.
4. The representation provider for `AlgorithmIdentifier`. It handles `id-shake256-len` and declines every other identifier with `null`.
5. The output length travels as the INTEGER parameter, in bits, and decoding reads it back.
6. Registration follows the `Signum.registerXxx()` convention and runs once.

Now try to write `Digest.entries`. This one provider contributes more than four billion digests, one per `UInt`
output length, and the INTEGER on the wire has no upper bound at all. Constants for a few common lengths would not
help either: a partner who sends 384 bits gets an instance that nobody listed. ECDSA is parameterized the same way,
since `EcdsaAlgorithm` takes a digest and a curve, and providers add both.

So _Signum_ does not pretend there is a list. You decode what you receive and look at its type:

```kotlin
--8<-- "at/asitplus/signum/examples/migration/ShakeCounterexample.kt:migration-shake-decode"
```

1. Decode the identifier you received. With the provider registered, it is a `Shake256` with the length it carries.
2. Match on the type. Only the sealed `WellKnownDigest` is a closed set, so the `else` branch takes the digests of providers you do not know about.

## Encryption, MACs, Digests and Key Derivation

Apart from losing `KmmResult`, these operations barely changed, so the examples below mostly show the same code with
less noise. Three things need attention. `SymmetricEncryptionAlgorithm<A, I>` takes two type parameters now,
`SymmetricKey<E>` and `SealedBox<E>` take the algorithm type, and `KeyType` is gone, so update explicit generic
signatures and star projections. The nested classes such as `SealedBox.WithNonce.Authenticated` and
`SymmetricKey.Integrated.Authenticating.RequiringNonce` are gone; `is` checks go against the typealiases
(`SealedBox.Authenticated<I>`, `SealedBox.WithNonce<A>`, …) or the `algorithm` instead. `Ciphertext` is internal now; a `SealedBox` has everything it offered. `SymmetricEncryptionAlgorithm` itself has no `oid` anymore: read it from a built-in
algorithm such as `SymmetricEncryptionAlgorithm.AES_256.GCM`, or cast to `Identifiable`. And `secretKey` is a `@SecretExposure` extension property now (import
`at.asitplus.signum.indispensable.symmetric.secretKey`) that returns the bytes directly and throws if the key does not
expose raw material. HPKE and asymmetric encryption are now `suspend`.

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
    2. Encryption is suspending and returns the ciphertext directly.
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

Signum's ASN.1 engine moved out, from `at.asitplus.signum.indispensable.asn1` to `at.asitplus.awesn1`. Signum's
semantic types are no longer `Asn1Encodable` themselves: ASN.1 is now one representation among potentially many, so it
sits behind `.asn1` and `fromAsn1` instead of on the types directly.

* **Decoding:** Signum 3.x decoded through the companions, with `decodeFromDer()`, `decodeFromTlv()` and `decodeFromPem()`. Now, `X.fromAsn1(…)` accepts DER bytes, an `Asn1Element`, the awesn1 wire model and, for [PEM-capable types](#pem-capable-types), PEM text.
* **Encoding:** Signum 3.x values encoded themselves with `encodeToDer()`, `encodeToTlv()` and `encodeToPEM()`. Now, `x.asn1` offers `toDer()`, `toTlv()`, `toRepresentation()` and, for [PEM-capable types](#pem-capable-types), `toPem()`.
* **Results:** the PEM functions returned a `KmmResult`. Both directions now return the value directly and throw on failure.

!!! info "ASN.1 is now handled by _Awesome Syntax Notation 1_ (awesn1)"
    Everything the _Indispensable ASN.1_ engine could do, [awesn1](https://a-sit-plus.github.io/awesn1/) does too,
    and then some. The `indispensable-asn1` and `indispensable-oids` artifacts are **no longer published**.

### Dependencies and Packages

_Indispensable_ brings `at.asitplus.awesn1:crypto`, `at.asitplus.awesn1:oids` and `at.asitplus.awesn1:kxs-io`
as API dependencies, all at version `0.11.1`. If your code used `indispensable-asn1` or `indispensable-oids` directly,
drop those dependencies and start by updating the imports:

| Old package | New package |
|-------------|-------------|
| `at.asitplus.signum.indispensable.asn1` | `at.asitplus.awesn1` |
| `at.asitplus.signum.indispensable.asn1.encoding` | `at.asitplus.awesn1.encoding` |

Most of the API kept its names, but not all of it. For example, `encodeToDer()` and `decodeFromDer(…)` are extensions
in `at.asitplus.awesn1.encoding` now, the `…Safe` variants that returned a `KmmResult` are gone, and
`BitSet.from(…)` is now `BitSet.fromBytes(…)`. The [Feature Comparison](#feature-comparison) below shows where each
feature lives, and the [awesn1 changelog](https://a-sit-plus.github.io/awesn1/CHANGELOG/) lists the individual changes.

### Why awesn1

awesn1 started out as Signum's ASN.1 engine and then outgrew it:

* It is hardened against hostile input and fuzzed (see its [Hardening](https://a-sit-plus.github.io/awesn1/hardening/) page).
* It maps `@Serializable` Kotlin classes straight to DER, using kotlinx.serialization as a first-class citizen.
* It integrates with `kotlinx-io`.
* It comes with far better documentation than this page ever had, including an interactive [ASN.1 viewer](https://a-sit-plus.github.io/awesn1/viewer/).

### Feature Comparison

Every feature made the move, and most kept their names. The changes you are most likely to notice:

* PEM: `PemEncodable`, `PemDecodable` and `encodeToPEM()` give way to `WithPemLabel`, `PemDeserializable` and
  `encodeToPem(…)`.
* `BitSet.from(…)` is `fromBytes(…)`, and `BitSetSerializer` writes a named bit list instead of a string of `0`s and
  `1`s.
* `Asn1Real.Zero` is `PositiveZero`, next to the new `NegativeZero` and `NaN`.
* 22 generated OID constants carry new names, and two of the old names now stand for a different OID.
* `Enumerable` and `Enumeration` are gone.

??? abstract "Where each `indispensable-asn1` and `indispensable-oids` feature lives in awesn1"
    The table maps each public feature of `indispensable-asn1` and `indispensable-oids` 3.26.0 to its home in awesn1
    0.11.1. `same` means the feature works as before in its new package, `renamed` means that types or members were
    renamed or removed, and `improved` means the feature grew. The status describes the feature as a whole, and
    individual members may still differ, so check the [awesn1 changelog](https://a-sit-plus.github.io/awesn1/CHANGELOG/)
    for the members you use.

    | Feature (3.26.0) | awesn1 home | awesn1 docs | Status |
    |------------------|-------------|-------------|--------|
    | Decoding: element model, parser entry points, `Asn1Decodable` contracts, primitive decoders | `core` (`at.asitplus.awesn1`, `.encoding`) | [Parse entry points](https://a-sit-plus.github.io/awesn1/lowlevel/#parse-entry-points) | `renamed` |
    | Encoding: `Asn1Encodable` contract, primitive encoders, DER output | `core` | [Raw ASN.1 encoding](https://a-sit-plus.github.io/awesn1/lowlevel/#raw-asn1-encoding) | `renamed` |
    | Custom tagging (explicit and implicit) | `core` | [Tagging](https://a-sit-plus.github.io/awesn1/lowlevel/#tagging-explicit-and-implicit) | `same` |
    | `ObjectIdentifier` | `core` | [Object identifiers](https://a-sit-plus.github.io/awesn1/lowlevel/#object-identifiers-oid-deep-dive) | `renamed` |
    | `Asn1Integer` (variable length integer), JCA `BigInteger` conversions | `core` | [Low-Level](https://a-sit-plus.github.io/awesn1/lowlevel/) | `same` |
    | `Asn1Real` | `core` | [Low-Level](https://a-sit-plus.github.io/awesn1/lowlevel/) | `improved`: `Zero` is now `PositiveZero`, next to the new `NegativeZero` and `NaN` |
    | `Asn1String`, `Asn1Time`, `Asn1BitString`, `BERTags` | `core` | [String types and validation](https://a-sit-plus.github.io/awesn1/lowlevel/#asn1-string-types-and-validation) | `same` |
    | `BitSet` | `core` | [Low-Level](https://a-sit-plus.github.io/awesn1/lowlevel/) | `renamed`: `from(…)` is `fromBytes(…)`, `fromBitString(…)` is `fromString(…)`, `toBitString()` is `toBitStringView()`, and `length()` is gone. `BitSetSerializer` no longer writes a string of `0`s and `1`s, but serializes like an `Asn1NamedBitList` |
    | Builder DSL (`Asn1.Sequence { … }`) | `core` | [Builder DSL reference](https://a-sit-plus.github.io/awesn1/lowlevel/#asn1-builder-dsl-reference) | `renamed` |
    | Pretty-printing (`prettyPrint()`) | `core` | [Debugging and inspection](https://a-sit-plus.github.io/awesn1/lowlevel/#debugging-and-inspection) | `improved` |
    | PEM | `core` (`PemBlock`), `kxs` (typed PEM) | [PEM armor](https://a-sit-plus.github.io/awesn1/core/#pem-armor) | `renamed`: `PemEncodable`, `PemDecodable` and `encodeToPEM()` give way to `WithPemLabel`, `PemDeserializable` and `encodeToPem(…)` |
    | `KnownOIDs` and `describeAll()` | `core` (`KnownOIDs`), `oids` (`describeAll()`) | [Working with known OIDs](https://a-sit-plus.github.io/awesn1/addons/#working-with-known-oids) | `same` |
    | Generated OID constants (2,759 values) | `oids` | [Working with known OIDs](https://a-sit-plus.github.io/awesn1/addons/#working-with-known-oids) | `renamed`: 22 of them, see below |
    | `Enumerable` / `Enumeration<T>` | none (not ASN.1) | none | `removed`: see [Algorithms, Curves and Known Values](#algorithms-curves-and-known-values) |

!!! warning "Two OID constants changed their meaning"
    `KnownOIDs.Camerfirma_EV_policy` and `KnownOIDs.digiCertEVCert` still compile, but they name a different OID than
    in 3.26.0. Replace them as listed below.

??? abstract "Renamed OID constants"
    | Constant in 3.26.0 | OID | Constant in awesn1 0.11.1 |
    |--------------------|-----|---------------------------|
    | `Camerfirma_EV_policy` | `1.3.6.1.4.1.17326.10.14.2.1.2` | `Camerfirma_EV_policy_1_3_6_1_4_1_17326_10_14_2_1_2` |
    | `Camerfirma_EV_policy_1_3_6_1_4_1_17326_10_8_12_1_2` | `1.3.6.1.4.1.17326.10.8.12.1.2` | `Camerfirma_EV_policy` |
    | `DigiCert_EV_policy` | `2.16.840.1.114412.2.1` | `digiCertEVCert` |
    | `digiCertEVCert` | `2.16.840.1.114412.2.2` | `digiCertEVAltCert` |
    | `curve25519` | `1.3.6.1.4.1.11591.15.1` | `gnuX25519` |
    | `curve25519ph` | `1.3.6.1.4.1.11591.15.3` | `gnuEd25519ph` |
    | `curve448` | `1.3.6.1.4.1.11591.15.2` | `gnuX448` |
    | `curve448ph` | `1.3.6.1.4.1.11591.15.4` | `gnuEd448ph` |
    | `curveEd25519` | `1.3.101.112` | `ed25519` |
    | `curveEd25519ph` | `1.3.101.114` | `ed25519ph` |
    | `curveEd448` | `1.3.101.113` | `ed448` |
    | `curveEd448ph` | `1.3.101.115` | `ed448ph` |
    | `curveX25519` | `1.3.101.110` | `x25519` |
    | `curveX448` | `1.3.101.111` | `x448` |
    | `dvCertificatePolicy` | `0.4.0.2042.1.6` | `etsiDVCertificatePolicy` |
    | `evCertificatePolicy` | `0.4.0.2042.1.4` | `etsiEVCertificatePolicy` |
    | `evCertificatePolicyPlus` | `0.4.0.2042.1.5` | `etsiEVCertificatePolicyPlus` |
    | `lightweightCertificatePolicy` | `0.4.0.2042.1.3` | `etsiLightweightCertificatePolicy` |
    | `normalisedCertificatePolicy` | `0.4.0.2042.1.1` | `etsiNormalisedCertificatePolicy` |
    | `normalisedCertificatePolicyPlus` | `0.4.0.2042.1.2` | `etsiNormalisedCertificatePolicyPlus` |
    | `ovCertificatePolicy` | `0.4.0.2042.1.7` | `etsiOVCertificatePolicy` |
    | `sslEvident` | `2.16.578.1.26.1.3.3` | `sslEvident___Also_assigned_as_BuyPass_EV_policy` |

### New in awesn1

The move is more than a change of address. awesn1 does things `indispensable-asn1` never could, and the modules that
_Indispensable_ brings along already cover most of them:

<div class="sg-table-fill" markdown>

| Feature | awesn1 home | awesn1 docs |
|---------|-------------|-------------|
| kotlinx.serialization to and from DER | `kxs` | [Serialization](https://a-sit-plus.github.io/awesn1/kxs/) |
| `kotlinx-io` sources and sinks | `io`, `kxs-io` | [Addons: io](https://a-sit-plus.github.io/awesn1/addons/#io) |
| Serializable X.509 and PKCS#10 data structures | `crypto` | [Crypto](https://a-sit-plus.github.io/awesn1/crypto/) |
| Hardening against hostile input | `core`, `kxs` | [Hardening](https://a-sit-plus.github.io/awesn1/hardening/) |

</div>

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

The other key formats and the X.509 signature encoding moved behind `.asn1` and `fromAsn1` as well. Each decoder in
the table accepts DER bytes, an `Asn1Element`, the awesn1 wire model and, where the format has a PEM label, PEM text,
and each encoder offers `toDer()`, `toTlv()`, `toRepresentation()` and, where available, `toPem()`. Import `asn1` and
`fromAsn1` from `at.asitplus.signum.indispensable` for `PublicKey`, `RsaPublicKey`, `PrivateKey` and `Signature`, and
from `at.asitplus.signum.indispensable.sign` for `RsaPrivateKey` and `EcdsaPrivateKey`. [Keys](indispensable.md#keys)
shows PKCS#8 and SEC1 in action.

??? abstract "Key formats and the X.509 signature encoding"
    | 3.x | 4 |
    | --- | --- |
    | `CryptoPublicKey.RSA.fromPKCS1encoded(bytes)` and `rsaKey.pkcsEncoded` | `RsaPublicKey.fromAsn1.PKCS1(…)` and `rsaKey.asn1.pkcs1.toDer()`. `PublicKey.fromAsn1(…)` also accepts an `RSA PUBLIC KEY` PEM. |
    | `CryptoPrivateKey.RSA.FromPKCS1.decodeFromDer(…)` and `rsaKey.asPKCS1.encodeToDer()` | `RsaPrivateKey.fromAsn1.PKCS1(…)` and `rsaKey.asn1.pkcs1.toDer()` |
    | `CryptoPrivateKey.EC.FromSEC1.decodeFromDer(…)` and `ecKey.asSEC1.encodeToDer()` | `EcdsaPrivateKey.fromAsn1.SEC1(…)` and `ecKey.asn1.sec1.toDer()` |
    | `CryptoPrivateKey.FromPKCS8.decodeFromDer(…)`, `CryptoPrivateKey.decodeFromPem(…)` and `key.asPKCS8.encodeToDer()` | `PrivateKey.fromAsn1(…)` and `key.asn1.toDer()`: PKCS#8 is the default. From PEM, `PrivateKey.fromAsn1(…)` also decodes `RSA PRIVATE KEY` and `EC PRIVATE KEY` blocks. `RsaPrivateKey.fromAsn1(…)` and `EcdsaPrivateKey.fromAsn1(…)` decode PKCS#8 of their own key type. |
    | The `encodeCurve` and `encodePublicKey` flags of `CryptoPrivateKey.EC.WithPublicKey(…)` and `withCurve(…)` | Removed. A newly constructed `EcdsaPrivateKey.WithPublicKey` always encodes its curve and public key into SEC1, also inside PKCS#8. A decoded key encodes back to the structure it was decoded from. |
    | `CryptoSignature.x509Encoded` and `CryptoSignature.fromX509Encoded(algorithm, element)` | `signature.asn1.toTlv()` (or `toRepresentation()` for the awesn1 `X509SignatureValue`) and `Signature.fromAsn1(…).withSignatureAlgorithm(algorithm)` |

!!! warning "Unsupported keys decode instead of throwing"
    In 3.x, decoding a public key (SubjectPublicKeyInfo) or a PKCS#8 private key of an unsupported algorithm threw.
    `PublicKey.fromAsn1(…)` and `PrivateKey.fromAsn1(…)` now return a placeholder that keeps the encoding (the
    `@SignumInternals` types `PublicKey.Unknown` and `PrivateKey.Unknown`).
    **Code that relied on decoding to fail, for example to reject unsupported keys, still compiles but no longer
    rejects them.** Check the type of the result instead, for example with `is EcdsaPublicKey`.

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

### Where Signum Meets awesn1

ASN.1 is the _source representation_ that ships with _Signum_: semantic types such as `PublicKey`, `Certificate` and
`SignatureAlgorithm` convert from and to ASN.1 through `.asn1` and `fromAsn1`. Other representations plug in the same
way; see [Representations and Encoding](extensibility.md#representations-and-encoding).
Everything below runs through one configuration, `Signum.Der`, which also carries the `maxInputLength` limit applied
when decoding from a `Source`.

#### PEM-Capable Types

`fromAsn1(…)` accepts PEM, DER bytes, an awesn1 TLV element and the awesn1 wire model, and the `.asn1` encoders
produce each of them again:

```kotlin
--8<-- "at/asitplus/signum/examples/core/Asn1InteropExamples.kt:asn1-seam-pem"
```

1. `toPem()` exists only where the awesn1 wire type carries a PEM label: public keys (SPKI), private keys,
   certificates and CSRs.
2. `toDer()` returns the DER-encoded bytes.
3. `toTlv()` returns the awesn1 `Asn1Element`, which is what you feed to the awesn1 builder or low-level API.
4. `toRepresentation()` returns the awesn1 wire model (here `SubjectPublicKeyInfo`). That model is `@Serializable`
   and can be encoded through `Signum.Der`. Signum's semantic types are not.
5. The same `fromAsn1` takes a PEM string, DER bytes, a TLV element or the wire model.

#### Types Without PEM

Signatures, digests, algorithm identifiers and names have no PEM label, so they stop at DER, TLV and the wire model:

```kotlin
--8<-- "at/asitplus/signum/examples/core/Asn1InteropExamples.kt:asn1-seam-nopem"
```

1. The awesn1 wire type behind `toRepresentation()`.
2. `fromAsn1(…)` accepts DER, TLV and the wire type here, but no PEM.

To embed a Signum object in an awesn1 structure, hand its `toTlv()` to the builder DSL, as shown in
[Embedding in ASN.1 Structures](#embedding-in-asn1-structures).
awesn1's own documentation covers everything else. The semantic-type model itself is explained on the
[_Indispensable_](indispensable.md#semantic-data-classes-vs-representations) page.

### Further Reading

* [awesn1 Overview](https://a-sit-plus.github.io/awesn1/)
* [Serialization](https://a-sit-plus.github.io/awesn1/kxs/)
* [Low-Level](https://a-sit-plus.github.io/awesn1/lowlevel/)
* [Hardening](https://a-sit-plus.github.io/awesn1/hardening/)
* [Crypto](https://a-sit-plus.github.io/awesn1/crypto/)
* [Addons](https://a-sit-plus.github.io/awesn1/addons/)
* [API docs](https://a-sit-plus.github.io/awesn1/dokka/)

## Certificates, CSRs and PKIX

Certificates speak _Signum_'s language now. Instead of X.509-specific algorithm descriptions and raw ASN.1 values,
a certificate is built from `SignatureAlgorithm`, `PublicKey`, `Name` and typed extensions. Those typed extensions,
names and attributes live in the new _Indispensable PKIX_ module (`at.asitplus.signum:indispensable-pkix`), which also
brings trust anchors and validation interfaces.

!!! warning "Without `installPkix()`, everything stays generic"
    Call `Signum.installPkix()` before parsing certificates, CSRs, extensions or names. Without it, parsing still
    succeeds, but extensions, general names and attributes stay generic, and **`findExtension<BasicConstraints>()`
    quietly returns `null`**.
    Signing certificates and CSRs additionally needs `Signum.installSupreme()`. See [Installation and Registry Ordering](indispensable-pkix.md#installation-and-registry-ordering).

??? abstract "All certificate and CSR changes"
    | 3.x / 0.x | 4 / 1 |
    | --- | --- |
    | `X509Certificate(tbsCertificate, signatureAlgorithm, signature)` took an `X509SignatureAlgorithmDescription` and a `CryptoSignature`. | `Certificate(tbsCertificate, signatureValue)` takes the signature algorithm from the TBS certificate. |
    | `TbsCertificate` used a `ByteArray` serial, an `X509SignatureAlgorithmDescription`, `List<RelativeDistinguishedName>` names, `Asn1Time` validity and a `CryptoPublicKey`. It also had `version`, `rawPublicKey` and `decodedPublicKey`. | `TbsCertificate` uses a `BigInteger` serial, a `SignatureAlgorithm`, `Name`s, `kotlin.time.Instant` validity and a `PublicKey`. `version`, `rawPublicKey` and `decodedPublicKey` are gone: read the key from `publicKey`. By default, the serial must be positive and at most 20 octets long. |
    | `Pkcs10CertificationRequest(tbsCsr, signatureAlgorithm, signature)` took an `X509SignatureAlgorithmDescription` and a `CryptoSignature`. | `CertificationRequest(tbsCsr, signatureAlgorithm, signatureValue)` takes a `SignatureAlgorithm`. |
    | `TbsCertificationRequest` used a `version`, `List<RelativeDistinguishedName>` names, a `CryptoPublicKey` and `Pkcs10CertificationRequestAttribute`s. Its convenience constructor took `X509CertificateExtension`s. | `TbsCertificationRequest` uses a `Name`, a `PublicKey` and `CsrAttribute`s, and has no `version`. Its convenience constructor takes `CertificateExtension`s, and its `attributes` parameter is now called `attributesWithoutExtensions`. |
    | `Pkcs10CertificationRequestAttribute(oid, value)` held untyped ASN.1 values. | `CsrAttribute` is an interface. `ExtensionRequest` holds the requested extensions. `CsrAttribute(oid, value)` still creates an attribute from ASN.1 values, and decodes it like a parsed one. |
    | `X509CertificateExtension(oid, critical, value)` held an untyped ASN.1 value. Only the subject and issuer alternative names were interpreted. | `CertificateExtension` is an interface. With _Indispensable PKIX_ installed, extensions decode to typed values in `at.asitplus.signum.indispensable.pki.extn`, such as `BasicConstraints` and `KeyUsage`. Look them up with `findExtension<T>()`. `CertificateExtension(oid, critical, value)` still creates an extension from its encoded value (a `ByteArray` or an `Asn1OctetString`), and decodes it like a parsed one. |
    | `X509Certificate`, `TbsCertificate`, `Pkcs10CertificationRequest` and `TbsCertificationRequest` were data classes. | `Certificate`, `TbsCertificate`, `CertificationRequest` and `TbsCertificationRequest` are not, so `copy` and `componentN` are gone: construct a new value instead. |
    | `CertificateChain` was a `List<X509Certificate>`, with `.leaf` and `.root`. | `CertificateChain` is a `List<Certificate>`, with `.leaf` and `.root`. |
    | Names were `List<RelativeDistinguishedName>`. An RDN held a `List` of attributes. | `Name` wraps the RDNs and adds RFC 4514 parsing (`Name.fromString(…)`) and formatting (`toString()`). An RDN holds a `Set` of attributes. **Breaks** where code passes a `List` of RDNs as a name, builds an RDN from a `List` or indexes `attrsAndValues`. `RelativeDistinguishedName.toString()` returns the RFC 4514 string (`CN=Alice+UID=alice`) instead of `DistinguishedName(attrsAndValues=…)`. |
    | RDNs compared their attributes exactly. | RDNs and `Name`s match as RFC 5280 Section 7.1 prescribes: attribute values compare under RFC 4518 `caseIgnoreMatch`, so case, runs of spaces, compatibility forms and invisible characters no longer count, nor does the string type. Names that differed only in this way are now equal, and so are their hash codes. |
    | `AttributeTypeAndValue` was a sealed class with `CommonName`, `Country`, `Organization`, `OrganizationalUnit` and `Other`, each holding an ASN.1 value. | `AttributeTypeAndValue` is an interface. _Indispensable PKIX_ adds typed attributes in `at.asitplus.signum.indispensable.pki.attributes`, such as `CommonName`, `Country`, `Organization` and `OrganizationalUnit`, which take plain strings. For any other text attribute, use `TextAttributeTypeAndValue(oid, text)`. |
    | `AlternativeNames` was a read-only view of a certificate's alternative names, with separate lists for DNS names, email addresses, URIs, IP addresses and others. | `AlternativeNames` holds a list of `GeneralName`s. _Indispensable PKIX_ adds typed names in `at.asitplus.signum.indispensable.pki.x500`, such as `DNSName`, `RFC822Name`, `UriName` and `IPAddressName`, and the `SubjectAlternativeName` and `IssuerAlternativeName` extensions to create them. |
    | `SubjectAltNameImplicitTags` and `Asn1BitStringSerializer` were public helpers. | Removed. Typed general names replace the implicit tags. |
    | On the JVM and Android, `X509Certificate.toJcaCertificate()`, `toJcaCertificateBlocking()` and `java.security.cert.X509Certificate.toKmpCertificate()` returned `KmmResult`s. | `Certificate.toJcaCertificate()` and `toJcaCertificateBlocking()` return the JCA certificate directly. `java.security.cert.Certificate.toKmpCertificate()` returns a `Certificate` and requires an X.509 certificate. |
    | `X509Certificate.decodeFromByteArray(bytes)` accepted DER, Base64-encoded DER and PEM, and returned `null` on failure. | Removed. `Certificate.fromAsn1(bytes)` decodes DER and `Certificate.fromAsn1(text)` decodes PEM. Both throw on failure. Decode Base64 yourself. |
    | `X509Certificate` held its encoded parts as `rawTbsCertificate`, `rawSignatureAlgorithm` and `rawSignature`, and decoded them into `tbsCertificate`, `signatureAlgorithm`, `decodedSignature` (a `KmmResult`) and `decodedPublicKey`. | `Certificate` holds `tbsCertificate` and `signatureValue`, and offers `signatureAlgorithm`, `signature` and `publicKey`. For the encoded parts, `certificate.asn1.toRepresentation()` returns the awesn1 `X509Certificate` with its `tbsCertificate`, `signatureAlgorithm` and `signatureValue`, and `tbsCertificate.asn1.toDer()` encodes the TBS certificate. |
    | Decoding a certificate did not compare its outer signature algorithm with the one in the TBS certificate. | `Certificate.fromAsn1(…)` throws if the two differ. |
    | `TbsCertificate.extensions` was `null` for a certificate without extensions. | `extensions` is a non-null list, empty by default and for a certificate without extensions. |
    | `TbsCertificate.issuerUniqueID` and `subjectUniqueID` were `Asn1BitString?`. | They are `ByteArray?`. |

!!! warning "Null checks on `extensions` still compile"
    `tbsCertificate.extensions == null` and `extensions ?: …` compile with a warning, but never see `null` anymore.
    Check `extensions.isEmpty()` instead.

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

`Name.fromString("CN=Example Issuing CA,O=Example PKI,C=AT")` creates the same name from its RFC 4514 string, and `toString()` turns it back into one. See [Distinguished Names](indispensable-pkix.md#distinguished-names).

!!! tip "New in Signum 4"
    _Indispensable PKIX_ also adds [`TrustAnchor` and `TrustStore`](indispensable-pkix.md#trust-anchors-and-trust-stores) and [certificate validation interfaces](indispensable-pkix.md#validation-interfaces).

<!-- migration:asn1pkix:end -->

<!-- migration:jc:start -->

## JOSE (Indispensable Josef)

In 3.x, `JwsHeader` was a fixed data class, and anything it did not know about could not be expressed. _Indispensable
Josef_ is now built around typed views on top of the received bytes, with headers and claims that are yours to define.
In short:

* **Headers:** `JwsHeader` is an interface. Implement it with your own serializable class, with exactly the header members you need.
* **Wire forms and typed views:** every JWS serialization has a wire form (`JwsCompact.Raw`, `JwsFlattened.Raw` and `JwsGeneral.Raw`, all of them `JwsRaw`) and a typed view (`JwsCompact<H, P>`, `JwsFlattened<H, P>` and `JwsGeneral<H, P>`) that decodes header and payload.
* **Signing:** `JwsSigner` creates all three serializations from Signum `Signer`s.
* **JWT:** `JsonWebToken` and the attestation models were removed. Implement `JwtPayload` for your claims.
* **Results:** no function returns a `KmmResult` anymore. Malformed input throws.

??? abstract "All JOSE changes"
    | 3.x | 4 |
    | --- | --- |
    | `JwsSigned<P>`, already deprecated in 3.x, with `JwsSigned.deserialize(…)` and `serialize()`. | Removed. Use `JwsCompact<H, P>`. |
    | `JWS` was the sealed base of the wire forms. `getPayload(…)` returned a `KmmResult`. | `JwsRaw` is the sealed base. `getPayload(…)` returns the payload, and its `serialFormat` parameter is called `payloadFormat`. |
    | `JwsCompact`, `JwsFlattened` and `JwsGeneral` mixed wire fields with decoded values such as `jwsHeader` and `signature`. | The wire forms `JwsCompact.Raw`, `JwsFlattened.Raw` and `JwsGeneral.Raw` hold the encoded parts. The typed views `JwsCompact<H, P>`, `JwsFlattened<H, P>` and `JwsGeneral<H, P>` expose `header`, `payload` and `signature`. |
    | `JwsTyped<J, P>` wrapped a `JWS` and its payload, created with `jws.typed<P>()`. `JwsCompactTyped<P>`, `JwsFlattenedTyped<P>` and `JwsGeneralTyped<P>` were typealiases. | `JwsTyped<J, H, P>` is the sealed base of the typed views. Call `raw.typed<H, P>()` on a wire form. Typed views are created by parsing or signing only: their constructors and `copy()` are internal. |
    | `JwsHeader` was a data class with a fixed set of members, including `notBefore`, `issuedAt`, `expiration`, attestation members, `vcTypeMetadata` and `clientId`. | `JwsHeader` is an interface with the registered header parameters, including the new `crit`. Implement it with a serializable class. |
    | `JwsHeader.Part`, `JwsHeader.fromParts(…)` and `toPart()` split a header into protected and unprotected members. | `JwsHeaderWrapped<H>` combines a typed header with its protected and unprotected JSON members. |
    | `JwsHeader.certificateChain`, `JweHeader.certificateChain` and `JsonWebKey.certificateChain` (`x5c`) were lists of certificates, parsed while decoding. | **Breaks.** They are `List<ByteArray>?`, the DER encodings as received. `CertificateChain(chain)` (in `at.asitplus.signum.indispensable.pki`) parses them, and `certificate.asn1.toDer()` encodes one. A header model of your own annotates `x5c` with `NonEmptyByteArrayListBase64Serializer` (in `at.asitplus.signum.indispensable.io`). |
    | `JwsHeader.publicKey`, `keyAttestationParsed` and `verifierAttestationParsed` decoded embedded values. `publicKey` tried the `jwk`, then a `did:key` in `kid`, then the leaf of `x5c`. | Removed. Resolve the key yourself, for example with `header.jsonWebKey?.toPublicKey()`, `PublicKey.fromDid(keyId)` or `header.certificateChain?.let(::CertificateChain)?.leaf?.publicKey`. |
    | `SignatureElement` exposed `jwsHeader` and `signature`, and its `unprotectedHeader` was a `JwsHeader.Part?`. | `SignatureElement.unprotectedHeader` is a `JsonObject?`. Decode headers and signatures through `JwsGeneral<H, P>`. |
    | `JwsTyped(protectedHeader, payload, signer)` and `JwsCompact(protectedHeader, payload, signer)` signed with a `suspend (ByteArray) -> ByteArray` function. | `JwsSigner(signers).signCompact(protectedHeader, payload)` signs with Signum `Signer`s. |
    | `JwsTyped(…)` and `JwsFlattened(…)` with protected and unprotected `JwsHeader.Part`s created a flattened JWS. | `JwsSigner(signers).signFlattened(header, payload, unprotectedHeaderMembers = …)` names the header members to leave unprotected. |
    | `JwsGeneral(listOfFlattened)` and `List<JwsFlattened>.toJwsGeneral()` | `JwsSigner(signers).signGeneral(…)` or `List<JwsFlattened.Raw>.toGeneral()`. |
    | `JwsCompact(string)` parsed the wire form. `JwsTyped<P>(string)` and `JwsCompact.parse<P>(string)` also decoded the payload, and `parse` returned a `KmmResult`. | `JwsCompact.Raw(string)` parses the wire form. `JwsCompact<H, P>(string)` also decodes header and payload. Malformed input throws a `SerializationException`. |
    | `toJwsFlattened()`, `toJwsCompact()`, `toJwsFlattenedTyped()` and `toJwsCompactTyped()` | `toFlattened()` and `toCompact()`, on wire forms and typed views alike. |
    | `JwsProtectedHeaderSerializer` and `JwsCompactStringSerializer` | Removed. `JwsCompactRawStringSerializer` serializes a `JwsCompact.Raw` as a string. The new `JwsTypedSerializerTemplate(headerSerializer, payloadSerializer)` provides serializers for the typed views. |
    | `JsonWebToken` and the attestation models, such as `KeyAttestationJwt` and `ConfirmationClaim`. `JsonWebToken.audience` was a `String?`. | Removed. Implement `JwtPayload` for your claims. `JwtClaimNames` lists the registered claim names. `JwtPayload.audience` is a `List<String>?`: annotate it with `at.asitplus.signum.indispensable.josef.io.JwtAudienceSerializer`, which reads both RFC 7519 forms of `aud`. See [JWT Claims](#jwt-claims). |
    | `at.asitplus.signum.indispensable.josef.io.InstantLongSerializer` | Removed. Use `at.asitplus.signum.indispensable.io.InstantLongSerializer`. |
    | `CryptoPublicKey.toJsonWebKey(keyId)`, `JsonWebKey.toCryptoPublicKey()` and `CryptoPublicKey.jwkId`. The conversion back returned a `KmmResult`, and so did `JsonWebKey.fromDid(…)`, `JsonWebKey.fromCoordinates(…)` and the `SymmetricKey` conversions. | `PublicKey.jsonWebKey`, `JsonWebKey.toPublicKey()` and `PublicKey.jwkId`, in `at.asitplus.signum.indispensable.josef`. All conversions return the value and throw on failure. `PublicKey.toJsonWebKey(keyId)` is a deprecated alias for `jsonWebKey.copy(keyId = keyId)`. A key decoded from a JWK retains it, so for such a key the alias returns the received JWK with only its `kid` replaced. See [JSON Web Keys](#json-web-keys). |
    | `JsonWebKey.toCryptoPublicKey()` failed with an `IllegalArgumentException` for incomplete or unsupported JWKs. | `JsonWebKey.toPublicKey()` throws `UnsupportedCryptoException` (an `UnsupportedOperationException`) when no provider converts the JWK, malformed EC and RSA JWKs included. The provider's complaint is in the message. |
    | `JsonWebKey.fromIosEncoded(…)` | Removed. Use `PublicKey.jsonWebKey`. |
    | `JsonWebKey.jwkThumbprint` returned `urn:ietf:params:oauth:jwk-thumbprint:sha256:…`, and for a JWK without a complete set of required members it hashed the whole JWK. | It returns `urn:ietf:params:oauth:jwk-thumbprint:sha-256:…`, with the hash name RFC 9278 requires. The digest after the last colon is unchanged. For a JWK without a complete set of required members, it throws `IllegalArgumentException`. |
    | `JsonWebKey.toMinimalJsonWebKey()` returned a `KmmResult`. | It returns the JWK and throws `IllegalArgumentException` for key types without required members. |
    | `JsonWebKey.curve` was an `ECCurve?`. | **Breaks.** It is a `JwkCurve?`, the `crv` wire value: `JwkCurve.P256`, `P384`, `P521`, or `JwkCurve.UNKNOWN` with the name of any other curve. `toEcCurve()` returns the `ECCurve` and throws `UnsupportedCryptoException` for `UNKNOWN`. **`jwk.curve == ECCurve.SECP_256_R_1` still compiles and is now always `false`:** compare with `JwkCurve.P256`. `JsonWebKey.fromCoordinates` takes a `JwkCurve`. Keys on other curves have no JWK form. |
    | An unknown `kty` or `crv` decoded to `null`. | `kty` decodes to `JwkType.UNKNOWN` and `crv` to `JwkCurve.UNKNOWN`, both keeping the name and written back. Code that checks `type == null` or `curve == null` to detect unknown values must check for `UNKNOWN` instead. |
    | `MessageAuthenticationCode.toJwsAlgorithm()` and `SymmetricEncryptionAlgorithm.toJweKwAlgorithm()` | **Breaks.** They are defined on the concrete types now: `HMAC.toJwsAlgorithm()`, `SymmetricEncryptionAlgorithm.AES.WRAP.RFC3394.toJweKwAlgorithm()` and `SymmetricEncryptionAlgorithm.AES.GCM.toJweKwAlgorithm()`. |
    | `SymmetricKey.toJsonWebKey(keyId)` and `toJsonWebKey(keyId, vararg includedOps)` | One function, `toJsonWebKey(keyId, vararg includedOps, algorithm)`. **Compiles** for AES key wrap and AES-GCM keys; for any other key, pass the `alg` as the named `algorithm` argument, or it throws `UnsupportedCryptoException`. |
    | `ES256`, `ES384` and `ES512` mapped to ECDSA without a curve. | `ES256`, `ES384` and `ES512` map to `EcdsaAlgorithm`s bound to P-256, P-384 and P-521, as RFC 7518 requires. Compare algorithms with `equalsCryptographically`. |
    | JOSE algorithms implemented `Enumerable`, and had `entries`. | **Breaks.** `Enumerable` and all `entries` are gone, since providers add JWS signature algorithms. Decode an identifier with `JwsAlgorithmSerializer`, or use the constants. |
    | `JwsAlgorithm`, `JwsAlgorithm.Signature`, `.EC`, `.RSA`, `.MAC` and `JweAlgorithm` were sealed, so `when` over them could be exhaustive. | They are open, since JWS signature algorithms come from providers (see [JOSE and COSE](extensibility.md#jose-and-cose)). Add an `else` branch to `when`. Values are compared by identity. |
    | `JweEncryption` and `JwkType` were enums. | **Breaks** where you use enum API. They are classes. Their companions hold the same constants, and each value keeps its `name`. `entries`, `values()`, `valueOf()`, `ordinal`, `Comparable`, `EnumSet`/`EnumMap` and exhaustive `when` are gone. |
    | `JweAlgorithm`s were equal if their identifiers were, so `JweAlgorithm.UNKNOWN("A128KW")` equalled `JweAlgorithm.A128KW`. `JsonWebAlgorithm.UNKNOWN` compared by identity. | Known algorithms compare by identity. `JweAlgorithm.UNKNOWN` and `JsonWebAlgorithm.UNKNOWN` only equal another `UNKNOWN` of their kind with the same identifier. |
    | `SignatureAlgorithm.toJwsAlgorithm()` returned a `KmmResult<JwsAlgorithm>`. | It returns `JwsAlgorithm.Signature` and throws `UnsupportedCryptoException` for algorithms without a JWS identifier. |
    | `JwsAlgorithmSerializer` threw `NoSuchElementException` for unknown identifiers. | It throws `SerializationException`. |
    | `JWS.getSignature(algorithm, bytes)` returned a `CryptoSignature.RawByteEncodable` and threw `IllegalArgumentException` for an ECDSA signature of the wrong length. | `JwsRaw.getSignature(algorithm, bytes)` returns a `Signature` and throws `SerializationException` for every signature it cannot decode. |
    | `JwsAlgorithm.Signature.digest` | Deprecated. Use `algorithm.preHashedSignatureFormat`. |
    | `JweAlgorithm.Symmetric.algorithm` and `JweEncryption.algorithm` had three type parameters. | They have two. |
    | `JweEncrypted.deserialize(…)` returned a `KmmResult`. | It returns the value and throws on failure. |
    | `JweEncryption.text`, already deprecated in 3.x | Still deprecated. Use `identifier`. |
    | `serialize()` and `deserialize()` of `JsonWebKey`, `JsonWebKeySet` and `JweHeader`, already deprecated in 3.x. `JsonWebKey.deserialize(…)`, `JweHeader.deserialize(…)` and both functions of `JsonWebKeySet` returned `KmmResult`s. | Still deprecated, and they return the value directly and throw on failure. Use `joseCompliantSerializer`. |

!!! warning "Changed exception types still compile"
    A `catch` block for the old exception type compiles, but no longer catches the failure: `JwsAlgorithmSerializer`
    throws `SerializationException` instead of `NoSuchElementException`, and so does `JwsRaw.getSignature` instead of
    `IllegalArgumentException`. `JsonWebKey.toPublicKey()` throws `UnsupportedCryptoException` where
    `toCryptoPublicKey()` failed with an `IllegalArgumentException`.

### Headers

`JwsHeader` is an interface now, so your header can carry whatever your protocol needs. The example implements it
with `AppHeader`, which adds a custom member, `tenant`. Signum 3.x could not do that at all: `JwsHeader` was a final
data class with a fixed set of members, and every JWS type was bound to it.
[Custom Headers and Typed Access](indispensable-josef.md#custom-headers-and-typed-access) has more.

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
    2. `crit` stays serialized even if the application never sets it: decoding fails if the model would drop a received `crit`.
    3. Members the application does not use are `@Transient` and `null`.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationJoseExamples.kt:migration-jws-header"
    ```

    1. The header is created like any data class.
    2. The custom member is serialized next to the registered ones.

### JWT Claims

`JsonWebToken` is gone, and with it the claims that only some protocols ever used. Implement `JwtPayload` with your
own serializable class instead, holding exactly the claims you need. See [JWT Payloads](indispensable-josef.md#jwt-payloads).

`JsonWebToken.audience` was a `String?`, so a token with several audiences did not decode. `JwtPayload.audience` is a
`List<String>?`. Annotate your override with `JwtAudienceSerializer` (package
`at.asitplus.signum.indispensable.josef.io`), which reads both forms RFC 7519 allows. Without it, arrays decode but a
single audience string throws a `SerializationException`.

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

    1. `aud` is a list. `JwtAudienceSerializer` reads a single audience string as a one-element list.
    2. Time claims use the shared NumericDate serializer, `InstantLongSerializer`.
    3. Application-specific claims sit next to the registered ones.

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

Parsing never verified the signature, and it still does not. Verify it yourself with `signatureInput` and
`signature`, as shown in [Signing and Verification](indispensable-josef.md#signing-and-verification).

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

A JWK is now a representation of a public key, like its ASN.1 encoding. `jsonWebKey` computes it, and a key
decoded from a JWK retains that JWK and returns it unchanged
([JSON Web Keys](indispensable-josef.md#json-web-keys)). `toJsonWebKey(keyId)` still compiles, as a deprecated alias
for `jsonWebKey.copy(keyId = keyId)`.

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

    1. `jsonWebKey` is the key's JWK, with `kty` and the key members only. `copy` adds the `kid`.
    2. `toPublicKey()` returns the key directly and throws on failure.
    3. The key identifier is carried over as `jwkId`, as before.

!!! warning "Three JWK changes compile, but behave differently"
    * **Thumbprint URIs name `sha-256`.** `jwkThumbprint` returns `urn:ietf:params:oauth:jwk-thumbprint:sha-256:…`,
      the hash name RFC 9278 requires, where 3.x wrote `sha256`. The digest is the same, but stored URIs no longer
      match. Compare the part after the last colon, or migrate what you stored.
    * **Decoded keys keep their JWK.** For a key decoded from a JWK, `toJsonWebKey(keyId)` returns the received JWK
      with its `kid` replaced, `use`, `key_ops` and `x5c` included. 3.x built a new JWK with the key members and the
      `kid` only. Call `jsonWebKey` on a key that was not decoded from a JWK if you want the bare members.
    * **No thumbprint without required members.** For a JWK whose `kty` defines no required members, or that lacks
      one, `jwkThumbprint` throws `IllegalArgumentException`. 3.x hashed the whole JWK instead.

!!! tip "New in Signum 4"
    JWKs of the AKP key type (`JwkType.AKP`, with the new `pub` member) for ML-DSA keys through `josef-mldsa`, and
    providers that bring JWKs for keys of their own (`JwkPublicKeyFormatProvider`). See
    [ML-DSA](indispensable-josef.md#ml-dsa) and [Keys as JWK and COSE_Key](extensibility.md#keys-as-jwk-and-cose_key).

## COSE (Indispensable Cosef)

_Indispensable Cosef_ got the same treatment as JOSE. Your application owns its header model and decides which
parameters go into the protected bucket, a signer object does the signing, and raw messages keep the received bytes
with typed views on top. `CoseSigned`, `CoseMac`, `CoseBytes`, `CoseInput` and the `prepare`, `create`, `serialize`
dance are gone. In short:

* **Headers:** `CoseHeader` is an interface. Implement it with your own serializable class, with exactly the parameters you need. Its members are named after `JwsHeader`: `keyId` (was `kid`) and `crit` (was `criticalHeaders`).
* **Wire forms and typed views:** every message has a raw form (`CoseSign1.Raw`, `CoseMac0.Raw` and `CoseSign.Raw`, all of them `CoseRaw`) and a typed view (`CoseSign1<H, P>`, `CoseMac0<H, P>` and `CoseSign<H, S, P>`) that decodes header and payload.
* **Signing:** `CoseSigner` creates `COSE_Sign1` and `COSE_Sign` from Signum `Signer`s, and `CoseMacCreator` creates `COSE_Mac0`.
* **CWT:** `CborWebToken` was removed. Implement `CwtClaims` for your claims.
* **Keys:** `CoseKey` keeps its structure, but it decodes like a `JsonWebKey` now and holds public and symmetric keys only ([What a COSE_Key Holds](#what-a-cose_key-holds)).
* **Serialization:** `coseCompliantSerializer` is a format of its own. COSE messages, `CoseKey`, `CoseKeySet` and `CborRaw` work with it only: a plain `Cbor` throws at runtime.
* **Results:** no function returns a `KmmResult` anymore. Malformed input throws a `SerializationException`.

### Changed Types and Functions

Beyond the new message model, most changes fall into four groups: results that are no longer wrapped in a
`KmmResult`, enums and sealed classes that became open classes, names aligned with _Indispensable Josef_, and stricter
decoding.

??? abstract "All COSE changes"
    | 3.x | 4 |
    | --- | --- |
    | `CoseHeader` was a data class holding all standard parameters, with one instance per bucket. | `CoseHeader` is an interface. Your application declares one serializable model for both buckets, with a `@CborLabel` for every parameter, and names the labels to place in the unprotected bucket (`CoseHeaderWrapped`, like `JwsHeaderWrapped`). See [Header Models](indispensable-cosef.md#header-models). |
    | `CoseSigned<P>` | `CoseSign1<H, P>`, a typed view of the raw message `CoseSign1.Raw`, which holds the unprotected header as a byte-exact `CborRaw`. 3.x also serialized `CoseSigned` as a base64 string under JSON; `CoseSign1` and its raw message have no JSON form. |
    | `CoseMac<P>` | `CoseMac0<H, P>`, a typed view of `CoseMac0.Raw`, whose received tag is `plainTag`. Like `CoseSigned`, `CoseMac` had a base64 string form under JSON, and `CoseMac0` has none. |
    | `CoseSigned.prepare(…)`, signing the encoded `CoseInput`, and `CoseSigned.create(…)` | `CoseSigner(signers).sign1(…)` builds the `Sig_structure`, signs it and assembles the structure. `CoseSigner.sign(…)` creates a `COSE_Sign` with several signatures. |
    | `CoseMac.prepare(…)`, computing the tag, and `CoseMac.create(…)` | `CoseMacCreator(algorithm, key).mac0(…)` |
    | `CoseSigned.serialize(…)` and `CoseSigned.deserialize(…)` | `encodeToByteArray()`, and `CoseSign1<H, P>(bytes)` or `CoseSign1.Raw(bytes).typed<H, P>()` to decode. A decoded message re-encodes to an equal message, its authenticated bytes unchanged; `encodeToByteArray(tagged = true)` adds the outer COSE tag. `typed` is an extension function, as in _Indispensable Josef_: import `at.asitplus.signum.indispensable.cosef.typed`. A message whose type you do not know decodes as a `CoseRaw`, by its outer tag. |
    | Decoding a message failed with whatever exception the failing step threw, wrapped in a `KmmResult`. | Every decoding failure throws a `SerializationException`, with the original exception as its cause, including those of your own header and payload serializers. An `UnsupportedCryptoException` passes unchanged. A `COSE_Sign` without signatures is rejected. |
    | `CoseSignedSerializer(payloadSerializer)` and `CoseMacSerializer(payloadSerializer)` embedded COSE messages in your own `@Serializable` classes. | `CoseTypedSerializerTemplate(headerSerializer, payloadSerializer)` creates the serializers with `coseSign1Serializer()`, `coseMac0Serializer()` and `coseSignSerializer(…)`. `CoseSign1.Raw`, `CoseMac0.Raw` and `CoseSign.Raw` are `@Serializable` themselves. Embedded messages keep their unprotected header byte-exact through `coseCompliantSerializer`; see [Raw and Typed Views](indispensable-cosef.md#raw-and-typed-views). |
    | `coseCompliantSerializer` was a `Cbor`. | It is a `BinaryFormat` that keeps embedded `CborRaw` values byte-exact. Behind it sits our own format, `StructuredCose`, which is internal, so that we can switch to the structured CBOR of kotlinx.serialization once a release ships it. **Compiles** wherever you use it as a `BinaryFormat`: `encodeToByteArray`, `decodeFromByteArray`, the hex variants, and the reified extensions of kotlinx.serialization. **Breaks** where you need a `Cbor`, such as `Cbor(from = coseCompliantSerializer)`, `.configuration` or a `Cbor` parameter: configure a `Cbor` of your own for types without `CborRaw`, for instance from `Cbor.CoseCompliant` with `ignoreUnknownKeys` and `alwaysUseByteString`, as `coseCompliantSerializer` does. COSE messages, `CborRaw` values and the decoding of `CoseKey` and `CoseKeySet` **break at runtime** under any plain `Cbor`: they throw a `SerializationException` naming `coseCompliantSerializer`. In 3.x, any `Cbor` worked. Malformed input fails with a different message text than before (same `SerializationException`). |
    | `prepareCoseSignatureInput()` and `prepareCoseMacInput()` | `signatureInput()` and `macInput()`, built from the received protected-header bytes. |
    | `CoseBytes.protectedHeader` was the parsed header, re-encoded for the signature input. | `raw.plainProtectedHeader` holds the protected header bytes as received. `header` is the parsed model of both buckets, and `unprotectedLabels` names the parameters that came unprotected. |
    | `CoseHeader.criticalHeaders` was a `String?`. | **Breaks.** Renamed to `crit`, after `JwsHeader`, without an alias. It is a `List<CoseIdentifier>?`, serialized with `CriticalHeadersSerializer`. RFC 9052 requires it to be non-empty, and signing requires you to process every critical parameter. |
    | `CoseHeader.kid` | Renamed to `keyId`, after `JwsHeader`. Reading `header.kid` **compiles** through a **deprecated alias**, an extension property. A header model overrides `keyId`, the only key ID signing reads. |
    | `CoseHeader` had no label constants. | `CoseHeader.Labels` holds the labels of the header parameters `CoseHeader` defines, such as `CoseHeader.Labels.KEY_ID`. |
    | `CoseHeader.contentType` and `CoseHeader.type` were `String?`s. | **Breaks.** Each is a `CoseContentType?`: either a `MediaType` or a CoAP `ContentFormat`. |
    | `CoseHeader.certificateChain` was handled by `CoseHeaderSerializer`. | Annotate the property with `X5ChainSerializer`. |
    | `deserialize(…)` of `CoseHeader`, `CoseInput`, `CoseBytes`, `CoseKey` and `CborWebToken` returned a `KmmResult`. | Decoding returns the value and throws on failure. The `serialize()` and `deserialize()` functions of `CoseKey`, already deprecated in 3.x, remain deprecated: use `coseCompliantSerializer`. |
    | `CborWebToken`, with its `serialize()` and `deserialize()`, already deprecated in 3.x. `CborWebToken.audience` was a `String?`. | **Breaks.** Removed. Implement `CwtClaims` in your own claims class; `CwtClaimKeys` has the keys of the registered claims. `CwtClaims.audience` is a `List<String>?`: annotate it with `at.asitplus.signum.indispensable.cosef.CwtAudienceSerializer`, which reads both RFC 8392 forms of `aud`. See [CWT Claims](#cwt-claims). |
    | `CryptoPublicKey.toCoseKey(algorithm, keyId)`, `SymmetricKey.toCoseKey(…)`, `CoseKey.toCryptoPublicKey()`, `CoseKey.fromDid(…)` and `CoseKey.fromCoordinates(…)` returned `KmmResult`s. | `PublicKey.coseKey`, `SymmetricKey.toCoseKey(…)`, `CoseKey.toPublicKey()`, `CoseKey.fromDid(…)` and `CoseKey.fromCoordinates(…)` return the value and throw on failure. `PublicKey.toCoseKey(algorithm, keyId)` is a deprecated alias for `coseKey.copy(algorithm = algorithm ?: coseKey.algorithm, keyId = keyId)`, which keeps an existing `alg` when `algorithm` is `null`. Only the alias throws `IllegalArgumentException` for an algorithm that does not fit the key: `copy` checks nothing. A key decoded from a COSE_Key retains it, so for such a key the alias returns the received COSE_Key with `kid` and `alg` replaced. See [COSE Keys](#cose-keys). |
    | `CoseKey.toCryptoPublicKey()` failed with an `IllegalArgumentException` for missing parameters and for symmetric COSE_Keys. | `CoseKey.toPublicKey()` throws `UnsupportedCryptoException` (an `UnsupportedOperationException`) when no provider converts the COSE_Key. The provider's complaint is in the message. |
    | `CoseKey.fromIosEncoded(…)` | Removed. Use `PublicKey.coseKey`. |
    | `CoseKey.operations` was an `Array<CoseKeyOperation>?`. | **Breaks.** It is a `Set<CoseKeyOperation>?`, so duplicates merge. Pass `setOf(…)` instead of `arrayOf(…)`, and compare with `==` instead of `contentEquals`. See [What a COSE_Key Holds](#what-a-cose_key-holds). |
    | `CoseKey.type` was a `CoseKeyType`. | **Breaks** where you use it as non-null. It is a `CoseKeyType?`: `CoseKeyType.UNKNOWN` with the integer for a `kty` we do not know, `null` for a missing or text `kty`. Such a key has no `keyParams`. |
    | `d` of `CoseKeyParams.EcKeyParams`, `EcYByteArrayParams`, `EcYBoolParams` and `RsaParams` held the private key. | **Breaks.** Removed without a replacement: a `CoseKey` holds public and symmetric keys only, and decoding drops private key parameters. Keep private keys out of COSE_Keys. |
    | `CoseAlgorithm.coseValue` was the integer identifier of every algorithm. | `CoseAlgorithm.identifier` is a `CoseIdentifier` (`int / tstr`). `coseValue` on a plain `CoseAlgorithm` is **Deprecated** and throws `UnsupportedCryptoException` for a text identifier. On the known families (`CoseAlgorithm.Signature`, `MAC`, `SymmetricEncryption`, `Hash`, `HPKE`, `HPKE_KE`), `coseValue` **compiles** unchanged. The `value` alias, already deprecated in 3.x, now points to `identifier`. |
    | `CoseKeyOperation.value` | **Deprecated.** Use `identifier`, a `CoseIdentifier`. `value` throws `UnsupportedCryptoException` for a text identifier. |
    | `CoseKey` decoded with any `Cbor`. | Decoding needs `coseCompliantSerializer`. A plain `Cbor` throws a `SerializationException` at runtime, also for a `CoseKey` inside your own classes. Encoding works with any `Cbor`. |
    | Decoding a COSE_Key failed for an unknown `kty`, `alg`, `key_ops` value or label, and for a text `crv`. It failed for the Base IV (label 5), and with a `ClassCastException` for an `alg` of another family, such as a MAC algorithm on an EC2 key. A duplicate label overwrote the earlier one. | Unknown values decode: `alg` and `key_ops` values as `CoseAlgorithm.UNKNOWN` and `CoseKeyOperation.UNKNOWN`, integer `kty` and `crv` values as `CoseKeyType.UNKNOWN` and `CoseEllipticCurve.UNKNOWN`, and text `kty` and `crv` values as `null`. Unknown labels and private key parameters are dropped, an `alg` of another family is kept, and the Base IV decodes. Duplicate and tagged labels fail, and so does every malformed key, always with a `SerializationException`. See [Unknown Values](indispensable-cosef.md#unknown-values). |
    | `CoseKeyTypeSerializer` threw `IllegalArgumentException` for an unknown key type. | It throws `SerializationException`. |
    | `CoseKey.toSymmetricKey()` failed with an `IllegalArgumentException` for a key without a symmetric encryption `alg`. | It throws `UnsupportedCryptoException` for a missing or unknown `alg` and for one that is no symmetric encryption algorithm, including the MAC algorithm of a key from `CoseKey.forMacKey`. |
    | `CoseKey.fromDid(…)` created a COSE_Key without `kid`. | It sets the DID as `kid`, as `JsonWebKey.fromDid(…)` does. |
    | `toCoseAlgorithm()` returned a `KmmResult` and was also defined for `DataIntegrityAlgorithm`s, `MessageAuthenticationCode`s and every `SymmetricEncryptionAlgorithm`. | **Breaks.** `toCoseAlgorithm()` returns the `CoseAlgorithm` directly, and only on the types that have a COSE identifier: `SignatureAlgorithm`, `HMAC`, `MessageAuthenticationCode.Truncated` (`HMAC 256/64`), `SymmetricEncryptionAlgorithm.AES.GCM`, `SymmetricEncryptionAlgorithm.ChaCha20Poly1305` and, new, `WellKnownDigest` (returning a `CoseAlgorithm.Hash`). The `DataIntegrityAlgorithm` variants were removed. |
    | `SymmetricKey.toCoseKey(…)` mapped the key's algorithm. | **Compiles** for AES-GCM and ChaCha20-Poly1305 keys. For any other key, pass the `alg` as the named `algorithm` argument, or it throws `UnsupportedCryptoException`. |
    | `CoseAlgorithm` implemented `Enumerable`. | **Breaks.** `Enumerable` and all `entries` are gone, since providers add COSE signature algorithms. Decode an identifier with `CoseAlgorithmSerializer`, or use the constants. |
    | `CoseAlgorithm` and its families (`DataIntegrity`, `Signature`, `MAC`, `SymmetricEncryption`, `HPKE`, …) and `CoseKeyParams` were sealed, so `when` over them could be exhaustive. | They are open, since COSE signature algorithms come from providers (see [JOSE and COSE](extensibility.md#jose-and-cose)). Add an `else` branch to `when`. Values are compared by identity. |
    | `CoseKeyType`, `CoseEllipticCurve` and `CoseKeyOperation` were enums. | **Breaks** where you use enum API. They are classes. Their companions hold the same constants, and each value keeps its `name`. `entries`, `values()`, `valueOf()`, `ordinal`, `Comparable`, `EnumSet`/`EnumMap` and exhaustive `when` are gone. |
    | `ECCurve.toCoseCurve()` | **Breaks.** Removed. `PublicKey.coseKey` sets the curve; `CoseEllipticCurve.toEcCurve()` goes the other way and returns an `ECCurve`. `keyLengthBits`, `coordinateLengthBytes` and `signatureLengthBytes` are gone: use `scalarLength` of the `ECCurve` (a signature is twice as long), and `coordinateLength` after a cast to `PrimeFieldWeierstrassCurve`. |
    | `SpecializedCryptoPublicKey.toCryptoPublicKey()` and `SpecializedSymmetricKey.toSymmetricKey()`, implemented by `CoseKey` and `JsonWebKey`, returned `KmmResult`s. | `SpecializedPublicKey.toPublicKey()` and `SpecializedSymmetricKey.toSymmetricKey()` return the key and throw on invalid, missing or unsupported parameters. Cryptographic equality of a key that cannot be converted is `false`. |
    | ECDSA signatures were decoded independently of the curve. | The curve-specific ESP algorithms check the signature length against their curve. The generic ES algorithms do not, so verify with the curve of the key you trust. |
    | Typed payloads were decoded as they were or, failing that, unwrapped from a byte string. An empty payload decoded to `null`. | Typed payloads are unwrapped only from a byte string tagged with 24, and are otherwise decoded as they are. Trailing bytes are rejected. `null` only means a detached payload (`nil`): an empty `ByteArray` payload stays empty, and an empty typed payload fails to decode. |
    | `CoseAlgorithmSerializer` threw `NoSuchElementException` for unknown identifiers. | It throws `SerializationException`. |
    | `X5ChainSerializer` and the header serializers threw `IllegalArgumentException` or other exceptions for malformed values. | They throw `SerializationException`. `X5ChainSerializer` reads a single certificate or a chain by the item type. |
    | `at.asitplus.signum.indispensable.cosef.InstantLongSerializer`, already deprecated in 3.x | Still deprecated. It now delegates to `at.asitplus.signum.indispensable.io.InstantLongSerializer`, which decodes every RFC 8392 NumericDate, including floating-point values. |

!!! warning "A plain `Cbor` compiles, and then throws"
    Nothing tells you at compile time that a `Cbor` cannot handle COSE structures anymore. Under a plain `Cbor`, COSE
    messages and `CborRaw` values throw a `SerializationException` when encoded or decoded, and so does decoding a `CoseKey` or `CoseKeySet`, also inside your own classes. Encode and
    decode them with `coseCompliantSerializer`.

    The same goes for changed exception types: a `catch` block for `IllegalArgumentException` or
    `NoSuchElementException` compiles, but no longer catches a decoding failure, which is a `SerializationException`
    now.

### Received Protected Headers

This is the change that fixes real interop bugs. Signatures and MACs cover the protected header bytes, so these bytes
are now kept exactly as they were received:

* `raw.plainProtectedHeader` holds the received bytes.
* `signatureInput()` and `macInput()` build the input from these bytes, as RFC 9052, Sections 4.4 and 6.3, requires. Signum 3.x re-encoded the parsed header instead, so verification failed for senders that encode their headers differently, for example in a different member order.
* `encodeToByteArray()` writes the received protected header, payload and signature or tag bytes unchanged, and the unprotected header as received, including parameters your model does not declare. So re-encoding a message no longer breaks its signature or loses parameters. Indefinite lengths of the outer arrays and chunked byte strings are not kept, as in 3.x: no signature covers them. To forward a message byte for byte, send the bytes you received.
* Messages are still written untagged, received ones included, as in 3.x. `encodeToByteArray(tagged = true)` adds the outer COSE tag, for example because Token Status List Section 5.2 requires a tagged `COSE_Sign1`.

See [Protected-Header Retention](indispensable-cosef.md#protected-header-retention) for an example.

Messages that were valid before keep their encoding: byte-array payloads, tag-24 payloads, empty protected headers,
external AAD, and the distinction between attached and detached payloads are unchanged. Decoding payloads is stricter,
though (see [Changed Types and Functions](#changed-types-and-functions)). The read-only COSE views are covariant, and
typed views have structural equality.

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
    2. `crit`, named after `JwsHeader` like `keyId`, is a non-empty list of `CoseIdentifier`s. Label 16 is `typ`.
    3. `type` and `contentType` are `CoseContentType`s.

!!! tip "New in Signum 4"
    `CoseHeader` gained the `x5t` (`certificateHash`), `x5u` (`certificateUrl`) and `CWT Claims` (`cwtClaims`) header parameters. See [Headers](indispensable-cosef.md#headers).

### CWT Claims

`CborWebToken` is gone, and so is `JsonWebToken` in JOSE. Implement `CwtClaims` with your own serializable class
instead, holding exactly the claims you need. Kotlin does not inherit annotations, so your class labels every claim;
`CwtClaimKeys` has the keys of the IANA-registered claims. See [COSE_Sign1](indispensable-cosef.md#cose_sign1).

`CborWebToken.audience` was a `String?`, so a CWT with several audiences did not decode. `CwtClaims.audience` is a
`List<String>?`. Annotate your override with `CwtAudienceSerializer` (package
`at.asitplus.signum.indispensable.cosef`), which reads both forms RFC 8392 allows. Without it, arrays decode but a
single audience text string throws a `SerializationException`.

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/cosef/LegacyCoseExamples.kt:legacy-cwt"
    ```

    1. `CborWebToken` was Signum's model of the CWT claims.
    2. It was encoded with `coseCompliantSerializer`…
    3. …and decoded the same way.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationCoseExamples.kt:migration-cwt-claims"
    ```

    1. `CwtClaims` defines the registered claims. Your class declares the ones it uses.
    2. Every claim needs its key. `CwtClaimKeys` groups them by specification, here RFC 8392.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationCoseExamples.kt:migration-cwt"
    ```

    1. The claims are created like any data class.
    2. They are encoded with `coseCompliantSerializer`…
    3. …and decoded the same way.

### COSE Keys

As in JOSE, a COSE_Key is a representation of a public key now. `coseKey` computes it, and a key decoded from a
COSE_Key retains that COSE_Key and returns it unchanged ([COSE_Key](indispensable-cosef.md#cose_key)).
`toCoseKey(algorithm, keyId)` still compiles, as a deprecated alias for
`coseKey.copy(algorithm = algorithm ?: coseKey.algorithm, keyId = keyId)`. Unlike the alias, `copy` does not check
that the algorithm fits the key.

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

    1. `coseKey` returns the COSE key directly. `toCoseKey()` still compiles, as a deprecated alias.
    2. `toPublicKey()` returns the key directly and throws on failure.

!!! warning "Two COSE_Key changes compile, but behave differently"
    * **Decoded keys keep their COSE_Key.** For a key decoded from a COSE_Key, `toCoseKey(algorithm, keyId)` returns
      the received COSE_Key with `kid` and `alg` replaced, key operations and Base IV included. 3.x built a new
      COSE_Key from the key.
    * **Failed conversions throw `UnsupportedCryptoException`.** Where `toCryptoPublicKey()` failed with an
      `IllegalArgumentException`, `CoseKey.toPublicKey()` throws `UnsupportedCryptoException`, which a `catch` block
      for `IllegalArgumentException` does not catch.

!!! tip "New in Signum 4"
    COSE Key Thumbprints ([RFC 9679](https://www.rfc-editor.org/rfc/rfc9679)): `coseKeyThumbprint()`,
    `coseKeyThumbprintUri` and `toMinimalCoseKey()`. COSE key sets (`CoseKeySet`). COSE_Keys of the AKP key type (`CoseKeyType.AKP`,
    `CoseKeyParams.AkpParams`) for ML-DSA keys through `cosef-mldsa`, and providers that bring COSE_Keys for keys of
    their own (`CosePublicKeyFormatProvider`). See [COSE Key Thumbprints](indispensable-cosef.md#cose-key-thumbprints),
    [ML-DSA](indispensable-cosef.md#ml-dsa) and [Keys as JWK and COSE_Key](extensibility.md#keys-as-jwk-and-cose_key).

### What a COSE_Key Holds

`CoseKey` now decodes the way _Indispensable Josef_ decodes a `JsonWebKey`: it holds public and symmetric keys, keeps
the identifiers it does not know, and drops what it cannot model. In 3.x, a COSE_Key with a single unfamiliar label
failed to decode at all. [Unknown Values](indispensable-cosef.md#unknown-values) has the complete picture. Your code
meets four changes, and the compiler points out every one of them:

* **`operations` is a `Set<CoseKeyOperation>?`**, no longer an `Array`, so duplicate operations merge. Code that
  passes an array or calls `contentEquals` **breaks**. Code that only iterates, maps or calls `contains` compiles.
* **`type` is a `CoseKeyType?`.** It is a `CoseKeyType.UNKNOWN` for an integer key type we do not know, `null` for a
  missing or text one, and such a key has no `keyParams`. Code that uses `type` as non-null **breaks**: treat `null`
  as a key you cannot use.
* **`d` is gone** from `CoseKeyParams.EcKeyParams`, `EcYByteArrayParams`, `EcYBoolParams` and `RsaParams`, without a
  replacement, and decoding drops private key parameters. Keep private keys out of COSE_Keys. If you put an RSA
  private key into one, nobody else could read it anyway: 3.x wrote `d` under label -4, where
  [RFC 8230 Section 4](https://www.rfc-editor.org/rfc/rfc8230.html#section-4) puts it at -3.
* **Identifiers are `int / tstr`.** COSE allows text strings for algorithms and key operations, so
  `CoseAlgorithm.identifier` and `CoseKeyOperation.identifier` are `CoseIdentifier`s, either `Numeric` or `Text`.
  `CoseKeyOperation.value` and `coseValue` on a plain `CoseAlgorithm` are **deprecated**, and throw an
  `UnsupportedCryptoException` for a text identifier. The known algorithm families, such as `CoseAlgorithm.Signature`,
  keep `coseValue` without a warning.

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/cosef/LegacyCoseExamples.kt:legacy-cose-key-ops"
    ```

    1. `operations` was an array.
    2. `coseValue` was the integer identifier of every algorithm.
    3. `value` was the integer identifier of a key operation.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationCoseExamples.kt:migration-cose-key-ops"
    ```

    1. `operations` is a set.
    2. `identifier` is the `CoseIdentifier` of any algorithm, an integer or a text string.
    3. Key operations have an `identifier` as well.

!!! warning "Decoding a COSE_Key changed, and the compiler will not tell you"
    Code that decodes COSE_Keys compiles unchanged, but behaves differently:

    * **Only `coseCompliantSerializer` decodes a `CoseKey`.** A plain `Cbor` throws a `SerializationException` naming
      `coseCompliantSerializer`, also for a `CoseKey` inside your own classes. 3.x decoded with any `Cbor`. Encoding still works with any.
    * **Unknown values decode.** An unknown integer `kty` becomes a `CoseKeyType.UNKNOWN`, an unknown `alg` a
      `CoseAlgorithm.UNKNOWN`, and an unknown `key_ops` value a `CoseKeyOperation.UNKNOWN`, where 3.x failed. An
      unknown integer `crv` becomes a `CoseEllipticCurve.UNKNOWN`, where 3.x decoded `null`, and a text `kty` or `crv`
      becomes `null`. If you relied on decoding to reject such keys, check `type`, the curve and `algorithm` yourself.
    * **Unknown labels and private key parameters are dropped**, where 3.x rejected unknown labels and kept `d`. A key
      you decode and encode again can differ from the one you received.
    * **Malformed keys fail with a `SerializationException`.** That includes a label that appears twice, where 3.x
      kept the last value, and a tagged label.
    * **`toSymmetricKey()` throws `UnsupportedCryptoException`** for a key whose `alg` is missing, unknown or no
      symmetric encryption algorithm, such as the MAC algorithm of a key from `CoseKey.forMacKey`. 3.x failed with an
      `IllegalArgumentException`.
    * **`CoseKey.fromDid(…)` sets the DID as `kid`**, as `JsonWebKey.fromDid(…)` does. 3.x left `kid` empty.
    * **Register providers before you decode keys.** A COSE_Key whose `alg` belongs to a provider registered later,
      such as an ML-DSA key decoded before `Signum.installCosefMlDsa()`, keeps its `CoseAlgorithm.UNKNOWN`, and
      `toPublicKey()` throws an `UnsupportedCryptoException` for it.

### Tags and Embedded Items

kotlinx.serialization can tag a property (`@ValueTags`) or a class you own (`@ObjectTags`), but not a value at the top level. So in
3.x, you put the tag bytes in front by hand: tag 18 for a `COSE_Sign1` that must go out tagged, and tag 24 around a
byte string for the embedded items ISO/IEC 18013-5 signs and hashes (`DeviceAuthenticationBytes`,
`SessionTranscriptBytes`, `IssuerSignedItemBytes`, …). `CborRaw` does both now, with the shortest heads, and leaves the
item itself alone.

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/cosef/LegacyCoseExamples.kt:legacy-cose-tags"
    ```

    1. Tag 18 was put in front by hand. `D8 12` is valid CBOR, but not the shortest head for tag 18, which is `D2`.
    2. An embedded item, `24(<< … >>)`, was built by hand as well: the encoded structure as a byte string, with the head of tag 24 in front.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/migration/MigrationCoseExamples.kt:migration-cose-tags"
    ```

    1. `tagged(18u)` puts tag 18 in front of the message, with the shortest head, `D2`. The message bytes stay as they are. For a COSE message, `encodeToByteArray(tagged = true)` does the same in one step.
    2. `embedded()` wraps the encoded structure as `24(<< … >>)`. `unwrapEmbedded()` takes it apart again.

!!! warning "Tag only what is not tagged yet"
    `tagged` always adds the tag, even to an item that already carries it, so `tagged(18u)` on bytes that start with
    tag 18 gives you `18(18(…))`. Check `CborRaw.deserialize(bytes).tags` first.

    `encodeToByteArray()` of a COSE message is always untagged, received or created, so its output is always safe to
    tag.

<!-- migration:jc:end -->

<!-- migration:core:start -->

## Stricter Checks

Signum 4 checks keys and input more strictly than 3.x did. Most of it surfaces at runtime, so a clean build does not
tell you that you are done. The changes most projects meet: private key material needs an opt-in, old did:key
encodings of EC keys no longer decode, and dedicated MAC keys must be at least 128 bits long.

**Breaks:** reading private or secret key material requires `@OptIn(SecretExposure::class)` (from
`at.asitplus.signum.indispensable`), and handing out unauthenticated or legacy primitives requires
`@OptIn(HazardousMaterials::class)` (from `at.asitplus.signum`):

* `SecretExposure`: `PrivateKey.asn1`, `RsaPrivateKey.asn1`, `EcdsaPrivateKey.asn1`, the raw components of RSA and EC
  private keys (`privateKey`, `privateKeyBytes`, `prime1`, …), `MlDsaPrivateKey.seed` and `expandedKey`,
  `MlDsaPrivateKeyChoice.of`, `jsonWebKeyBytes`, and `toJsonWebKey` / `toCoseKey` on a `SymmetricKey`. Decoding needs
  no opt-in.
* `HazardousMaterials`: `innerCipher` of the encrypt-then-MAC algorithms, `RSAPadding.entries`,
  `RSAPadding.fromString` and `SignatureInput.unsafeCreate`.

!!! warning "Compiles, but rejects what 3.x accepted"
    These changes compile unchanged and throw at runtime for input or parameters that 3.x accepted:

    * **Names:** an RDN without attributes, or with an attribute type twice (`L=a+L=b`), throws an `Asn1Exception`
      when you create, parse or decode it, and so does decoding a certificate or CSR whose names contain one.

    * **did:key:** the multicodec prefixes `0x1290`, `0x1291`, `0x1292` and `8`, which Signum 2.x and 3.x wrote for EC
      keys, no longer decode. Re-encode such keys with `didEncoded`, which writes the standard P-256, P-384 and P-521
      codecs. Input longer than 8192 characters is rejected before decoding, and so is a fragment that names anything
      but the key itself. `JsonWebKey.fromDid` and `CoseKey.fromDid` set the canonical base58btc did:key as `kid`
      instead of the input.
    * **MAC keys:** `keyFrom` and `randomKey(macKeyLength)` of encrypt-then-MAC algorithms require dedicated MAC keys of
      at least 128 bits. `CBC.HMAC.Custom` rejects a zero-length authentication tag.
    * **RSA public keys** need an odd modulus, an odd exponent and `3 ≤ e < n`. Keys that violate this fail to decode.
      RSA-PSS parameters need the trailer field 1 and a salt of at most 1024 bytes.
    * **EC input:** coordinates must be smaller than the field modulus, not reduced modulo it, and ECDSA signature
      scalars longer than 128 bytes are rejected.
    * **Certificates:** serial numbers longer than 128 octets fail to decode, and so do the same integers in extensions
      (authority certificate serial number, `GeneralSubtree` minimum and maximum, notice numbers), whose extension or
      qualifier then decodes as unknown. An `iPAddress` in a subject or issuer
      alternative name must be a plain IPv4 or IPv6 address, and the `keyUsage` BIT STRING must be canonical DER;
      otherwise the extension decodes to `CertificateExtension.Unknown`. `IPAddressName.fromString` with a CIDR range
      is for name constraints only.
    * **COSE** rejects CBOR integers outside the range of the type that reads them (`Long`, `Int`, `Short`, `Byte`),
      and tagged values in a COSE_Key. Maps that hold a key twice fail to decode at any depth, and so does a text key
      that names a `@CborLabel` element by its serial name: such an element only answers to its integer label.
    * **Base64url:** compact JWS and JWE, JWS JSON members, JWK and JOSE header members and iOS attestations
      reject anything but canonical unpadded base64url: the standard alphabet's `+` and `/`, padding, whitespace and
      nonzero trailing bits. 3.x read them, and `JweEncrypted.deserialize` silently dropped characters outside the
      alphabet. `ByteArrayBase64UrlSerializer` rejects padding like `ByteArrayBase64UrlNoPaddingSerializer`.
    * **UTF-8:** JWS and JWE headers, string payloads and the `clientDataJSON` of iOS attestations that are not valid
      UTF-8 fail to decode. 3.x replaced the invalid bytes with U+FFFD.
    * **JOSE:** a JWS with `crit` fails to decode into a header model that drops `crit`, so serialize it in your
      `JwsHeader` implementation. `JsonWebKey.toPublicKey()` fails if the leaf certificate in `x5c` holds a different
      key, and `JweEncrypted.deserialize` rejects a `crit` that is empty, repeats a name or names an absent parameter.
    * **Digest-less ECDSA** (`EcdsaAlgorithm` with `digest = null`) rejects raw input longer than the curve's native
      digest (32, 48 or 64 bytes) when signing and verifying. 3.x ignored the excess bytes.
    * **Verification** reports a certificate or CSR signature that cannot be parsed as `InvalidSignature`.
    * **`Signer.sign(tbsCertificate)`** and `sign(tbsCsr)` throw `IllegalArgumentException` when algorithm, curve or
      key do not match the signer.

[How Strict Decoding Is](indispensable-pkix.md#how-strict-decoding-is) and
[Decoding Untrusted Input](indispensable.md#decoding-untrusted-input) describe the resulting contracts.

## Serialization Details

* `Base64Strict` and `Base64UrlStrict` are no longer lenient: decoding rejects whitespace, such as line breaks, spaces and tabs, instead of skipping it.
* `InstantLongSerializer` decodes every JSON and CBOR NumericDate representation allowed by RFC 7519 and RFC 8392, including fractions and exponents. Decoded fractional seconds are retained, while encoding still writes whole seconds. Non-finite or out-of-range values throw `SerializationException`.
* `ECCurveSerializer` and `ECPointSerializer` were removed: curves and points are no longer kotlinx-serializable. _Indispensable Josef_ serializes the JWK `crv` member itself.
* `ListSerializerTemplate` was removed. Use `ListSerializer` from kotlinx.serialization instead, as the certificate-chain serializers do.
* `IosHomebrewAttestation.ClientData` writes version 2, with a DER-encoded public key, for keys that the legacy form cannot express. It continues to decode the legacy form.

## Platform Notes

* On Android, failed key creation rolls back the entries it created.
* The iOS Keychain continues to find and delete legacy bundle-id-tagged keys created before Supreme 0.14.0. Apps and extensions sharing an access group must coordinate concurrent creation of the same alias. Failed key creation is rolled back.
* `@SignumInternals` marks declarations that are public only for technical reasons and requires an explicit opt-in. PKIX validators use `@ExperimentalPkiApi`.
* `@Throws(Throwable::class)` is added to codec and conversion functions, so that Swift and Objective-C callers can observe thrown failures.
* Generating an RSA key with a public exponent of 3 or less (`publicExponent = SigningKeyConfiguration.RSAConfiguration.F0`) throws `IllegalArgumentException` on every platform before any key is generated; on some platforms the exponent used to be ignored. Use the default, `F4`. `F0` is deprecated. Existing keys with such exponents still decode and verify.
* The Signum XCFrameworks no longer export kotlinx-datetime. _Indispensable_ exports awesn1 `crypto` and `oids` instead of `indispensable-asn1` and `indispensable-oids`.

!!! warning "Behaviour changes the compiler does not catch"
    Code that relies on any of these still compiles, but behaves differently:

    * **Ephemeral EC keys default to P-384.** `Signer.Ephemeral { }` and an `ec { }` block without a `curve` generate a
      P-384 key that signs with SHA-384. Supreme 0.x generated P-256 keys. Stored keys still default to P-256.

    * **JKS certificates follow the key configuration.** The self-signed certificate of a new JKS key is signed with an
      algorithm picked from the key's `digests` and `paddings`: ECDSA with the curve's native digest for a default EC
      key, RSA-PSS with SHA-256 for a default RSA key. Supreme 0.x always used ES256 or RS256. Existing keys keep their
      certificates.
    * **New JKS keys bind their signers to their digests.** `JKSProvider` records the `digests` of a new EC or RSA key
      in a non-critical extension of its self-signed certificate, and signers for the key pick their digest from
      them, as on Android and iOS. Without a configured `digest`, a signer uses the only recorded digest: the curve's
      native digest for a default EC key (SHA-384 on P-384), SHA-256 for a default RSA key. Supreme 0.x signed with
      SHA-256 by default, whatever the curve. A configured digest that the key does not record fails, and a key that
      records several digests needs one configured. Keys created by Supreme 0.x carry no such extension, so their
      signers keep SHA-256 as the default and accept any digest.
    * **New JKS RSA keys bind their signers to their paddings.** The same goes for the `paddings` of a new RSA key.
      Without a configured `padding`, a signer uses the only recorded one. Supreme 0.x signed with RSA-PSS by default,
      even if the key was created for PKCS#1 only. Keys created by Supreme 0.x keep that default and accept either
      padding.
    * **Read-only key store files stay as they are.** With `readOnly = true`, Supreme 0.x still wrote new and deleted
      keys back to the file. Creating or deleting a key now throws an `UnsupportedOperationException`.
    * **StrongBox `PREFERRED` is stricter.** On Android, `PREFERRED` (the default inside `hardware { }`) only puts keys
      into StrongBox that every StrongBox supports: EC keys on P-256 with SHA-256 or no digest, and 2048-bit RSA keys
      with public exponent 65537 and SHA-256. Other keys, including RSA keys with the default configuration, go to the
      TEE (or to software, unless `backing` is `REQUIRED`). Use `REQUIRED` to put them into StrongBox anyway.
    * **Cancelled iOS Keychain operations throw `CancellationException`.** When the coroutine running `sign`,
      `keyAgreement` or `trySetupUninterruptedSigning` on a Keychain key is cancelled, the unlock prompt is dismissed and
      the call throws `CancellationException`, not `UnlockFailed`. A failed or dismissed unlock of a running coroutine
      still throws `UnlockFailed`.
    * **Multiplying a point by zero yields the identity.** `montgomeryMul(k, P)` returns the point at infinity for
      `k = 0`, and `straussShamir(u, G, v, Q)` for `u = v = 0`. Signum 3.x returned `P` and `G + Q`. `normalize()`
      throws for the point at infinity, so use `tryNormalize()` if your scalars can be zero.

## Dependency Notes

_Indispensable_ newly depends on awesn1 0.11.1 (`crypto`, `oids` and `kxs-io`), and _Indispensable PKIX_ depends on cidre 0.4.0 and uri-kmp 0.0.21.

<!-- migration:core:end -->

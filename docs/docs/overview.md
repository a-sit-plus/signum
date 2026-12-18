![Signum](assets/signum-dark-large.png#only-light)
![Signum](assets/signum-light-large.png#only-dark)

# Kotlin Multiplatform Cryptography

Cryptography moves on: curves fall out of favour, and post-quantum algorithms are on their way in. _Signum_ is
cryptography and PKI for Kotlin Multiplatform, built to move with it.
{ .sg-lead }

### Crypto-Agile and Post-Quantum Ready

_Signum_ brings providers to Kotlin Multiplatform: inspired by the JCA, cranked up to 11 and supercharged with Kotlin's
advanced language features. Providers don't merely implement operations, they define algorithms, data types, encodings
and platform integration, _Signum_'s own included.

A type-safe Kotlin DSL grows right along with them. Add a module, and its algorithms, operations and platform-specific
options show up, like `mlDsa { … }` the moment the [ML-DSA add-on](mldsa.md) lands on your classpath. Your own
signature schemes, digests, curves and encodings plug in the same way and work alongside the built-in ones.

[Extensibility](extensibility.md) shows how, and
[Current Limitations](extensibility.md#current-limitations) lists what is not open to providers yet, such as encryption.

### Meaning First, Bytes Second

A public key is a public key, whether it arrived as X.509 DER, a JWK or a COSE_Key. _Signum_'s semantic types model
what a value _means_; its encodings are mere representations.

### Keys That Never Leave the Hardware

On Android and iOS, _Signum_ keeps private keys in the Android Keystore and the Secure Enclave. It proves where they
live through attestation and guards them with biometrics, without a single callback or activity in sight. Software keys
remain available wherever you need them.

### And All the Essentials

* Signatures (ECDSA, RSA, ML-DSA), digests, HMAC and key derivation (PBKDF2, HKDF, scrypt) on the JVM, Android and iOS
* AES, ChaCha20-Poly1305 and RSA encryption, ECDH key agreement and HPKE on the JVM, Android and iOS
* X.509 certificates and CSRs, JOSE (JWS, JWK, JWT, JWE) and COSE (COSE_Sign1, COSE_Sign, COSE_Mac0, COSE_Key,
  CWT) on the JVM, Android, Apple platforms, Linux, Windows, Android Native, JS and Wasm in the browser
* Conversions to and from JCA types and `SecKey`

The [feature matrix](features.md) lists everything per platform, and the [showcase app](app.md) shows it all running.

## Using it in your Projects

_Signum_ is built for [Kotlin Multiplatform](https://kotlinlang.org/docs/multiplatform.html). The data modules target
the JVM, Android, the Apple platforms, JavaScript and Wasm, Linux, MinGW and Android native; _Supreme_ targets the JVM,
Android and iOS. The [feature matrix](features.md#targets) has the full list.

Every module is published on Maven Central, and each badge shows its latest release:

| Name | Info | Coordinates |
|:----:|------|-------------|
| ![indispensable](assets/indispensable.png) | **Indispensable** is the base module: semantic types for keys, signatures, algorithm identifiers, certificates and CSRs, and the provider machinery behind them. ASN.1 comes from awesn1. | `at.asitplus.signum:indispensable`<br>[![indispensable version](https://img.shields.io/maven-central/v/at.asitplus.signum/indispensable?label=&logo=apachemaven&logoColor=white&labelColor=141c23&color=005b79){ .sg-version }](https://central.sonatype.com/artifact/at.asitplus.signum/indispensable) [![Java 17+](https://img.shields.io/badge/-17%2B-ED8B00?logo=openjdk&logoColor=white&labelColor=141c23)](https://www.oracle.com/java/technologies/downloads/#java17){ .sg-version } [![Android API 26+](https://img.shields.io/badge/-API_26%2B-37AA55?logo=android&logoColor=white&labelColor=141c23)](https://developer.android.com/tools/releases/platforms){ .sg-version } [![iOS 15+](https://img.shields.io/badge/-15%2B-white?logo=apple&logoColor=white&labelColor=141c23)](https://support.apple.com/en-gb/108051){ .sg-version } |
| ![indispensable-pkix](assets/indispensable-pkix.png) | **Indispensable PKIX** adds typed certificate extensions, general names, X.500 attributes, trust anchors and trust stores, and interfaces for certificate validation. | `at.asitplus.signum:indispensable-pkix`<br>[![indispensable-pkix version](https://img.shields.io/maven-central/v/at.asitplus.signum/indispensable-pkix?label=&logo=apachemaven&logoColor=white&labelColor=141c23&color=005b79){ .sg-version }](https://central.sonatype.com/artifact/at.asitplus.signum/indispensable-pkix) [![Java 17+](https://img.shields.io/badge/-17%2B-ED8B00?logo=openjdk&logoColor=white&labelColor=141c23)](https://www.oracle.com/java/technologies/downloads/#java17){ .sg-version } [![Android API 26+](https://img.shields.io/badge/-API_26%2B-37AA55?logo=android&logoColor=white&labelColor=141c23)](https://developer.android.com/tools/releases/platforms){ .sg-version } [![iOS 15+](https://img.shields.io/badge/-15%2B-white?logo=apple&logoColor=white&labelColor=141c23)](https://support.apple.com/en-gb/108051){ .sg-version } |
| ![indispensable-josef](assets/indispensable-josef.png) | **Indispensable Josef** brings JOSE: JWS, JWE, JWK and JWT, spec-compliant serialization included, and conversions to and from _Indispensable_ types. | `at.asitplus.signum:indispensable-josef`<br>[![indispensable-josef version](https://img.shields.io/maven-central/v/at.asitplus.signum/indispensable-josef?label=&logo=apachemaven&logoColor=white&labelColor=141c23&color=005b79){ .sg-version }](https://central.sonatype.com/artifact/at.asitplus.signum/indispensable-josef) [![Java 17+](https://img.shields.io/badge/-17%2B-ED8B00?logo=openjdk&logoColor=white&labelColor=141c23)](https://www.oracle.com/java/technologies/downloads/#java17){ .sg-version } [![Android API 26+](https://img.shields.io/badge/-API_26%2B-37AA55?logo=android&logoColor=white&labelColor=141c23)](https://developer.android.com/tools/releases/platforms){ .sg-version } [![iOS 15+](https://img.shields.io/badge/-15%2B-white?logo=apple&logoColor=white&labelColor=141c23)](https://support.apple.com/en-gb/108051){ .sg-version } |
| ![indispensable-cosef](assets/indispensable-cosef.png) | **Indispensable Cosef** brings COSE: COSE_Sign1, COSE_Sign, COSE_Mac0, COSE_Key and CWT, spec-compliant serialization included, and conversions to and from _Indispensable_ types. | `at.asitplus.signum:indispensable-cosef`<br>[![indispensable-cosef version](https://img.shields.io/maven-central/v/at.asitplus.signum/indispensable-cosef?label=&logo=apachemaven&logoColor=white&labelColor=141c23&color=005b79){ .sg-version }](https://central.sonatype.com/artifact/at.asitplus.signum/indispensable-cosef) [![Java 17+](https://img.shields.io/badge/-17%2B-ED8B00?logo=openjdk&logoColor=white&labelColor=141c23)](https://www.oracle.com/java/technologies/downloads/#java17){ .sg-version } [![Android API 26+](https://img.shields.io/badge/-API_26%2B-37AA55?logo=android&logoColor=white&labelColor=141c23)](https://developer.android.com/tools/releases/platforms){ .sg-version } [![iOS 15+](https://img.shields.io/badge/-15%2B-white?logo=apple&logoColor=white&labelColor=141c23)](https://support.apple.com/en-gb/108051){ .sg-version } |
| ![Supreme](assets/supreme-dark.png#only-light) ![Supreme](assets/supreme-light.png#only-dark) | **Supreme** is the operation provider for the JVM, Android and iOS. It signs, encrypts, agrees on and derives keys using platform-native crypto, and manages private keys, hardware-backed and attested ones included. | `at.asitplus.signum:supreme`<br>[![supreme version](https://img.shields.io/maven-central/v/at.asitplus.signum/supreme?label=&logo=apachemaven&logoColor=white&labelColor=141c23&color=005b79){ .sg-version }](https://central.sonatype.com/artifact/at.asitplus.signum/supreme) [![Java 17+](https://img.shields.io/badge/-17%2B-ED8B00?logo=openjdk&logoColor=white&labelColor=141c23)](https://www.oracle.com/java/technologies/downloads/#java17){ .sg-version } [![Android API 30+](https://img.shields.io/badge/-API_30%2B-37AA55?logo=android&logoColor=white&labelColor=141c23)](https://developer.android.com/tools/releases/platforms){ .sg-version } [![iOS 15+](https://img.shields.io/badge/-15%2B-white?logo=apple&logoColor=white&labelColor=141c23)](https://support.apple.com/en-gb/108051){ .sg-version } |
| ![indispensable-mldsa](assets/indispensable-mldsa.png) | **Indispensable ML-DSA** brings the post-quantum ML-DSA signature scheme (FIPS 204) to every _Indispensable_ target: algorithms, keys, signatures and their encodings. See [ML-DSA](mldsa.md). | `at.asitplus.signum:indispensable-mldsa`<br>[![indispensable-mldsa version](https://img.shields.io/maven-central/v/at.asitplus.signum/indispensable-mldsa?label=&logo=apachemaven&logoColor=white&labelColor=141c23&color=005b79){ .sg-version }](https://central.sonatype.com/artifact/at.asitplus.signum/indispensable-mldsa) [![Java 17+](https://img.shields.io/badge/-17%2B-ED8B00?logo=openjdk&logoColor=white&labelColor=141c23)](https://www.oracle.com/java/technologies/downloads/#java17){ .sg-version } [![Android API 26+](https://img.shields.io/badge/-API_26%2B-37AA55?logo=android&logoColor=white&labelColor=141c23)](https://developer.android.com/tools/releases/platforms){ .sg-version } [![iOS 15+](https://img.shields.io/badge/-15%2B-white?logo=apple&logoColor=white&labelColor=141c23)](https://support.apple.com/en-gb/108051){ .sg-version } |
| ![supreme-mldsa](assets/supreme-mldsa.png) | **Supreme ML-DSA** generates ML-DSA keys, signs and verifies on the JVM, Android and iOS. It pulls in `indispensable-mldsa` and _Supreme_. See [ML-DSA](mldsa.md). | `at.asitplus.signum:supreme-mldsa`<br>[![supreme-mldsa version](https://img.shields.io/maven-central/v/at.asitplus.signum/supreme-mldsa?label=&logo=apachemaven&logoColor=white&labelColor=141c23&color=005b79){ .sg-version }](https://central.sonatype.com/artifact/at.asitplus.signum/supreme-mldsa) [![Java 17+](https://img.shields.io/badge/-17%2B-ED8B00?logo=openjdk&logoColor=white&labelColor=141c23)](https://www.oracle.com/java/technologies/downloads/#java17){ .sg-version } [![Android API 30+](https://img.shields.io/badge/-API_30%2B-37AA55?logo=android&logoColor=white&labelColor=141c23)](https://developer.android.com/tools/releases/platforms){ .sg-version } [![iOS 15+](https://img.shields.io/badge/-15%2B-white?logo=apple&logoColor=white&labelColor=141c23)](https://support.apple.com/en-gb/108051){ .sg-version } |

Splitting _Signum_ up keeps your dependencies lean. You can take JOSE without COSE, and, more importantly, parse and
encode keys, certificates and signatures on any target without pulling in an operation provider at all. Declare the
modules you need, and you are good to go.

## Core Concepts

This section offers a more comprehensive overview of the ideas sketched out so far, each with a pointer to where it is covered in full.

### Semantic Classes and Representations

Semantic classes model what a value means: a key, a signature, an algorithm identifier, a certificate.
Representations are the encoded forms of these values. ASN.1 (DER and PEM, through awesn1) ships with _Signum_, and
further representations plug in without touching the semantic classes.

Values decoded by _Indispensable_ and _Indispensable PKIX_ remember the representation they came from and re-encode to
exactly the same bytes. That matters whenever bytes are signed: a certificate that re-encodes even slightly differently
no longer matches its signature. _Indispensable Josef_ and _Indispensable Cosef_ keep their own wire
models for the same reason. [Semantic Data Classes vs. Representations](indispensable.md#semantic-data-classes-vs-representations)
and [Representations and Encoding](extensibility.md#representations-and-encoding) go into the details.

### Providers and Extensibility

_Signum_ learns almost everything it knows from **providers**. Semantic type providers contribute algorithms, curves
and key types, representation providers contribute encodings, operation providers implement the cryptography, and
platform mapping providers convert to and from JCA and iOS Security framework types. Each module registers its
providers with a single call at startup, such as `Signum.installSupreme()` or `Signum.installPkix()`.
[Extensibility](extensibility.md) shows what you can add and how.

### Data Modules and the Operation Provider

The data modules (_Indispensable_, _Indispensable PKIX_, _Indispensable Josef_ and _Indispensable Cosef_) run on every
target. They model, encode and decode, but perform no cryptography themselves.
_Supreme_ is the operation provider. It hands the actual work to the platform's own crypto on the JVM, Android and iOS,
which is what gives it access to hardware-backed keys, attestation and biometric authentication.
[_Supreme_](supreme.md) has the details.

### Signum and cryptography-kotlin

[cryptography-kotlin](https://whyoleg.github.io/cryptography-kotlin/) brings a broad set of cryptographic operations to
every Kotlin target. _Signum_ can put it to work: wrapped in an operation provider, cryptography-kotlin takes over
operations where _Supreme_ does not run.
[Signum on the Web with cryptography-kotlin](examples.md#signum-on-the-web-with-cryptography-kotlin) runs _Signum_'s
ECDSA signing and verification on top of it, in about 90 lines.

What _Signum_ adds is everything around the operations: semantic types, PKI, JOSE and COSE on every target, and on
Android and iOS, hardware-backed keys in the Android Keystore and the Secure Enclave, with platform-native attestation.
The [feature matrix](features.md#signum-vs-cryptography-kotlin) compares both libraries in detail.

_Signum_ also needed an ASN.1 engine, and Kotlin Multiplatform had none. So we wrote one, in pure Kotlin, for every
target. It grew so capable that it outgrew _Signum_ and became a project of its own:
[Awesome Syntax Notation One (awesn1)](https://a-sit-plus.github.io/awesn1/).

## Demo Reel

Below you'll find a _quick_ tour of what _Signum_ looks like in code. But it really is just that. In-depth information is available
in the corresponding modules' pages, and the [examples page](examples.md) contains more comprehensive end-to-end workflows, while
[the page on extensibility](extensibility.md) explains writing your own providers.

### Signature Creation and Verification (Supreme)

Signing starts with a `Signer`. `Signer.Ephemeral` creates one for a throwaway key pair, which is all it takes to sign
something and verify it again:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/ReadmeExample.kt:readme-slice"
```

1. Registers _Supreme_'s providers, and _Indispensable_'s with them. Call it once at startup, before the first operation; further calls do nothing.
2. `Signer.Ephemeral` creates a signer for a fresh key pair that lives in memory only. `ec { curve = … }` picks an elliptic curve key on P-384.
3. Signatures are computed over bytes.
4. `sign` returns a `SignatureResult`. `.signature` unwraps it and throws if signing failed.
5. A signer knows its public key and algorithm, so it hands out a matching verifier.
6. `verify` returns `SignatureVerifier.Success` for a valid signature and throws `InvalidSignature` otherwise.

A configuration DSL sets up signers and keys. Whatever you leave out gets a sensible, secure default:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/SignerExamples.kt:supreme-ephemeral"
```

1. Everything the block leaves out falls back to a secure default.
2. `ec { }` selects an elliptic curve key. EC is the default, so an empty `Signer.Ephemeral { }` gives you a P-256 signer with SHA-256 ([why P-256 and not P-384](supreme.md#ephemeral-keys-and-ephemeral-signers)).
3. The curve to generate the key on.
4. The signing digest. For EC keys, it defaults to the curve's native digest (SHA-384 for P-384), so this line only spells it out.
5. Other key types are configured the same way.
6. `rsa { }` selects an RSA key instead.
7. The size of the RSA modulus in bits.
8. PSS is the modern RSA signature padding and the default. PKCS#1 v1.5 is there for legacy systems.

Verification goes the other way round: `verifierFor(publicKey)` on a `SignatureAlgorithm`, or on one of the specialized
algorithms (`JwsAlgorithm.Signature`, `CoseAlgorithm.Signature`, …), gives you a verifier. `EcdsaAlgorithm` and
`RsaAlgorithm` hold constants named after their well-known JCA counterparts:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/SignerExamples.kt:supreme-verify"
```

1. `signer` created `signature` over `message`. A verifier is bound to a signature algorithm and a public key.
2. `verify` returns `SignatureVerifier.Success` if the signature is valid for the message.
3. The same signature must not verify for any other message.
4. A message that differs by a single character…
5. …is rejected, so this line is never reached.
6. A failed verification throws `InvalidSignature`. Landing here means the tampering was caught.

[_Supreme_](supreme.md#signature-creation) covers signing and verification in full.

### Symmetric Encryption (Supreme)

AES-GCM, AES-CBC, ChaCha20-Poly1305 and a very flexible flavour of AES-CBC-HMAC work the same on every _Supreme_
target:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/SymmetricExamples.kt:supreme-sym-gcm"
```

1. AES-256-GCM is an authenticated cipher. `randomKey()` draws a fresh key from the platform's secure random number generator.
2. `secret` is the plaintext and `context` the associated data, which is authenticated but not encrypted. _Supreme_ generates a fresh nonce for you. The resulting `SealedBox` holds nonce, ciphertext and authentication tag.
3. Decryption needs the same key and the same associated data. It throws if the key is wrong, if ciphertext or tag were tampered with, or if the associated data differ.
4. This example runs as part of _Signum_'s test suite, which is why it asserts. Production code has no use for this line.

### Certificates (Indispensable PKIX)

With _Indispensable PKIX_ installed, certificates come with typed extensions and names. Here is a certificate chain
from someone else's PKI, parsed and taken apart:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/ForeignPkiExample.kt:pkix-foreign-parse"
```

1. Registers the PKIX decoders, so extensions and names decode into their typed classes.
2. `foreignChainPem` is a PEM-encoded chain issued by a third party. `Certificate.fromAsn1.list` parses every certificate in it.
3. `CertificateChain.leaf` is the first certificate of the chain: the end-entity certificate.
4. `CertificateChain.root` is the last one. Here it is self-issued, which makes it the trust anchor.

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/ForeignPkiExample.kt:pkix-foreign-typed"
```

1. The leaf's typed `KeyUsage` extension, or `null` if it has none. The next line does the same for the authority key identifier.
2. The same lookup works on any certificate, here on the root. The next line reads its subject key identifier.
3. `commonNames` lists all `CommonName` attributes of the subject. `single()` insists on exactly one.
4. Renders the issuer name as an RFC 4514 string, most specific RDN first.

Building certificates is the same story told backwards: [Mini PKI: Certificate Chain Creation](examples.md#mini-pki-certificate-chain-creation)
creates a whole chain.

### COSE and JOSE

_Indispensable Josef_ and _Indispensable Cosef_ bring the data structures of JOSE and COSE. They map to and from
_Indispensable_'s types, such as `PublicKey`, and serialize as the specifications demand. They are separate
modules so that _Indispensable_ stays small for everyone who needs neither.

Signing a JWS with a _Signum_ signer looks like this:

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jws-sign-minimal"
```

1. `JwsSigner` takes the signers it may choose from, and the header's algorithm and key ID pick one. `signer` is any _Signum_ `Signer`.
2. `AppHeader` is the application's own `JwsHeader` implementation, with `tenant` as a custom header member.
3. `AppClaims` is the application's own `JwtPayload` implementation.
4. `toString()` produces the compact serialization: header, payload and signature, separated by dots.

A `COSE_Sign1` follows the same pattern:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-create"
```

1. `SigningHeader` is the application's own header model. `sign1` builds the `Sig_structure`, signs it with any _Signum_ `Signer` and keeps the encoded bytes, so serialization reproduces exactly what was signed.
2. The result is the CBOR encoding of the `COSE_Sign1`.

The [examples](examples.md) walk through complete JWT, JWS, JWKS, CWT and COSE_Mac0 workflows.

### ASN.1

ASN.1 parsing, encoding and the builder DSL live in awesn1. [Where Signum Meets awesn1](migration.md#where-signum-meets-awesn1)
shows how the two fit together, and the [awesn1 manual](https://a-sit-plus.github.io/awesn1/) covers the rest.

## Further Reading

Every module has a page of its own: [_Indispensable_](indispensable.md), [_Indispensable PKIX_](indispensable-pkix.md),
[_Indispensable Josef_](indispensable-josef.md), [_Indispensable Cosef_](indispensable-cosef.md) and [_Supreme_](supreme.md).
The [examples](examples.md) solve complete tasks end to end, [Extensibility](extensibility.md) shows how to teach
_Signum_ new tricks, and the [feature matrix](features.md) lists what runs where. The [API docs](dokka/index.html) have
the rest.

Upgrading from Signum 3.x or Supreme 0.x? The [migration guide](migration.md) walks you through it.


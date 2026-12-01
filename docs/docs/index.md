![Signum](assets/signum-dark-large.png#only-light)
![Signum](assets/signum-light-large.png#only-dark)

<p align= "center" markdown>

[![A-SIT Plus Official](https://raw.githubusercontent.com/a-sit-plus/a-sit-plus.github.io/709e802b3e00cb57916cbb254ca5e1a5756ad2a8/A-SIT%20Plus_%20official_opt.svg)](https://plus.a-sit.at/open-source.html)
[![Kotlin](https://img.shields.io/badge/kotlin-multiplatform-orange.svg?logo=kotlin)](http://kotlinlang.org)
[![Kotlin](https://img.shields.io/badge/kotlin-2.3.20-blue.svg?logo=kotlin)](http://kotlinlang.org)
[![Java](https://img.shields.io/badge/java-17+-blue.svg?logo=OPENJDK)](https://www.oracle.com/java/technologies/downloads/#java11)
[![iOS](https://img.shields.io/badge/iOS-15-white?logo=apple)](https://support.apple.com/en-gb/108051)

</p>

| [![Android](https://img.shields.io/badge/Android_(indispensable)-SDK--26-37AA55?logo=android)](https://developer.android.com/tools/releases/platforms#8.0) |  [![Maven Central (indispensable)](https://img.shields.io/maven-central/v/at.asitplus.signum/indispensable?label=maven-central%20%28indispensable%29)](https://mvnrepository.com/artifact/at.asitplus.signum/)  |  [![Maven SNAPSHOT (indispensable)](https://img.shields.io/nexus/snapshots/https/s01.oss.sonatype.org/at.asitplus.signum/indispensable?label=SNAPSHOT%20%28indispensable%29)](https://s01.oss.sonatype.org/content/repositories/snapshots/at/asitplus/signum/indispensable/)  |
|:----------------------------------------------------------------------------------------------------------------------------------------------------------:|:---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------:|:-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------:|
|    [![Android](https://img.shields.io/badge/Android_(Supreme)-SDK--30-37AA55?logo=android)](https://developer.android.com/tools/releases/platforms#11)     |       [![Maven Central (Supreme)](https://img.shields.io/maven-central/v/at.asitplus.signum/supreme?label=maven-central%20%28Supreme%29)](https://mvnrepository.com/artifact/at.asitplus.signum/supreme)        |              [![Maven SNAPSHOT (Supreme)](https://img.shields.io/nexus/snapshots/https/s01.oss.sonatype.org/at.asitplus.signum/supreme?label=SNAPSHOT%20%28Supreme%29)](https://s01.oss.sonatype.org/content/repositories/snapshots/at/asitplus/signum/supreme/)              |


# Signum – Kotlin Multiplatform Crypto/PKI Library

This [Kotlin Multiplatform](https://kotlinlang.org/docs/multiplatform.html) library provides platform-independent data
types and platform-native functionality related to crypto and PKI applications:

* **Multiplatform, platform-native crypto** &rarr; Check out the included [CMP demo App](app.md) to see it in
  action!
    * **ECDSA and RSA Signer and Verifier**
    * **Multiplatform ECDH key agreement and HPKE**
    * **Hardware-Backed crypto on Android and iOS**
    * **Platform-native attestation on iOS and Android**
    * **Configurable biometric authentication on Android and iOS without callbacks or activity passing** (✨Magic!✨)
    * **Multiplatform AES and ChaCha20-Poly1305**
    * **Multiplatform HMAC**
    * **Multiplatform RSA Encryption**
    * **Multiplatform KDF** (using platform-native hashing)
        * PBKDF2
        * HKDF
        * scrypt
* **Extensible by design** &rarr; any algorithm, any provider, any platform: plug in your own signature schemes, digests,
  curves, key stores, encodings and complete crypto providers, without touching _Signum_ &rarr; see [Extensibility](extensibility.md)
* **Semantic data types for cryptography and PKI** &rarr; keys, signatures, algorithm identifiers, certificates,
  certification requests, typed extensions, names and trust anchors model what a value _means_, independent of how it is encoded
* **Arbitrary encodings** &rarr; every semantic type can have any number of representations. ASN.1 (DER and PEM) is
  provided through [awesn1](https://a-sit-plus.github.io/awesn1/), which started out as Signum's ASN.1 engine &rarr; see [ASN.1 (awesn1)](indispensable-asn1.md)
* **JOSE-related data structures** (JSON Web Keys, JWS, JWT, etc…)
* **COSE-related data structures** (COSE Keys, COSE_Sign1, COSE_Mac0, CWT, etc…)
* Exposes Multibase Encoder/Decoder as an API dependency
  including [Matthew Nelson's smashing Base16, Base32, and Base64 encoders](https://github.com/05nelsonm/encoding)

The very first bit means that you can create and verify signatures on the JVM, Android and on iOS, using platform-native
crypto hardware.
**We also provide comprehensive API docs [here](dokka/index.html)**!

## Using it in your Projects

This library was built for [Kotlin Multiplatform](https://kotlinlang.org/docs/multiplatform.html). The data modules target
the JVM, Android, the Apple platforms, JavaScript and Wasm, Linux, MinGW and Android native; _Supreme_ targets the JVM, Android and iOS.
See the [feature matrix](features.md#targets) for the details.

This library consists of five modules, each of which is published on Maven Central:

|                                                       Name                                                        | Info                                                                                                                                                                                                                                                               | Coordinates                                    |
|:-----------------------------------------------------------------------------------------------------------------:|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|------------------------------------------------|
|        ![indispensable](assets/core-dark.png#only-light) ![indispensable](assets/core-light.png#only-dark)        | **Indispensable** base module containing the semantic data types (keys, signatures, algorithm identifiers, certificates, …) and the provider machinery. Depends on awesn1 for ASN.1.| `at.asitplus.signum:indispensable:4.0.0`       |
|         ![indispensable-pkix](assets/pkix-light.png)         | **Indispensable PKIX** add-on module containing typed certificate extensions, general names, X.500 attributes, trust anchors and trust stores, and interfaces for certificate validation.                                                                          | `at.asitplus.signum:indispensable-pkix:4.0.0`  |
| ![indispensable-josef](assets/josef-dark.png#only-light) ![indispensable-josef](assets/josef-light.png#only-dark) | **Indispensable Josef** JOSE add-on module containing JWS/E/T-specific data structures and extensions to convert from/to types contained in the base module. Includes all required kotlinx-serialization magic to allow for spec-compliant de-/serialization.      | `at.asitplus.signum:indispensable-josef:4.0.0` |
| ![indispensable-cosef](assets/cosef-dark.png#only-light) ![indispensable-cosef](assets/cosef-light.png#only-dark) | **Indispensable Cosef** COSE add-on module containing all COSE/CWT-specific data structures and extensions to convert from/to types contained in the base module. Includes all required kotlinx-serialization magic to allow for spec-compliant de-/serialization. | `at.asitplus.signum:indispensable-cosef:4.0.0` |
|           ![Supreme](assets/supreme-dark.png#only-light) ![Supreme](assets/supreme-light.png#only-dark)           | **Supreme** KMP crypto provider implementing hardware-backed signature creation and verification across mobile platforms (Android KeyStore / iOS Secure Enclave) and JCA compatibility (on the JVM).                                                               | `at.asitplus.signum:supreme:1.0.0`             |

This separation keeps dependencies to a minimum, i.e. it enables including only JOSE-related functionality, if COSE is irrelevant.
More importantly, in a JVM, iOS, or Android-only project, it allows for processing cryptographic material without imposing the inclusion of a crypto provider.
Simply declare the desired dependency to get going. Each module page lists what you need.

## Core Concepts

_Signum_ is built around a few ideas. This section outlines them; each one links to the page with the details.

### Semantic Classes and Representations

What a value _means_ is separate from how it is _encoded_. A `PublicKey` is a `PublicKey`, whether it came from X.509 DER, a JWK or a COSE_Key.
Semantic classes, such as keys, signatures, algorithm identifiers and certificates, model the meaning. Representations are encoded forms of them.
ASN.1 (DER and PEM, through awesn1) ships with _Signum_, and other representations can be added without touching the semantic classes.

Decoded values of _Indispensable_ and _Indispensable PKIX_ retain the representation they were decoded from and therefore round-trip byte-exact,
which matters whenever bytes are signed. _Indispensable Josef_ and _Indispensable Cosef_ keep received bytes in their own wire models.
See [Semantic Data Classes vs. Representations](indispensable.md#semantic-data-classes-vs-representations) and [Representations and Encoding](extensibility.md#representations-and-encoding).

### Providers and Extensibility

Operations and format mappings are looked up through **providers** that are registered at startup, such as `Signum.installSupreme()` or `Signum.installPkix()`.
_Signum_'s own algorithms, curves, key stores and encodings are providers, too, so yours plug in the same way: a custom signature scheme signs, verifies and appears in certificates like a built-in one.
See [Extensibility](extensibility.md) for what can be extended and how.

### Data Modules and the Crypto Provider

The data modules (_Indispensable_, _Indispensable PKIX_, _Indispensable Josef_ and _Indispensable Cosef_) work everywhere and do not implement crypto operations themselves.
_Supreme_ is the crypto provider. It uses platform-native crypto on the JVM, Android and iOS, including hardware-backed keys, attestation and biometric authentication.
See [_Supreme_](supreme.md) for the details.

### Why Signum?
Looking for a KMP cryptography framework, you have undoubtedly come across
[cryptography-kotlin](https://github.com/whyoleg/cryptography-kotlin). So have we and it is a powerful
library, supporting more platforms and more cryptographic algorithms out of the box than Signum Supreme.
This begs the question: Why implement another cryptography framework from scratch? The short answer is: Signum and cryptography-kotlin pursue different goals and priorities,
and they complement each other.

!!! tip inline end
    A feature comparison between Signum and cryptography-kotlin is part of the [feature matrix](features.md#signum-vs-cryptography-kotlin).
    To see them working together, check out [Signum on the web with cryptography-kotlin](examples.md#signum-on-the-web-with-cryptography-kotlin).

cryptography-kotlin strives for covering a wide range of targets and a broad range of operations based on a flexible provider architecture.
Signum, on the other hand, focuses on tight platform integration (**including hardware-backed crypto and attestation!**),
and comprehensive PKIX, JOSE, and COSE support. Signum's data model and APIs work everywhere. Where _Supreme_ does not run, cryptography-kotlin can serve as the provider.

??? info "More…"
    Signum was born from the need to have cryptographic data structures available across platforms, such as public keys, signatures,
    certificates, CSRs, as well as COSE and JOSE data. Hence, we needed a fully-featured ASN.1 engine (today's [awesn1](indispensable-asn1.md)) and mappings from
    X.509 to COSE and JOSE datatypes. We required comprehensive ASN.1 introspection and builder capabilities across platforms.
    Most notably, Apple has been notoriously lacking anything even remotely usable
    and [SwiftASN1](https://github.com/apple/swift-asn1) was out of the question for a couple of reasons.
    Most notably, it did not exist when we started work on Signum. Hence, there was **neither ASN.1 parser nor encoder on Apple platforms**
    that was actually usable. In effect: there was no KMP ASN.1 codec in sight, much less a type-safe, user-friendly one.
    As it stands now, our ASN.1 engine can handle almost anything you throw at it, in some areas even exceeding Bouncy Castle!
    cryptography-kotlin only added basic ASN.1 capabilities over a year after Signum's development started.
    <br>
    We are also unaware of any other library offering comprehensive JOSE and COSE data structures based on kotlinx-serialization.
    Hence, we implemented those ourselves, with first-class interop to our generic cryptographic data structures.
    We also support platform-native interop meaning that you can easily convert a JSON Web Key to a JCA key or even a `SecKeyRef` on iOS.
    
    Having actual implementations of cryptographic operations available was only second on our list of priorities. From the
    get-go, it was clear that we wanted the tightest possible platform integration on Android and iOS, including hardware-backed
    storage of key material and in-hardware execution of cryptographic operations whenever possible.
    We also needed platform-native attestation capabilities (and so will you sooner or later, if you are doing anything
    mission-critical on mobile targets!).
    While this approach does limit the number of available cryptographic operations, it also means that all cryptographic operations
    involving secrets (e.g. private keys) provide the same security guarantees as platform-native implementations do &mdash;
    **because they are the same** under the hood. Most notably: **hardware-backed private keys
    never even leave the hardware crypto modules**!<br>
    This tight integration and our focus on mobile comes at the cost of the **Supreme KMP crypto provider only supporting JVM,
    Android, and iOS**.
    
    cryptography-kotlin, on the other hand, allows you to perform a wider range of cryptographic functions on all KMP targets.
    Most prominently, it supports more digests and algorithms out of the box, such as EdDSA, SHA-3 and AES-CMAC.
    On the other hand, cryptography-kotlin's documentation does not list hardware-backed crypto or attestation capabilities.
    The two can be combined: a provider for cryptography-kotlin lets Signum's signing and verification run on the web.

Signum's own extension points are what make this combination possible: a provider is a small object implementing a public interface, so any crypto library, platform API or hardware module can back _Signum_'s signers, verifiers and key stores.
The [cryptography-kotlin example](examples.md#signum-on-the-web-with-cryptography-kotlin) does exactly this, and [Extensibility](extensibility.md) shows how to write your own.

## Demo Reel

This section provides a quick overview to show how this library works.
Since this is only a peek, more detailed information can be found in the corresponding sections dedicated to individual
features.

### Signature Creation and Verification (Supreme)

To create a signature, obtain a `Signer` instance.
You can do this using `Signer.Ephemeral` to create a signer for a throwaway keypair. Then, sign, and verify the signature:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/ReadmeExample.kt:readme-slice"
```

1. `Signer.Ephemeral` creates a signer for a freshly generated key pair that lives in memory only. The `ec { }` block selects an elliptic curve key on P-256.
2. Signing works on bytes.
3. `sign` returns a `SignatureResult`, and `.signature` unwraps it, throwing if signing failed.
4. A signer knows its public key and algorithm, so it can hand out a matching verifier.
5. `verify` returns `SignatureVerifier.Success` if the signature matches the data. Otherwise, it throws `InvalidSignature`.

The instances can be configured using the configuration DSL.
Any unspecified parameters use sensible, secure defaults:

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

To verify a signature, obtain a verifier using `verifierFor(k: PublicKey)`, either directly on a
`SignatureAlgorithm`, or on one of the specialized algorithms (`X509SignatureAlgorithm`, `CoseAlgorithm`, ...).
A variety of constants, resembling the well-known JCA names, are also available in `SignatureAlgorithm`'s companion:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/SignerExamples.kt:supreme-verify"
```

1. `signer` is the signer that created the signature, `message` holds the bytes that were signed and `signature` is the signature over them. The verifier is bound to a signature algorithm and a public key.
2. `verify` returns `SignatureVerifier.Success` if the signature is valid for the message.
3. The same signature must not verify for any other message.
4. A message that differs by a single character...
5. ...cannot be accepted, so this line is never reached.
6. A failed verification throws `InvalidSignature`. Catching it means that the tampering was detected.

See [_Supreme_](supreme.md#signature-creation) for more.

### Symmetric Encryption (Supreme)
We currently support AES-CBC, AES-GCM, ChaCha20-Poly1305, and a very flexible flavour of AES-CBC-HMAC.
This is supported across all _Supreme_ targets and works as follows:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/SymmetricExamples.kt:supreme-sym-gcm"
```

1. AES-256-GCM is an authenticated cipher. `randomKey()` generates a fresh key from the platform's secure random number generator.
2. `secret` holds the plaintext bytes and `context` the associated data, which is authenticated but not encrypted. A fresh nonce is generated automatically. The resulting `SealedBox` holds nonce, ciphertext and authentication tag.
3. Decryption needs the same key and the same associated data. It throws if the key is wrong, if the ciphertext or the tag were modified or if the associated data differ.
4. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.

### Certificates (Indispensable PKIX)

With _Indispensable PKIX_ installed, certificates come with typed extensions and names. Parsing a foreign certificate chain and reading it, including a name's common name, looks like this:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/ForeignPkiExample.kt:pkix-foreign-parse"
```

1. Registers the PKIX decoders, so that extensions and names are decoded into their typed classes.
2. `foreignChainPem` holds a PEM-encoded certificate chain issued by a third party. `Certificate.fromAsn1.list` parses every certificate in it.
3. `CertificateChain.leaf` is the first certificate of the chain: the end-entity certificate.
4. `CertificateChain.root` is the last certificate of the chain. In this chain, it is self-issued and hence the trust anchor.

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/ForeignPkiExample.kt:pkix-foreign-typed"
```

1. Returns the typed `KeyUsage` extension of the leaf, or `null` if the leaf has none. The next line does the same for the authority key identifier.
2. The same lookup works on any certificate, here on the root. The next line reads the root's subject key identifier.
3. `commonNames` lists all `CommonName` attributes of the subject. `single()` asserts that there is exactly one.
4. Renders the issuer name as an RFC 2253 string, with the most specific RDN first.

Creating certificates works the other way around; see [Mini PKI: Certificate Chain Creation](examples.md#mini-pki-certificate-chain-creation).

### COSE and JOSE

The modules _Indispensable Josef_ and _Indispensable Cosef_ provide data structures to work within JOSE and COSE
domains, respectively.
Since these are essentially data classes, there's really not much magic to using them.
The main reason those modules exist, is to keep the core _Indispensable_ module small, so it can be used without pulling
in unnecessary functionality.
COSE and JOSE data types come with mapping functionality to core (_Indispensable_) data types,
such as `PublicKey` and are guaranteed to parse and serialize correctly.

Signing a JWS using _Supreme_ signers looks like this:

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jws-sign-minimal"
```

1. `JwsSigner` takes the signers it may choose from. The header's algorithm selects the signer, so every signer needs a distinct JWS algorithm. `signer` is any _Signum_ `Signer`.
2. `AppHeader` is the application's own `JwsHeader` implementation, and `tenant` is a custom header member.
3. `AppClaims` is the application's own `JwtPayload` implementation.
4. `toString()` is the compact serialization: header, payload and signature, separated by dots.

And this is how to create a `COSE_Sign1`:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-create"
```

1. `toBeSigned` is the `Sig_structure` built with `CoseSigned.prepare`. Sign its CBOR encoding with any _Signum_ `Signer`.
2. `create` encodes the protected header and keeps those bytes, so serialization reproduces exactly what was signed.
3. The result is the CBOR encoding of the `COSE_Sign1`.

The [examples](examples.md) walk through complete JWT, JWS, JWKS, CWT and COSE_Mac0 workflows.

### ASN.1

ASN.1 parsing, encoding and the builder DSL are provided by awesn1.
See [ASN.1 (awesn1)](indispensable-asn1.md) for how it fits together with Signum, and the [awesn1 manual](https://a-sit-plus.github.io/awesn1/) for everything else.

## Further Reading
Every module has a dedicated documentation page: [_Indispensable_](indispensable.md), [_Indispensable PKIX_](indispensable-pkix.md),
[_Indispensable Josef_](indispensable-josef.md), [_Indispensable Cosef_](indispensable-cosef.md) and [_Supreme_](supreme.md).
Check out the [examples](examples.md), [extensibility](extensibility.md), and the full [API docs](dokka/index.html).
Also checkout the [feature matrix](features.md) to get an overview of what is and isn't supported.

Upgrading from Signum 3.x or Supreme 0.x? Read the [migration guide](migration.md).

---

<div class="inline euflag" markdown>
   ![eu.svg](assets/eu.svg)
  <br> Co&#8209;Funded&nbsp;by&nbsp;the<br>European&nbsp;Union
</div>
<div class="valign">
<p>
This project has received funding from the European Union’s <a href="https://digital-strategy.ec.europa.eu/en/activities/digital-programme">Digital Europe Programme (DIGITAL)</a>, Project 101102655 — POTENTIAL.
</p>
</div>

---
hide:
  - navigation
---

# Signum Feature Matrix

This page contains feature matrices, providing a detailed summary of what is and isn't supported.

## Targets

The data modules _Indispensable_, _Indispensable PKIX_, _Indispensable Josef_, _Indispensable Cosef_ and
_Indispensable ML-DSA_ share one target set. _Supreme_ and _Supreme ML-DSA_ run on the JVM, Android and iOS.

| Target                                       | Data modules | _Supreme_ |
|:---------------------------------------------|:------------:|:---------:|
| JVM                                          |      ✔       |     ✔     |
| Android (Indispensable: SDK 26, Supreme: SDK 30) |      ✔       |     ✔     |
| iOS (device and simulator, arm64)            |      ✔       |     ✔     |
| Other Apple (macOS, tvOS, watchOS; arm64)    |      ✔       |     ✗     |
| JS and Wasm/JS                               |      ✔       |     ✗     |
| Linux (x64, arm64), Windows (mingwX64)       |      ✔       |     ✗     |
| Android Native (x64, x86, arm32, arm64)      |      ✔†      |     ✗     |

† Android Native targets are only built if the Android NDK is available.
There are no Intel Apple targets, and no `watchosDeviceArm64` target. For other platforms, the data modules can still be combined with a provider such as the one in
[Signum on the Web with cryptography-kotlin](examples.md#signum-on-the-web-with-cryptography-kotlin).

## Operations

The following table provides an overview about the current status of supported and unsupported cryptographic functionality of _Supreme_.
More details about the supported algorithms are provided in [Supported Algorithms](#supported-algorithms).

| Operation                          |          JVM          | Android |       iOS       |
|:-----------------------------------|:---------------------:|:-------:|:---------------:|
| Signature Creation and Verification |           ✔           |    ✔    |        ✔        |
| Digest Calculation                 |           ✔           |    ✔    |        ✔        |
| MAC (HMAC)                         |           ✔           |    ✔    |        ✔        |
| KDF (PBKDF2, HKDF, scrypt)         |           ✔           |    ✔    |        ✔        |
| Symmetric Encryption               |           ✔           |    ✔    |        ✔        |
| Asymmetric (RSA) Encryption        |           ✔           |    ✔    |        ✔        |
| Key Agreement (ECDH)               |           ✔           |   ✔†    |        ✔        |
| HPKE                               |           ✔           |    ✔    |        ✔        |
| Hardware-Backed Key Storage        | through dedicated HSM |    ✔    | P-256 keys only |
| Biometric / Authentication-Gated Keys |         ✗           |    ✔    |        ✔        |
| Attestation                        |           ❋           |    ✔    |       ✔*        |
| Private Key Export                 | ephemeral and imported keys | ephemeral and imported keys | ephemeral and imported keys |
| Key Persistence                    |  JKS `KeyStore`       | Android KeyStore | Keychain |

Hardware-backed keys are created through the `PlatformSigningProvider` on Android and iOS, and can be used for signing and, with the `keyAgreement` purpose, for key agreement (see the notes on [Android](#android-key-agreement) below).
Symmetric and asymmetric encryption, HPKE, digests, MACs and KDFs work on in-memory keys and data: they are not executed in secure hardware.
Keys held by platform key stores cannot be exported. Importing private keys into them is not supported either.

### ❋ JVM Attestation
On the JVM, the signer of a `JKSProvider` carries a `SelfAttestation`: the X.509 certificate stored with the key in the keystore.
By default, no semantics are attached to it. It can, therefore, be used in any way desired, although this is highly context-specific.
For example, if a hardware security module is plugged into the JVM crypto provider (e.g. using PKCS11) and this HSM
supports attestation, the certificate can carry this information.
If you have suggestions, experience or a concrete use-case where you need this, check the footer and let us know!

### ✔* iOS Attestation
iOS supports App attestation, but no direct key attestation. The Supreme crypto provider emulates key attestation
through app attestation, by _asserting_ the creation of a fresh public/private key pair inside the secure enclave
through application-layer logic encapsulated by the Supreme crypto provider.
This only works for Secure Enclave keys on devices that support App Attest. Otherwise, the signer's `attestation` is `null` (the simulator never provides it).
Additional details are described in the [Attestation](supreme.md#attestation) section of the _Supreme_ manual.

### † Android Key Agreement
!!! bug inline end
    All Android versions supporting key agreement contain a bug, which makes it impossible
    to perform key agreement using an auth-on-every-use key. The bugfix is hidden behind a disabled-by-default
    feature flag in the Android source code.
    **Hence, do not require biometric authentication for keys you want to use for key agreement or
    use a timeout of at least one second!**

Key Agreement support in hardware is spotty on Android: It is only implemented starting with SDK&nbsp;31 (Android&nbsp;12).
Since this is indeed dependent on the crypto hardware (and _KeyMaster_/_KeyMint_ version, etc.), not every device running Android&nbsp;12 or later
will support key agreement in hardware. The reason for this is that devices launched with an earlier version of Android are exempt
from certain (otherwise) hard requirements for devices launched with later Android versions.
Hence, a device launched with Android&nbsp;10, and later updated to Android&nbsp;12 may still not support key agreement in
hardware.
The Supreme crypto provider will return a failure, if key agreement is not supported in hardware.
<br>
**You can still, however, use key agreement based on software (ephemeral) keys.**

## Extensibility

Which areas can a custom provider extend in this release? The table below mirrors [What Can Be Extended](extensibility.md#what-can-be-extended), which has the hooks and the details.

!!! info "Not everything is a provider yet"
    The areas marked **no** are not open to custom providers in this release. Future releases will open them up, too.
    Until then, [Current Limitations](extensibility.md#current-limitations) shows exactly where the boundaries are.

| Area                                          | Extensible by a custom provider? |
|:----------------------------------------------|:--------------------------------:|
| Digests, MACs, KDFs                           |               yes                |
| Signature algorithms and formats              |               yes                |
| Keys (formats, derivation, in-memory signers) |               yes                |
| Elliptic curves                               |               yes                |
| Platform key stores and type mappings         |               yes                |
| PKIX types                                    |               yes                |
| Key agreement: ECDH                           |               yes                |
| Certificate validation                        |         interfaces only          |
| Symmetric encryption                          |                no                |
| Asymmetric encryption                         |                no                |
| Key agreement: other schemes                  |                no                |
| HPKE                                          |                no                |
| JOSE (`indispensable-josef`)                  |   JWS signature algorithms only  |
| COSE (`indispensable-cosef`)                  |   signature algorithms only      |

## Supported Algorithms

The following matrix lists the supported algorithms. Where a platform differs, the last column says so.
Supreme delegates to the platform's native crypto, so the availability of an algorithm in a given configuration is ultimately up to the platform.

| Primitive                 | Details                                                                                                          | Platform differences                                                    |
|---------------------------|------------------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------|
| Signatures                | ECDSA with SHA-256, SHA-384 and SHA-512; RSA PKCS1 and PSS with SHA-256, SHA-384 and SHA-512; raw signatures on pre-hashed data | iOS: ECDSA digests are SHA-2 only. Secure Enclave keys: P-256 only |
| RSA Key Sizes             | 512 (useful for faster tests) up to 4096                                                                         | larger keys may not work on all platforms                               |
| Elliptic Curves           | NIST curves P-256, P-384, P-521                                                                                  | Secure Enclave: P-256 only. External curves via providers: see [Extensibility](extensibility.md#curves) |
| Digests                   | SHA-1, SHA-256, SHA-384, SHA-512                                                                                 |                                                                         |
| MACs                      | HMAC with SHA-1, SHA-256, SHA-384, SHA-512                                                                       |                                                                         |
| KDFs                      | PBKDF2 (HMAC-SHA1 to HMAC-SHA512), HKDF (SHA-1 to SHA-512), scrypt                                               |                                                                         |
| Symmetric Encryption      | AES-GCM (128/192/256), AES-CBC-HMAC (SHA-1 to SHA-512), ChaCha20-Poly1305, AES key wrap (RFC 3394), AES-CBC unauthenticated; ECB behind a hazardous-materials opt-in |                                    |
| RSA Encryption            | PKCS1, OAEP with SHA-1, SHA-256, SHA-384, SHA-512, and no padding                                                |                                                                         |
| Key Agreement             | ECDH on P-256, P-384, P-521                                                                                      | Android hardware keys: SDK 31+ and device support, see [†](#android-key-agreement) |
| HPKE (RFC 9180)           | KEMs: DHKEM P-256/HKDF-SHA256, P-384/HKDF-SHA384, P-521/HKDF-SHA512. KDFs: HKDF-SHA256/384/512. AEADs: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305. Modes: base, auth, PSK, auth-PSK | X25519 and X448 KEMs are declared but unsupported |

On the JVM and on Android, supporting more algorithms is rather easy, since Bouncy Castle works on both platforms
and can be used to provide more algorithms than natively supported. However, we aim for tight platform integration,
especially wrt. hardware-backed key storage and in-hardware computation of cryptographic operations.
We have therefore limited ourselves to what is natively supported and most relevant in practice.
Different block cipher modes of operation can be added on request.

### Post-Quantum Signatures

`at.asitplus.signum:indispensable-mldsa` provides ML-DSA-65 and ML-DSA-87 algorithms, keys,
signatures and ASN.1 formats on all data-module targets. Call `Signum.installIndispensableMlDsa()`
from `at.asitplus.signum.indispensable` to install the formats.

The module also provides `MlDsaPrivateKey` with PKCS#8 support for all three forms of RFC 9881 (seed,
expanded key, or both), and `did:key` encoding of public keys (multicodecs `mldsa-65-pub` and `mldsa-87-pub`).
RFC 9881 requires absent algorithm parameters; when decoding public keys, private keys and signature algorithms,
an explicit ASN.1 `NULL` is accepted and treated exactly like absent parameters. Decoded values re-encode to the
bytes they were decoded from, while newly constructed values encode absent parameters.

ML-DSA-44 is not supported. It is standardized in FIPS 204 and not known to be broken, but it targets NIST
security category 2, a security margin below what Signum targets; ML-DSA-65 and ML-DSA-87 target categories 3
and 5. Signum does not recognize the ML-DSA-44 OID, so ML-DSA-44 keys and signatures decode like those of any
other unsupported algorithm.

`at.asitplus.signum:supreme-mldsa` adds signing and verification for both parameter sets on JVM,
Android and iOS. `Signer.Ephemeral` creates software keys on all three. On the JVM and Android, software
ML-DSA is backed by Bouncy Castle, which also imports PKCS#8 keys and derives their public keys; it is not
registered as a global JCA provider. In-memory signing and key generation always use Bouncy Castle, so they
behave the same on every JVM and Android version. Verification prefers the platform's own ML-DSA (Android 17 and
later, JDK 24 and later) and falls back to Bouncy Castle. Android Keystore keys are signed natively, never by
Bouncy Castle: Android Keystore ML-DSA requires API 37, and hardware-backed signing requires KeyMint 5 or later.
CryptoKit operations require iOS 26 or later. CryptoKit restores private keys only from their seed: on iOS,
`signerFor` and public-key derivation accept the RFC 9881 `seed` and `both` forms (the expanded key of the `both`
form is not used), keys holding only the expanded key are unsupported, and ephemeral keys export with their seed.
For JVM keystore persistence, select a PKCS#12 provider that supports ML-DSA key recovery, such as Bouncy Castle.
Call `Signum.installSupremeMlDsa()` from `at.asitplus.signum.supreme` to install the formats and operations.
The `mlDsa` signing-key option is in `at.asitplus.signum.dsl`.

Both ML-DSA modules have their own version, separate from _Indispensable_ and _Supreme_: declare
`at.asitplus.signum:indispensable-mldsa:<mldsaVersion>` or `at.asitplus.signum:supreme-mldsa:<mldsaVersion>`.
Each ML-DSA release depends on the _Indispensable_ and _Supreme_ releases it was built against.

For the ML-DSA data types alone, declare `indispensable-mldsa`. For the operations, declare `supreme-mldsa`:
it brings `indispensable-mldsa` and _Supreme_ with it. Since _Supreme_ supports only JVM, Android and iOS,
declare `supreme-mldsa` in a source set covering only those targets if the project also targets platforms such
as JS or Wasm.

ML-DSA in JWS and COSE ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)) comes with two bridge modules, which have the ML-DSA
version as well: `at.asitplus.signum:josef-mldsa:<mldsaVersion>` for JOSE (`ML-DSA-65`, `ML-DSA-87`) and
`at.asitplus.signum:cosef-mldsa:<mldsaVersion>` for COSE (`-49`, `-50`). Install them with `Signum.installJosefMlDsa()` and
`Signum.installCosefMlDsa()` at application startup, also in applications that only verify: nothing installs them implicitly. See
[ML-DSA in JOSE](indispensable-josef.md#ml-dsa) and [ML-DSA in COSE](indispensable-cosef.md#ml-dsa). ML-DSA-44 is not supported in JOSE
and COSE either, and neither are AKP keys: ML-DSA public keys have no `JsonWebKey` or `CoseKey` representation.
The bridges are built with [modulator](https://github.com/a-sit-plus/modulator): declare a bridge directly, or apply the modulator
Gradle plugin, which adds it automatically when a project depends on both of its carriers (e.g. `indispensable-josef` and
`indispensable-mldsa`).

## Data Structures and Formats

The data modules provide the data structures below. Everything involving ASN.1 primitives (integers, times, strings, OIDs, octet and bit strings, the builder DSL, parsing)
is handled by awesn1, see [ASN.1 (awesn1)](indispensable-asn1.md).

| Module                | Data structures and formats                                                                                                                                                                                            |
|-----------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| _Indispensable_       | Public and private keys (RSA and EC), signatures, signature, digest and MAC algorithm identifiers, X.509 certificates, certification requests (PKCS#10), CSR attributes, KDF definitions, Multibase                  |
| _Indispensable PKIX_  | Typed certificate extensions, nine `GeneralName` variants (plus open `OtherName`s), typed X.500 attributes and names, trust anchors and trust stores, interfaces for certificate validation (without a built-in validator) |
| _Indispensable Josef_ | JWS in compact, flattened and general serialization, JWK and JWKS, JWT claims, JWE data model and parsing only (no encryption flow)                                                                                  |
| _Indispensable Cosef_ | `COSE_Sign1`, `COSE_Mac0`, `COSE_Key`, CWT claims, and the `x5chain`, `x5t` and `x5u` headers                                                                                                                         |

Unknown extensions, names and attributes stay readable and re-encode byte-exactly; see [Unknown vs. Malformed Values](indispensable-pkix.md#unknown-vs-malformed-values).
Limits: certificates and CSRs are parsed leniently in some respects, so a parsed structure is not a validated one. Algorithms outside the supported set cannot be mapped to a `SignatureAlgorithm` (unless a custom provider adds them).
JOSE and COSE signature algorithms are provider-based; all other JOSE and COSE algorithm sets are fixed. Certificate chain validation is not built in.

### Semantic Types and Representations

What a value means is separate from how it is encoded; see [Semantic Data Classes vs. Representations](indispensable.md#semantic-data-classes-vs-representations).

| Semantic type                                                                   | Representations                                             | Retains its source? |
|---------------------------------------------------------------------------------|-------------------------------------------------------------|---------------------|
| `PublicKey`, `PrivateKey`                                                       | ASN.1 (SPKI, PKCS#8, PKCS#1, SEC1), DER, PEM; JWK; COSE_Key; platform keys | ASN.1: yes. JWK, COSE_Key, platform types: no |
| `Signature`, `SignatureAlgorithm`, `Digest`, `MessageAuthenticationCode`        | X.509 wire models, DER; JWS and COSE algorithm identifiers; JWS and COSE signature values | ASN.1: yes. JOSE, COSE: signature values only |
| `Certificate`, `CertificationRequest` and their TBS parts                       | X.509 and PKCS#10 wire models, DER, PEM                     | yes                 |
| `CertificateExtension`, `GeneralName`, `AttributeTypeAndValue`, `Name`, `CsrAttribute` | ASN.1 wire models                                    | yes                 |
| JWS and COSE structures                                                         | JOSE and COSE wire models                                   | received bytes in their own wire models |
| `ECCurve`, KDF and symmetric encryption definitions                             | none                                                        | no                  |

## Signum vs. cryptography-kotlin

Signum and [cryptography-kotlin](https://whyoleg.github.io/cryptography-kotlin/) complement each other more than they compete.
Signum's data model and APIs work everywhere, and cryptography-kotlin can serve as a provider where _Supreme_ does not run:
[Signum on the Web with cryptography-kotlin](examples.md#signum-on-the-web-with-cryptography-kotlin) implements one in about 90 lines.
The following table provides an overview about what is supported by Signum and cryptography-kotlin, respectively.
The cryptography-kotlin column reflects its [official documentation](https://github.com/whyoleg/cryptography-kotlin#readme) as of 2026-12-01.

!!! tip inline end
    For a rationale behind Signum's design, see the corresponding section in the [project overview](index.md#why-signum).

|                             | Signum                                         | cryptography-kotlin                                   |
|-----------------------------|------------------------------------------------|-------------------------------------------------------|
| Digital Signatures          | ✔ (ECDSA, RSA)                                 | ✔ (ECDSA, EdDSA, RSA-PSS, RSA-PKCS1, DSA)             |
| Symmetric Encryption        | ✔ (AES, ChaCha20-Poly1305)                     | ✔ (AES modes, AES-GCM, AES-CCM, ChaCha20-Poly1305)   |
| Asymmetric (RSA) Encryption | ✔ RAW, PKCS1, OAEP                             | ✔ RAW, PKCS1, OAEP                                    |
| Digest                      | ✔ (SHA-1, SHA-2)                               | ✔ (MD5, SHA-1, SHA-2, SHA-3, RIPEMD160)               |
| MAC                         | ✔ (HMAC)                                       | ✔ (HMAC, AES-CMAC)                                    |
| Key Agreement               | ✔ (ECDH)                                       | ✔ (ECDH, XDH, DH)                                     |
| KDF/PRF/KSF                 | ✔ (PBKDF2, HKDF, scrypt)                       | ✔ (PBKDF2, HKDF, scrypt)                              |
| HPKE                        | ✔ (P-256, P-384, P-521 KEMs)                   | ✗                                                     |
| Hardware-Backed Crypto      | ✔                                              | ✗                                                     |
| Attestation                 | ✔                                              | ✗                                                     |
| X.509, CSR, PKIX types      | ✔                                              | basic ASN.1 and PEM serialization modules             |
| COSE                        | ✔                                              | ✗                                                     |
| JOSE                        | ✔                                              | ✗                                                     |
| Provider Targets            | JVM, Android, iOS (and any custom provider)    | wraps JDK, Apple, WebCrypto and OpenSSL3 providers    |

✗ in the cryptography-kotlin column means that its official documentation does not list the feature; it does not claim that it cannot be done.

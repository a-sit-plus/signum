---
hide:
  - navigation
---

# Features

What runs where, what is supported, and where the edges are, at a glance.

## Targets

The data modules (_Indispensable_, _Indispensable PKIX_, _Indispensable Josef_, _Indispensable Cosef_,
_Indispensable ML-DSA_ and the ML-DSA bridges `josef-mldsa` and `cosef-mldsa`) share one target set, and it is a wide
one. _Supreme_ and _Supreme ML-DSA_ run where the platform crypto lives that they build on: the JVM, Android and iOS.

<div class="sg-table-fill" markdown>

| Target                                       | Data modules | _Supreme_ |
|:---------------------------------------------|:------------:|:---------:|
| JVM                                          |      ✔       |     ✔     |
| Android (data modules: SDK 26, _Supreme_: SDK 30) |      ✔       |     ✔     |
| iOS (device and simulator, arm64)            |      ✔       |     ✔     |
| Other Apple (macOS, tvOS, watchOS; arm64)    |      ✔       |     ✗     |
| JS and Wasm/JS                               |      ✔       |     ✗     |
| Linux (x64, arm64), Windows (mingwX64)       |      ✔       |     ✗     |
| Android Native (x64, x86, arm32, arm64)      |      ✔†      |     ✗     |

</div>

† Android Native targets are built only when the Android NDK is available.

There are no Intel Apple targets and no `watchosDeviceArm64` target. Where _Supreme_ does not run, the data modules
still work, and you can pair them with another operation provider, such as the one in
[Signum on the Web with cryptography-kotlin](examples.md#signum-on-the-web-with-cryptography-kotlin).

## Operations

What _Supreme_ does on each platform. [Built-In Algorithms](#built-in-algorithms) breaks it down per algorithm.

<div class="sg-table-fill" markdown>

| Operation                          |          JVM          | Android |       iOS       |
|:-----------------------------------|:---------------------:|:-------:|:---------------:|
| Signature Creation and Verification |           ✔           |    ✔    |        ✔        |
| Post-Quantum Signatures (ML-DSA, [add-on](mldsa.md)) |  ✔        |    ✔    |  ✔ (iOS 26+)    |
| Digest Calculation                 |           ✔           |    ✔    |        ✔        |
| MAC (HMAC)                         |           ✔           |    ✔    |        ✔        |
| KDF (PBKDF2, HKDF, scrypt)         |           ✔           |    ✔    |        ✔        |
| Symmetric Encryption               |           ✔           |    ✔    |        ✔        |
| Asymmetric (RSA) Encryption        |           ✔           |    ✔    |        ✔        |
| Key Agreement (ECDH)               |           ✔           |   ✔‡    |        ✔        |
| HPKE                               |           ✔           |    ✔    |        ✔        |
| Hardware-Backed Key Storage        |           ✗           |    ✔    | P-256, P-384†, ML-DSA |
| Biometric / Authentication-Gated Keys |         ✗           |    ✔    |        ✔        |
| Attestation                        |           ❋           |    ✔    |       ✔*        |
| Private Key Export                 | all keys              | ephemeral and imported keys | ephemeral and imported keys |
| Key Persistence                    |  JKS `KeyStore`       | Android Keystore | Keychain |

</div>

On Android and iOS, hardware-backed keys come from the `PlatformSigningProvider`. They sign, and with the
`keyAgreement` purpose they also do key agreement (see the notes on [iOS](#ios-secure-enclave-keys) and
[Android](#android-key-agreement) below).
Everything else (symmetric and asymmetric encryption, HPKE, digests, MACs and KDFs) works on in-memory keys and data,
not inside secure hardware.
Keys in the Android Keystore and the iOS Keychain stay there: they cannot be exported, and private keys cannot be
imported either. A Java key store holds software keys, and their signers can export them.

### ❋ JVM Attestation
On the JVM, the signer of a `JKSProvider` carries a `SelfAttestation`: the X.509 certificate stored with the key in
the keystore. Out of the box, it means nothing in particular, which leaves it free for whatever your setup needs.
Plug an HSM that supports attestation into the JCA (through PKCS#11, for example), and the certificate can carry its
attestation.
Got a use case for this, or experience with such an HSM? Let us know through the links in the footer!

### ✔* iOS Attestation
Apple offers app attestation (App Attest), but no key attestation. So _Supreme_ builds key attestation on top of
App Attest: the App Attest statement vouches for the freshly created Secure Enclave key and your server's challenge.
This works only for Secure Enclave keys on devices that support App Attest. Everywhere else, the signer's
`attestation` is `null`, and on the simulator it always is. The exception is a key that requires the Secure Enclave
(`REQUIRED`) and asks for attestation: where App Attest is unavailable, the simulator included, creating it throws an
`UnsupportedCryptoException`.
[Attestation](supreme.md#attestation) in the _Supreme_ manual explains how it works and what it guarantees.

### † iOS Secure Enclave Keys
Officially, the Secure Enclave holds P-256 keys and, since iOS 26, ML-DSA-65 and ML-DSA-87 keys for signatures, plus
ML-KEM keys for key encapsulation. For signing, that's the whole list. P-384 is not on it, yet _Supreme_ can create P-384 keys in the Secure Enclave, and they are known to work on
real devices. Use them knowing that Apple does not promise they will keep working.
ML-DSA keys in the Secure Enclave need the [ML-DSA add-on](mldsa.md).

### ‡ Android Key Agreement
!!! bug inline end "Key agreement fails with auth-on-every-use keys"
    Every Android version that supports key agreement has a bug that makes it fail with keys requiring authentication
    on every use. The fix exists, hidden behind a feature flag that is off by default.
    **For keys meant for key agreement, either skip biometric authentication or set a timeout of at least one second.**

Hardware key agreement on Android is spotty. It arrived with SDK&nbsp;31 (Android&nbsp;12), and even then it depends on
the crypto hardware and its _KeyMaster_/_KeyMint_ version. Devices that launched with an older Android release are
exempt from some requirements that newer devices must meet, so a phone that launched with Android&nbsp;10 and was later
updated to Android&nbsp;12 may still lack it.
Where the hardware cannot do it, _Supreme_ fails the key agreement.
**Key agreement with software (ephemeral) keys works regardless.**

## Extensibility

Which areas can your own providers extend in this release? The table mirrors [What Can Be Extended](extensibility.md#what-can-be-extended),
which has the hooks and the details.

!!! info "Not everything is a provider yet"
    The areas marked **no** are closed to custom providers in this release. Future releases will open them up.
    Until then, [Current Limitations](extensibility.md#current-limitations) shows where the boundaries are.

<div class="sg-table-fill" markdown>

| Area                                          | Extensible by a custom provider? |
|:----------------------------------------------|:--------------------------------:|
| Digests, MACs, KDFs                           |               yes                |
| Signature algorithms and formats              |               yes                |
| Keys (formats, derivation, in-memory signers) |               yes                |
| Elliptic curves                               |               yes                |
| _Supreme_'s signing providers                 |               yes                |
| Platform mappings                             |               yes                |
| Signers of your own, on every platform        |               yes                |
| PKIX types                                    |               yes                |
| Key agreement: ECDH                           |               yes                |
| Certificate validation                        |         interfaces only          |
| Symmetric encryption                          |                no                |
| Asymmetric encryption                         |                no                |
| Key agreement: other schemes                  |                no                |
| Key encapsulation (KEMs)                      |                no                |
| HPKE                                          |    own parts, no providers       |
| JOSE (`indispensable-josef`)                  |  JWS signature algorithms, JWKs  |
| COSE (`indispensable-cosef`)                  | signature algorithms, COSE_Keys  |

</div>

## Built-In Algorithms

The table below shows every algorithm _Supreme_ brings, and lists platform-specifics where relevant. Your own providers can add more; see
[Extensibility](extensibility.md#what-can-be-extended).
_Supreme_ hands the work to each platform's native crypto, so in the end the platform decides what a given
configuration can do.

| Primitive                 | Details                                                                                                          | Platform differences                                                    |
|---------------------------|------------------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------|
| ECDSA                     | SHA-1, SHA-256, SHA-384, SHA-512, or no digest at all ([raw ECDSA](supreme.md#raw-ecdsa))                        | Secure Enclave: see [†](#ios-secure-enclave-keys)                       |
| RSA Signatures            | PKCS #1 v1.5 and PSS, with SHA-1, SHA-256, SHA-384 and SHA-512                                                   | PSS parameters of your own (salt length, MGF1 digest) work on the JVM and Android, with in-memory keys only. iOS and the Android Keystore use MGF1 over the signature's digest and a salt as long as the digest |
| ML-DSA                    | ML-DSA-65 and ML-DSA-87, through the [ML-DSA add-on](mldsa.md#platform-support)                                  | iOS 26 or later. Android Keystore: API 37 or later                     |
| Signing a Digest          | ECDSA and RSA signers take input that is already hashed, with the algorithm's own digest. Every verifier takes it, too. ML-DSA always needs the message | Keys in the Android Keystore and the iOS Keychain refuse hashed input. For EC keys there, raw ECDSA signs a digest you computed, Secure Enclave keys included |
| RSA Key Sizes             | 512 (useful for faster tests) up to 4096                                                                         | larger keys may not work on all platforms                               |
| Elliptic Curves           | NIST curves P-256, P-384, P-521                                                                                  | Secure Enclave: P-256, P-384 unofficially, see [†](#ios-secure-enclave-keys). External curves via providers: see [Extensibility](extensibility.md#curves) |
| Digests                   | SHA-1, SHA-256, SHA-384, SHA-512                                                                                 |                                                                         |
| MACs                      | HMAC with SHA-1, SHA-256, SHA-384, SHA-512                                                                       |                                                                         |
| KDFs                      | PBKDF2 (HMAC-SHA1 to HMAC-SHA512), HKDF (SHA-1 to SHA-512), scrypt                                               |                                                                         |
| Symmetric Encryption      | AES-GCM (128/192/256), AES-CBC-HMAC (SHA-1 to SHA-512), ChaCha20-Poly1305, AES key wrap (RFC 3394), AES-CBC unauthenticated; ECB behind a hazardous-materials opt-in |                                    |
| RSA Encryption            | PKCS1, OAEP with SHA-1, SHA-256, SHA-384, SHA-512, and no padding                                                |                                                                         |
| Key Agreement             | ECDH on P-256, P-384, P-521                                                                                      | Android hardware keys: SDK 31+ and device support, see [‡](#android-key-agreement) |
| HPKE (RFC 9180)           | KEMs: DHKEM P-256/HKDF-SHA256, P-384/HKDF-SHA384, P-521/HKDF-SHA512. KDFs: HKDF-SHA256/384/512. AEADs: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305, export-only. Modes: base, auth, PSK, auth-PSK | X25519 and X448 KEMs are declared but unsupported |

Why not more? The built-in set sticks to what the platforms support natively, because we want tight platform
integration: hardware-backed keys, and operations that run inside the secure hardware. Everything else comes from
providers, yours or someone else's. The [examples](examples.md#verify-ed448-jwts-with-bouncy-castle) add Ed448,
brainpoolP512r1, secp256k1 and Keccak-256 with Bouncy Castle, and the [ML-DSA add-on](mldsa.md) is built from providers,
too. Encryption is the exception: it does not plug in yet (see [Current Limitations](extensibility.md#current-limitations)).

### Post-Quantum Signatures

_Signum_ is ready for the post-quantum era: ML-DSA-65 and ML-DSA-87 (FIPS 204) work on all targets, with signing and
verification on the JVM, Android and iOS, and ML-DSA signatures and keys in JWS, JWK and COSE.
They come as an add-on with its own modules and version; [ML-DSA](mldsa.md) has the details.

## Data Structures and Formats

Signum defines semantic data structures and groups them by modules. This helps keep the core focused to the essentials, while providing well-defined extensions points.
The ASN.1 groundwork (integers, times, strings, OIDs, octet and bit
strings, the builder DSL, parsing) comes from awesn1; see [ASN.1 and awesn1](migration.md#asn1-and-awesn1).

| Module                | Data structures and formats                                                                                                                                                                                            |
|-----------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| _Indispensable_       | Public and private keys (RSA and EC), signatures, signature, digest and MAC algorithm identifiers, X.509 certificates, certification requests (PKCS#10), CSR attributes, KDF definitions, Multibase                  |
| _Indispensable PKIX_  | Typed certificate extensions, nine `GeneralName` variants (plus open `OtherName`s), typed X.500 attributes and names, trust anchors and trust stores, interfaces for certificate validation (without a built-in validator) |
| _Indispensable Josef_ | JWS in compact, flattened and general serialization, JWK (EC, RSA, `oct` and AKP) with thumbprints, JWKS, JWT claims, JWE data model and parsing only (no encryption flow)                                         |
| _Indispensable ML-DSA_ | ML-DSA-65 and ML-DSA-87 public and private keys (seed, expanded key or both), signatures and algorithm identifiers (RFC 9881), did:key; with the bridges, AKP JWKs and COSE_Keys (RFC 9964) |
| _Indispensable Cosef_ | `COSE_Sign1`, `COSE_Sign`, `COSE_Mac0`, `COSE_Key` (EC2, RSA, symmetric and AKP) with thumbprints, CWT claims, and the `x5chain`, `x5t` and `x5u` headers                                                        |

Extensions, names and attributes that _Signum_ does not know stay readable and re-encode to exactly the same bytes;
see [Unknown vs. Malformed Values](indispensable-pkix.md#unknown-vs-malformed-values).

Where the edges are:

* Certificates and CSRs are parsed strictly, with a few deliberate exceptions that
  [How Strict Decoding Is](indispensable-pkix.md#how-strict-decoding-is) lists. A parsed certificate is not a validated
  one.
* Algorithms outside the supported set do not map to a `SignatureAlgorithm`, unless a custom provider adds them.
* JOSE and COSE signature algorithms and public key formats come from providers; all other JOSE and COSE algorithm sets, and the JWK and COSE_Key types, are fixed. Keys of new schemes use the generic AKP key type.
* Certificate chain validation is not built in.

### Semantic Types and Representations

What a value means is one thing, how it is encoded another; see [Semantic Data Classes vs. Representations](indispensable.md#semantic-data-classes-vs-representations).
The last column says whether a decoded value remembers the bytes it came from.

| Semantic type                                                                   | Representations                                             | Retains its source? |
|---------------------------------------------------------------------------------|-------------------------------------------------------------|---------------------|
| `PublicKey`, `PrivateKey`                                                       | ASN.1 (SPKI, PKCS#8, PKCS#1, SEC1), DER, PEM; JWK and COSE_Key (public keys only); platform keys | ASN.1, JWK, COSE_Key: yes. Platform types: no |
| `Signature`, `SignatureAlgorithm`, `Digest`, `MessageAuthenticationCode`        | X.509 wire models, DER; JWS and COSE algorithm identifiers; JWS and COSE signature values | ASN.1: yes. JOSE, COSE: signature values only |
| `Certificate`, `CertificationRequest` and their TBS parts                       | X.509 and PKCS#10 wire models, DER, PEM                     | yes                 |
| `CertificateExtension`, `GeneralName`, `AttributeTypeAndValue`, `Name`, `CsrAttribute` | ASN.1 wire models                                    | yes                 |
| JWS and COSE structures                                                         | JOSE and COSE wire models                                   | received bytes in their own wire models |
| `ECCurve`, KDF and symmetric encryption definitions                             | none                                                        | no                  |

## Signum vs. cryptography-kotlin

[cryptography-kotlin](https://whyoleg.github.io/cryptography-kotlin/) can serve as an operation provider wherever
_Supreme_ does not run: [Signum on the Web with cryptography-kotlin](examples.md#signum-on-the-web-with-cryptography-kotlin)
builds one in about 100 lines. So the two are not either-or. The table below compares them.
The cryptography-kotlin column follows its [official documentation](https://whyoleg.github.io/cryptography-kotlin/)
for version 0.6.0.

|                               | Signum                                                                      | cryptography-kotlin                                                          |
|-------------------------------|-----------------------------------------------------------------------------|------------------------------------------------------------------------------|
| Digital Signatures            | ✔ (ECDSA, RSA-PKCS1, RSA-PSS)                                               | ✔ (ECDSA, EdDSA, RSA-PKCS1, RSA-PSS, DSA)                                    |
| Post-Quantum Signatures       | ✔ (ML-DSA-65, ML-DSA-87, through the [ML-DSA add-on](mldsa.md))             | ✗                                                                            |
| Symmetric Encryption          | ✔ (AES-GCM, AES-CBC, AES-CBC-HMAC, AES-ECB, AES key wrap, ChaCha20-Poly1305) | ✔ (AES-GCM, AES-CCM, AES-CBC, AES-CTR, AES-ECB, AES-OFB, AES-CFB, ChaCha20-Poly1305) |
| Asymmetric (RSA) Encryption   | ✔ (RAW, PKCS1, OAEP)                                                        | ✔ (RAW, PKCS1, OAEP)                                                         |
| Digest                        | ✔ (SHA-1, SHA-2)                                                            | ✔ (MD5, SHA-1, SHA-2, SHA-3, RIPEMD160)                                      |
| MAC                           | ✔ (HMAC)                                                                    | ✔ (HMAC, AES-CMAC)                                                           |
| Key Agreement                 | ✔ (ECDH)                                                                    | ✔ (ECDH, XDH, DH)                                                            |
| KDF/PRF/KSF                   | ✔ (PBKDF2, HKDF, scrypt)                                                    | ✔ (PBKDF2, HKDF, scrypt)                                                     |
| HPKE                          | ✔ (P-256, P-384, P-521 KEMs)                                                | ✗                                                                            |
| Hardware-Backed Keys          | ✔ (Android Keystore, Secure Enclave)                                        | ✗                                                                            |
| Attestation                   | ✔                                                                           | ✗                                                                            |
| PKI                           | ✔ (certificates, CSRs, extensions, names, trust anchors)                    | ✗                                                                            |
| ASN.1 and PEM                 | ✔ (Comprehensive, fuzz-tested and hardened: full DER and PEM codec, introspection and builder DSL, through [awesn1](https://a-sit-plus.github.io/awesn1/)) | Limited (DER serialization of `kotlinx.serialization` classes, PEM documents) |
| JOSE                          | ✔ (JWS, JWK, JWT, JWE data model)                                           | JWK key encoding                                                             |
| COSE                          | ✔                                                                           | ✗                                                                            |
| Extensibility                 | Algorithms, data types, encodings, operations and platform mappings, by third parties | Swappable backends; a custom `java.security.Provider` on the JDK   |
| Operation Targets             | JVM, Android, iOS; any target through custom operation providers            | All targets except wasmWasi, through JDK, WebCrypto, Apple and OpenSSL 3 backends |

A ✗ in the cryptography-kotlin column means its official documentation does not list the feature, not that it cannot be done.

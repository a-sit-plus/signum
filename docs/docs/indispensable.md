![Indispensable](assets/indispensable-large.png)


# Indispensable Core Data Structures and Functions for Cryptographic Material

_Indispensable_ is where every other _Signum_ module starts. It knows what keys, signatures and algorithm identifiers
are, for signatures, digests, MACs and key derivation (HKDF, PBKDF2 and scrypt) alike, and it models X.509 certificates
and certification requests down to their extensions, names and attributes. It knows what a value _means_, and keeps
that apart from how the value is encoded.

Encodings are representations, and a type can have as many of them as it needs. ASN.1 (DER and PEM) comes from
[awesn1](migration.md#asn1-and-awesn1). Values decoded from ASN.1 remember where they came from and
re-encode to the same bytes. They have to: a single flipped bit is enough to break a signature.

Signature algorithms, digests, MACs, key formats and platform type mappings are looked up through providers, so the ones
you add yourself are first-class citizens, too ([Extensibility](extensibility.md) shows how). Add EC math (curves,
points, point arithmetic and point compression) and conversions to and from JCA types on the JVM and Android and
`SecKey` on iOS, and you can work with keys, signatures, certificates, CSRs and their encodings on every Kotlin target
_Indispensable_ is built for. It also exposes a Multibase encoder and decoder as an API dependency, including
[Matthew Nelson's smashing Base16, Base32, and Base64 encoders](https://github.com/05nelsonm/encoding).

!!! tip
    The [API docs](dokka/indispensable/index.html) list every type _Indispensable_ has to offer.

## Using it in your Projects

_Indispensable_ is built for [Kotlin Multiplatform](https://kotlinlang.org/docs/multiplatform.html). It targets the
JVM, Android, the Apple platforms (macOS, iOS, tvOS and watchOS), JavaScript and Wasm, Linux, MinGW and Android native.
The [feature matrix](features.md#targets) has the details.

Declare `at.asitplus.signum:indispensable:<indispensableVersion>`, and you are good to go. The [overview](overview.md#using-it-in-your-projects) shows the latest
release of every module.

!!! tip "Extensible by design"
    Third-party libraries can add digests, MACs, KDFs, signature algorithms, key formats, curves and platform type mappings, and _Signum_ treats them much like its own.
    [Extensibility](extensibility.md) explains how, and the [cursory signature scheme](examples.md#bring-your-own-signature-scheme) walks through a complete one.
    Symmetric and asymmetric encryption, HPKE and key agreement schemes other than ECDH do not plug in yet; see [Current Limitations](extensibility.md#current-limitations).

## Semantic Data Classes vs. Representations

_Signum_ keeps what a value means apart from how it is encoded. Four terms carry that idea, and they mean the same on
every page of this manual and in the API docs:

- A **semantic class** is what a value means, independent of its encoding (for example `PublicKey`, `Signature`, `SignatureAlgorithm`, `Digest`, `CertificateExtension`, `GeneralName`).
- A **representation** is an encoded form of a semantic value.
- A **wire model** is a serializable format class, such as an awesn1 model (`X509AlgorithmIdentifier`, `X509CertificateExtension`), `JwsRaw` or `CoseSign1.Raw`.
- A **platform type** is a JCA or `SecKey` object. Platform types are never called representations.

_Indispensable_ and _Indispensable PKIX_ follow this design all the way, with the source-representation machinery
described below. _Indispensable Josef_ and _Indispensable Cosef_ follow it for signature values and public keys: a
`Signature` decoded from a JWS or COSE structure retains its `JwsSignatureValue` or `CoseSignatureValue`, and a
`PublicKey` decoded from a JWK or COSE_Key retains that key. Other values decoded from JOSE or COSE retain no source
representation. There, the JOSE and COSE structures keep the received bytes in their own
wire models (`JwsRaw`, `CoseSign1.Raw`, …) instead, so signatures verify over the received bytes.

Semantic classes such as `PublicKey`, `PrivateKey`, `Signature`, `SignatureAlgorithm`, `Digest`, `MessageAuthenticationCode`,
`Certificate`, `TbsCertificate`, `CertificationRequest`, `CertificateExtension`, `AttributeTypeAndValue`, `GeneralName`
and `CsrAttribute` implement `WithSourceRepresentation`.
See [_Indispensable PKIX_](indispensable-pkix.md) for the typed extensions and names.

| Semantic type | Representations | Retains its source? |
|---|---|---|
| `PublicKey` | awesn1 `SubjectPublicKeyInfo`, TLV, DER, PEM | yes |
| `PublicKey` | `JsonWebKey` (_Indispensable Josef_), `CoseKey` (_Indispensable Cosef_) | yes |
| `PrivateKey` | PKCS#8 (default), PKCS#1 (RSA) and SEC1 (EC) wire models, TLV, DER, PEM | yes |
| `Signature`, `SignatureAlgorithm` | X.509 signature value and algorithm identifier wire models, TLV, DER | yes |
| `Signature` | `JwsSignatureValue` (_Indispensable Josef_), `CoseSignatureValue` (_Indispensable Cosef_) | yes |
| `Digest`, `MessageAuthenticationCode` | X.509 algorithm identifier wire model, TLV, DER | yes |
| `Certificate`, `TbsCertificate`, `CertificationRequest`, `TbsCertificationRequest` | X.509 and PKCS#10 wire models, TLV, DER (PEM for `Certificate` and `CertificationRequest`) | yes |
| `CertificateExtension`, `CsrAttribute`, `GeneralName`, `AttributeTypeAndValue`, `RelativeDistinguishedName`, `Name` | awesn1 wire models, TLV, DER | yes |
| `ECCurve`, `PrimeFieldWeierstrassCurve.Point`, KDF and symmetric encryption definitions | none | no |

ASN.1 is the representation _Signum_ ships with: awesn1 wire models, TLV elements and DER, plus PEM for types whose
wire model has a PEM label ([ASN.1 Engine Addons](#asn1-engine-addons) has the accessors).
Public constructors take semantic values, and semantic classes need no contextual ASN.1 registration.
You can convert explicitly through the concrete type, or let the providers dispatch:

```kotlin
--8<-- "at/asitplus/signum/examples/core/SemanticRepresentationExamples.kt:core-semantic-explicit-vs-provider-conversion"
```

1. The companion of the concrete type converts explicitly.
2. The companion of the semantic interface dispatches through the registered providers and returns an equal value.
3. The awesn1 wire model (here: `SubjectPublicKeyInfo`). `toTlv()` gives you its TLV form, and `toDer()` the DER bytes.

!!! warning "Work with semantic types, not wire models"
    A wire model such as awesn1's `X509Certificate` holds what the bytes say, and nothing more. awesn1 checks that the
    encoding is well-formed, not what it means, and it verifies nothing.

    **Decode received data into the semantic type** (`Certificate.fromAsn1(…)`) and pass that around. Its decoding
    checks the content against the specification, and it is what signing, verification and validation take. Reach for
    a wire model only to read or write the encoding itself.

JWK and COSE_Key are representations of public keys as well, and they retain their source as ASN.1 does
([JSON Web Keys](indispensable-josef.md#json-web-keys), [COSE_Key](indispensable-cosef.md#cose_key)). Conversions to
and from platform types (JCA, `SecKey`) retain nothing and are computed on demand.

A decoded value holds on to its source wire model, and encoding it to the same model type hands that model back. DER
and PEM are serialized from the retained model, so what comes in is what goes out:

```kotlin
--8<-- "at/asitplus/signum/examples/core/SemanticRepresentationExamples.kt:core-semantic-decode-retains-source"
```

1. `receivedDer` holds DER-encoded bytes that came from somewhere else. `sourceFormat` exposes the retained model's type name, or `<no source>` for a constructed value.
2. Encoding to the type the value was decoded from returns the retained source.

Encoding to any other format is computed fresh, never cached, and leaves the retained source alone.
Values you construct in code have no source, and encoding them does not give them one. Copies of a decoded value drop
the source, too.

```kotlin
--8<-- "at/asitplus/signum/examples/core/SemanticRepresentationExamples.kt:core-semantic-construct-no-source"
```

1. A constructed value has no source, hence `sourceFormat` reports `<no source>`.
2. It still has none after encoding: the encoding was computed, not retained.

Equality compares meaning, not bytes, so the retained source stays out of `equals` and `hashCode`.
Two public keys describing the same point are equal, even if one arrived compressed and the other uncompressed:

```kotlin
--8<-- "at/asitplus/signum/examples/core/SemanticRepresentationExamples.kt:core-semantic-equality"
```

1. `compressedDer` is the same point in compressed form. The bytes (and thus the retained sources) differ.
2. Nevertheless, both keys are equal and have the same hash code.

Values _Signum_ does not know, or cannot make sense of, become unknown carriers. They keep the value and the reason,
round-trip unchanged, and never take the enclosing structure down with them.
[Unknown vs. Malformed Values](indispensable-pkix.md#unknown-vs-malformed-values) shows one in action.

Since meaning is not tied to an encoding, a new representation plugs in without changing a single semantic class.
The rules for writing one (fresh instances from decoders, sources out of `equals` and `hashCode`, format tags on wire
models) are in [Extensibility](extensibility.md#representations-and-encoding).

## Structure and Class Overview
The name says it all: this module holds everything you need before you can even entertain the thought of working
with cryptographic data. Every other _Signum_ module builds on it.

### Package Organization

#### Fundamental Cryptographic Data Structures
The data classes live in `at.asitplus.signum.indispensable` and its subpackages (`sign`, `digest`, `mac`, `kdf`,
`agree`, `symmetric`, `asymmetric`). The essentials:

* `PublicKey` is a public key. _Indispensable_ brings RSA (`RsaPublicKey`) and EC (`EcdsaPublicKey`) keys.
* `PrivateKey` is a private key, again RSA (`RsaPrivateKey`) or EC (`EcdsaPrivateKey`). RSA keys always include the public key. EC keys may come with or without a public key and curve.
    * `PrivateKey.WithPublicKey` is the specialization that always includes the public key
    * Private keys encode to PKCS#8 by default
    * RSA keys also encode to PKCS#1 (`.asn1.pkcs1`)
    * EC keys also encode to SEC1 (`.asn1.sec1`)
* `Digest` identifies a digest; `WellKnownDigest` holds the built-in ones
* `ECCurve` describes the domain parameters shared by named elliptic curves. The NIST curves P-256, P-384 and P-521 are built in (`ECCurve.SECP_256_R_1` and its siblings); an external curve is a type of its own ([Curves](extensibility.md#curves)).
* `PrimeFieldWeierstrassCurve.Point` is a point on a Weierstrass curve over a prime field, in homogeneous coordinates. _Signum_'s ECDSA keys and EC arithmetic use it.
* `Signature` is a signature, together with what it takes to interpret its bytes
* `SignatureAlgorithm` identifies a signature algorithm
    * Its `asn1` representation and `SignatureAlgorithm.fromAsn1` convert to and from X.509 algorithm identifiers
* `Attestation` carries attestation statements
    * `AndroidKeystoreAttestation` holds the certificate chain, leaf first: from the attested key up to Google's root certificate
    * `IosHomebrewAttestation` holds the key attestation _Supreme_ builds on top of App Attest, since iOS has none of its own (see [Attestation](supreme.md#attestation))
    * `SelfAttestation` is used on the JVM. It carries no particular meaning, but an HSM that supports attestation could fill it.
* `KeyAgreementPrivateValue` and `KeyAgreementPublicValue` are exactly what their names say. ECDH is the only key agreement scheme, so each has a single subinterface, `ECDH`, implemented by `EcdsaPrivateKey.WithPublicKey` and `EcdsaPublicKey`, respectively.
* `MessageAuthenticationCode` is the interface for message authentication codes
    * `HMAC` defines HMAC for every supported `Digest`. The computation itself comes from an operation provider such as [_Supreme_](supreme.md).
* `KDF` is the interface for key derivation functions
    * `HKDF`, `PBKDF2` and `SCrypt` hold the configuration of their key derivation functions. Again, an operation provider such as [_Supreme_](supreme.md) does the deriving.
* `SymmetricEncryptionAlgorithm` describes symmetric encryption algorithms: AES-CBC, a flexible AES-CBC-HMAC, AES-GCM, ChaCha20-Poly1305 and AES key wrap (RFC 3394). [_Supreme_](supreme.md) does the encrypting and decrypting.
    * `BlockCipher` denotes a block cipher, `StreamCipher` a stream cipher
    * `AuthCapability` and `NonceTrait` describe whether an algorithm is authenticated and whether it needs a nonce
    * `EncryptThenMAC` describes an authenticated encryption algorithm based on a non-authenticated one and a dedicated `MessageAuthenticationCode`
* `SymmetricKey` holds key material for a `SymmetricEncryptionAlgorithm`
* `SealedBox` stores the output of a symmetric cipher and provides accessors for its components: the encrypted data and, depending on the algorithm, nonce and authentication tag
* `AsymmetricEncryptionAlgorithm` describes asymmetric encryption algorithms (RSA with the supported paddings)

#### Keys

Public keys parse from PEM or DER and encode back to either:

```kotlin
--8<-- "at/asitplus/signum/examples/core/KeyExamples.kt:core-pubkey-pem-der"
```

1. PEM in, DER out: `fromAsn1` takes the PEM string as it is.
2. The DER bytes parse to an equal key.

Private keys encode to PKCS#8 by default, and EC keys speak SEC1, too. An encoded private key is the secret itself,
so encoding one requires the `SecretExposure` opt-in, as does reading its raw components:

```kotlin
--8<-- "at/asitplus/signum/examples/core/KeyExamples.kt:core-privkey-pkcs8-sec1"
```

1. The PKCS#8 PEM parses to an `EcdsaPrivateKey`.
2. A SEC1 PEM parses to the same key.
3. EC keys also encode to SEC1 through `.asn1.sec1`. Decoding needs no opt-in, encoding does.

Got nothing but the private scalar? _Indispensable_ derives the public key for you:

```kotlin
--8<-- "at/asitplus/signum/examples/core/KeyExamples.kt:core-pubkey-derive"
```

1. The private scalar of an EC private key. Reading it requires the `SecretExposure` opt-in.
2. Constructing `EcdsaPrivateKey.WithPublicKey` from the scalar and the curve computes the public key.

!!! warning "Deriving the public key is not constant-time"
    _Indispensable_ computes the public point in pure Kotlin, with a double-and-add whose running time depends on the
    private scalar: roughly its number of set bits and its bit length. That happens whenever an EC private key is
    built, decoding PKCS#8 or SEC1 included: without a public key, the point is derived, and with one, it is derived
    to check that the two match. Someone who can time that precisely learns a little about the key, not the key.

    So derive in a place where nobody can measure it. Signing and key agreement with _Supreme_ run on the platform
    and are not affected.

#### Signatures and Algorithm Identifiers

An ECDSA signature consists of `r` and `s`. X.509 and the JCA wrap them in DER, while JOSE and COSE concatenate them
into a fixed-width `r‖s`. Same signature, two outfits.

```kotlin
--8<-- "at/asitplus/signum/examples/core/SignatureExamples.kt:core-signature-types"
```

1. An `EcdsaSignature` that does not know its curve yet.
2. Adding the curve makes it a definite signature, which also provides the fixed-width `p1363Bytes`.
3. An RSA signature is nothing but its raw bytes. Both kinds are `Signature`s.

!!! tip "One ECDSA signature, as raw `r‖s` and as DER"
    A full example that converts between the two can be found at
    [Signature format interop](examples.md#signature-format-interop).

Signature algorithms convert to and from their X.509 algorithm identifiers:

```kotlin
--8<-- "at/asitplus/signum/examples/core/SignatureExamples.kt:core-algid-x509"
```

1. `toRepresentation()` returns the awesn1 `X509AlgorithmIdentifier` wire model.
2. The DER encoding parses back to the algorithm.

#### PKI-Related Data Structures
The `pki` package holds the PKI data classes:

* `Certificate` is a signed certificate, with its contents in `TbsCertificate`
* `CertificationRequest` is a CSR, and `CsrAttribute` one of its attributes

Typed extensions, names, trust anchors and validation interfaces are the business of [_Indispensable PKIX_](indispensable-pkix.md).

Certificates and CSRs are plain data classes, and a parsed one has the fields you would expect:

```kotlin
--8<-- "at/asitplus/signum/examples/core/CertificateExamples.kt:core-cert-parse"
```

1. Certificates parse from PEM, DER, TLV and the awesn1 wire model.

Checking a certificate's signature takes one call:

```kotlin
--8<-- "at/asitplus/signum/examples/core/CertificateExamples.kt:core-cert-signature-check"
```

1. _Indispensable_ itself ships no signature verification operations. Installing [_Supreme_](supreme.md) registers them.
2. `Certificate.verifier()` picks the verifier for the certificate's signature algorithm and binds it to the certificate's own public key. That works because this certificate is self-signed. For an issued certificate, you need the issuer's key.
3. This verifies one signature. It is **not** chain validation.

!!! warning "A valid signature is not a trusted certificate"
    Verifying a certificate's signature tells you nothing about validity periods, trust anchors, revocation or constraints.
    For those, look at the validation interfaces of [_Indispensable PKIX_](indispensable-pkix.md#validation-interfaces).

CSRs work the same way:

```kotlin
--8<-- "at/asitplus/signum/examples/core/CertificateExamples.kt:core-csr-parse"
```

1. CSRs parse from PEM, DER, TLV and the awesn1 wire model.

#### EC Math

Points on the built-in curves come with arithmetic, normalization and conversion from raw coordinates:

```kotlin
--8<-- "at/asitplus/signum/examples/core/EcMathExamples.kt:core-ecpoint"
```

1. Every curve knows its generator.
2. Points add up, and `normalize()` converts the result to affine coordinates.
3. Scalar multiplication, with the scalar on the left, as in the literature. `g * 2` does not compile, on purpose.
4. Rebuilds a point from its uncompressed coordinates.

## Failures

_Signum_ throws on failure and returns plain values on success. There is no result wrapper to unpack. Where you expect
a failure and want to handle it as a value, wrap the call in KmmResult's `catching { }` or `catchingUnwrapped { }`.
Both rethrow cancellation and fatal errors, which the standard library's `runCatching` swallows
([No More KmmResult](migration.md#no-more-kmmresult) in the migration guide explains why).

What you can expect, by operation:

* **Decoding ASN.1** (`fromAsn1`, DER, TLV and PEM) throws a `SerializationException` or awesn1's `Asn1Exception` for
  input that is malformed or does not fit the type. Which of the two you get depends on where decoding stops, so
  handle both. Input that is well-formed but names something no installed provider supports, such as an unknown curve,
  depends on what you decode. A specific type (`EcdsaPublicKey.fromAsn1`) throws `UnsupportedCryptoException`. A
  general type (`PublicKey.fromAsn1`) returns its `Unknown` variant, which keeps the encoded bytes.
  `PrivateKey.fromAsn1` replaces every failure with one of its own, so that no key material leaks into an error
  message: the same exception type for the two above, an `IllegalArgumentException` for anything else. A PKCS#8 key on
  an unknown curve decodes to the `Unknown` variant like any general type, but a SEC1 key (PEM label
  `EC PRIVATE KEY`) on one throws. PEM decoding also throws an `IllegalArgumentException` for several PEM blocks or an
  unexpected label.
* **Decoding JOSE and COSE** throws a `SerializationException`, or `UnsupportedCryptoException` for an algorithm or
  key type that no provider supports.
* **Nested values** that a provider recognises but cannot decode do not fail the enclosing structure. A certificate
  extension, a name or an attribute like that decodes to its `Unknown` variant, which keeps the encoded bytes.
* **Using an unknown value** in an operation, such as verifying with an unknown key, throws
  `UnsupportedCryptoException` with every provider's failure.
* **Certificate chains** in JOSE `x5c`, attestations and COSE `x5chain` are kept as DER bytes. A malformed
  certificate throws when you parse the chain with `CertificateChain(…)`, not while decoding the message.
* **Verification** throws `InvalidSignature` for a signature that does not match, including a signature value that
  cannot be parsed. A missing verifier throws `UnsupportedCryptoException`.
* **Provider lookups** that no provider answers throw `UnsupportedCryptoException`, with every provider's failure
  attached as a suppressed exception.

!!! warning "Diagnostics are not log-safe"
    Exception messages and `toString()` are written for developers, not for logs. They may echo received text
    unescaped, including control characters from certificate names. Only `Name.toString()` escapes, as RFC 4514
    requires.

    We keep secrets out of them on a best-effort basis: private keys, symmetric keys and secret JWK and COSE_Key
    members render redacted. That is not a guarantee. Sanitize what you log.

## Decoding Untrusted Input

_Signum_ decodes what you hand it. Decoding checks structure, not trust: it verifies no signature, validates no chain
and applies no policy. Its cost grows linearly with the input, so **capping the size of untrusted input is your job**,
and it is the most effective protection you have.

* **ASN.1** limits come from awesn1: `maxInputLength` caps the input, `maxNestingDepth` the nesting. The defaults are
  generous (the input cap is the platform's array limit), so select tighter ones with `Signum.setDer` at startup, as
  [DER Templates](extensibility.md#der-templates) describes. The [awesn1 manual](https://a-sit-plus.github.io/awesn1/)
  explains the limits.
* **Dense DER costs memory.** A decoded structure takes many times its wire size on the heap, because every element
  becomes an object. A cap in front of each decoding call helps more than the global limit: a public key or a
  signature needs a few kilobytes, a certificate rarely more than tens of kilobytes. 50 KB before decoding a public
  key is plenty.
* **JSON** has no size limit beyond what you apply, only kotlinx.serialization's nesting limit.
* **CBOR** decoded through `coseCompliantSerializer` is scanned before it is decoded: a declared length that exceeds
  the input and nesting deeper than 256 levels fail early. Cap the input size all the same.

!!! warning "A decoded key establishes no trust"
    A key decoded from received bytes (SPKI, JWK, COSE_Key, did:key, a certificate in `x5c`) is only as trustworthy as
    whatever binds it to an identity. _Signum_ rejects keys that are structurally broken, such as RSA keys with an even
    modulus or exponent, but a well-formed key from an attacker is still the attacker's key. Validate the binding, for
    example the certificate chain, before you rely on it.

    A JWK with an `x5c` converts to a public key only if its leaf certificate holds that key (RFC 7517 Section 4.7),
    so validating the chain covers the key you get.

##  Conversion from/to Platform Types

There is a world outside _Signum_, and it speaks JCA and Security framework. These conversions let you talk to it:

=== "JVM/Android"

    Keys, signatures and certificates convert to and from their JCA counterparts:

    ```kotlin
    --8<-- "at/asitplus/signum/examples/core/JcaConversionExamples.kt:core-jca-pubkey"
    ```

    1. `PublicKey.toJcaPublicKey()` returns the JCA counterpart of the public key.
    2. `java.security.PublicKey.toPublicKey()` turns a JCA key into a _Signum_ `PublicKey`.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/core/JcaConversionExamples.kt:core-jca-privkey"
    ```

    1. `PrivateKey.toJcaPrivateKey()` returns the JCA counterpart of the private key.
    2. `java.security.PrivateKey.toPrivateKey()` turns a JCA key into a _Signum_ `PrivateKey.WithPublicKey`.

    Algorithms know how to configure the JCA, and signatures convert to and from the JCA's own encoding:

    ```kotlin
    --8<-- "at/asitplus/signum/examples/core/JcaConversionExamples.kt:core-jca-signature"
    ```

    1. `parseJCASignature()` parses a JCA-encoded signature using its signature algorithm.
    2. `getJCASignatureInstance()` returns a JCA `Signature` instance, already configured for this algorithm.
    3. `Signature.jcaSignatureBytes` encodes a signature the way the JCA expects it.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/core/JcaConversionExamples.kt:core-jca-certificate"
    ```

    1. `Certificate.toJcaCertificate()` converts the certificate to a JCA `X509Certificate`. It suspends because the underlying certificate factory is shared; `toJcaCertificateBlocking()` is the blocking variant.
    2. `java.security.cert.Certificate.toKmpCertificate()` converts a JCA certificate back to a _Signum_ `Certificate`.

    A few more helpers round it off:

    * `SignatureAlgorithm.getJCASignatureInstancePreHashed()` (and its `SpecializedSignatureAlgorithm` counterpart) returns a configured JCA instance for pre-hashed data
    * `Digest.getJCAMessageDigestInstance()` returns a JCA `MessageDigest` for a digest
    * `ECCurve.jcaName` is the curve's JCA name, and `ECCurve.byJcaName()` finds the curve for a JCA name
    * `EcdsaPublicKey.toJcaPublicKey()`, `RsaPublicKey.toJcaPublicKey()` and their private key counterparts return the more specific JCA types

=== "iOS"

    Keys convert between _Signum_ and the Security framework. `toSecKey()` hands you an owned handle to the native key,
    and `toPrivateKey()` and `toPublicKey()` bring native keys back:

    ```kotlin
    --8<-- "at/asitplus/signum/examples/core/IosConversionExamples.kt:core-ios-seckey"
    ```

    1. `toSecKey()` returns an owned handle, a wrapper that releases the native key for you. `.value` is the `SecKeyRef`
       to pass to the Security framework. `PublicKey` has the same function.
    2. The way back starts from a `SecKeyRef?`. Private keys return as `PrivateKey.WithPublicKey`.

    Signature algorithms know their native identifiers, and signatures convert between _Signum_ and the encoding the
    Security framework produces and expects:

    ```kotlin
    --8<-- "at/asitplus/signum/examples/core/IosConversionExamples.kt:core-ios-signature"
    ```

    1. The Security framework's algorithm constant. `secKeyAlgorithmPreHashed` is its counterpart for pre-hashed data.
    2. Parses a signature the Security framework produced into a _Signum_ `Signature`.
    3. Encodes a _Signum_ `Signature` the way the Security framework expects it. This replaces the deprecated `Signature.iosEncoded`.


## ASN.1 Engine Addons

`PublicKey`, `PrivateKey`, `Certificate`, `CertificationRequest` and friends have an `asn1` extension, and their
companions a `fromAsn1` extension. That is where _Signum_'s semantic classes meet ASN.1, built on the
[source representations](#semantic-data-classes-vs-representations) described above.
ASN.1 is the representation _Signum_ ships with, not the only one it can have ([Extensibility](extensibility.md#representations-and-encoding)).
The ASN.1 engine underneath is [awesn1](https://a-sit-plus.github.io/awesn1/). [ASN.1 and awesn1](migration.md#asn1-and-awesn1)
in the migration guide explains how the two relate.

### Generic Patterns

The `.asn1` accessor provides `toRepresentation()` (the awesn1 wire model), `toTlv()`, `toDer()` and `toDer(sink)`.
The matching `fromAsn1(...)` overloads accept the awesn1 wire model, a TLV element, DER bytes, a `Source` and a hex-encoded DER string (`fromAsn1.fromHexString(...)`).
All of them use the one and only `Signum.Der`.
The wire model from `toRepresentation()` is serializable with kotlinx.serialization. The semantic types themselves are
not `@Serializable` to DER, and that is on purpose: meaning first, bytes second.

`.asn1.toPem()` and `fromAsn1(pem)` exist only for types whose ASN.1 wire model has a PEM label: public keys, private
keys, certificates and CSRs. Signatures, digests, algorithm identifiers and names have no PEM form, so they stop at wire
model, TLV and DER. `fromAsn1.list(pem)` parses several PEM blocks in one go.
[Where Signum Meets awesn1](migration.md#where-signum-meets-awesn1) shows both sides: a public key that round-trips
through PEM, and a signature algorithm identifier that does not.

#### Low-Level Addons

For [Kotlin MP BigNum](https://github.com/ionspin/kotlin-multiplatform-bignum), _Indispensable_ adds a few low-level helpers:

* `Asn1Primitive.decodeToBigInteger()` decodes a `BigInteger` and throws on error
* `Asn1Primitive.decodeToBigIntegerOrNull()` does the same, but returns `null` on error
* `BigInteger.decodeFromAsn1ContentBytes()` decodes a `BigInteger` from the content bytes of an ASN.1 primitive
* `encodeToAsn1Primitive()` encodes a `BigInteger` as an ASN.1 primitive
* `encodeToAsn1ContentBytes()` produces the content bytes of an `Asn1Primitive` for a `BigInteger`
* `Asn1Integer.toBigInteger()` and `BigInteger.toAsn1Integer()` convert between awesn1's `Asn1Integer` and `BigInteger`
* `Asn1Integer.toBigInteger(maxOctets)` rejects a magnitude longer than `maxOctets` before it converts: use it for
  received integers whose length is up to the sender, since the conversion costs more than linear time


### Object Identifiers

_Indispensable_ exposes awesn1's OID add-on as an API dependency, so `KnownOIDs` constants such as
`KnownOIDs.ecdsaWithSHA256` are at hand without declaring another dependency. Where they come from and how to
describe them is awesn1's story: see [Working with known OIDs](https://a-sit-plus.github.io/awesn1/addons/#working-with-known-oids).

Thousands of OID constants add weight to klibs and Xcode frameworks. If size matters, leave the OID add-on out of your
framework export.

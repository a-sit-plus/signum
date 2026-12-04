![Indispensable](assets/core-dark-large.png#only-light)
![Indispensable](assets/core-light-large.png#only-dark)

[![Maven Central](https://img.shields.io/maven-central/v/at.asitplus.signum/indispensable?label=maven-central)](https://mvnrepository.com/artifact/at.asitplus.signum.indispensable/)

# Indispensable Core Data Structures and Functions for Cryptographic Material

This [Kotlin Multiplatform](https://kotlinlang.org/docs/multiplatform.html) library provides platform-independent data
types and functionality related to crypto and PKI applications:

* **Extensible by design** &rarr; signature schemes, digests, MACs, KDFs, curves, key formats, encodings and platform type mappings
  are looked up through providers, so your own plug in just like the built-ins &rarr; see [Extensibility](extensibility.md)
* **Semantic data types** &rarr; what a value _means_, independent of how it is encoded:
    * Public and private keys (RSA, EC, and your own)
    * Signatures, and algorithm identifiers for signatures, digests, MACs and KDFs (including HKDF, PBKDF2 and scrypt)
    * Certificates and certification requests, with their extensions, names and attributes
      (typed PKIX extensions and names come with [_Indispensable PKIX_](indispensable-pkix.md))
* **Arbitrary encodings** &rarr; every semantic type can have any number of representations. ASN.1 (DER and PEM) is
  provided through [awesn1](indispensable-asn1.md), and decoded values retain their source and round-trip byte-exact
* **EC math** &rarr; curve and point classes, point arithmetic and point compression
* **Platform interop** &rarr; conversions to and from JCA types on the JVM and Android, and `SecKey` on iOS
* Exposes Multibase Encoder/Decoder as an API dependency
  including [Matthew Nelson's smashing Base16, Base32, and Base64 encoders](https://github.com/05nelsonm/encoding)

In effect, you can work with keys, signatures, certificates, certification requests and their encodings on all KMP targets except `watchosDeviceArm64`!

!!! tip
    **Do check out the full API docs [here](dokka/indispensable/index.html)**!

## Using it in your Projects

This library was built for [Kotlin Multiplatform](https://kotlinlang.org/docs/multiplatform.html). Currently, it targets
the JVM, Android, the Apple platforms (macOS, iOS, tvOS and watchOS), JavaScript and Wasm, Linux, MinGW and Android native.

Simply declare the desired dependency to get going: `implementation("at.asitplus.signum:indispensable:4.0.0")`.

!!! tip "Extensible by design"
    Signum is open for extension: third-party libraries can add digests, MACs, KDFs, signature algorithms, key formats, curves and platform type mappings that integrate with the rest of Signum just like the built-ins do.
    See [Extensibility](extensibility.md) for how this works, and the [cursory signature scheme](examples.md#bring-your-own-signature-scheme) for a complete walkthrough.
    Symmetric and asymmetric encryption, HPKE, and key-agreement schemes other than ECDH cannot yet be extended by custom providers; see [current limitations](extensibility.md#current-limitations).

## Semantic Data Classes vs. Representations

Signum separates what a value means from how it is encoded. These four terms are used the same way on every page of this manual and in the API docs:

- A **semantic class** is what a value means, independent of its encoding (for example `PublicKey`, `Signature`, `SignatureAlgorithm`, `Digest`, `CertificateExtension`, `GeneralName`).
- A **representation** is an encoded form of a semantic value.
- A **wire model** is a serializable format class, such as an awesn1 model (`X509AlgorithmIdentifier`, `X509CertificateExtension`), `JwsRaw` or `CoseSign1.Raw`.
- A **platform type** is a JCA or `SecKey` object. Platform types are never called representations.

In this release, _Indispensable_ and _Indispensable PKIX_ follow this design, with the shared source-representation machinery described below. _Indispensable Josef_ and _Indispensable Cosef_ follow it for signature values only: a `Signature` decoded from a JWS or COSE structure retains its `JwsSignatureValue` or `CoseSignatureValue`. Any other value decoded from a JOSE or COSE structure retains no source representation; the JOSE and COSE structures keep the received bytes in their own wire models instead.

Semantic classes such as `PublicKey`, `PrivateKey`, `Signature`, `SignatureAlgorithm`, `Digest`, `MessageAuthenticationCode`,
`Certificate`, `TbsCertificate`, `CertificationRequest`, `CertificateExtension`, `AttributeTypeAndValue`, `GeneralName`
and `CsrAttribute` implement `WithSourceRepresentation`.
See [_Indispensable PKIX_](indispensable-pkix.md) for the typed extensions and names.

| Semantic type | Representations | Retains its source? |
|---|---|---|
| `PublicKey` | awesn1 `SubjectPublicKeyInfo`, TLV, DER, PEM | yes |
| `PrivateKey` | PKCS#8 (default), PKCS#1 (RSA) and SEC1 (EC) wire models, TLV, DER, PEM | yes |
| `Signature`, `SignatureAlgorithm` | X.509 signature value and algorithm identifier wire models, TLV, DER | yes |
| `Signature` | `JwsSignatureValue` (_Indispensable Josef_), `CoseSignatureValue` (_Indispensable Cosef_) | yes |
| `Digest`, `MessageAuthenticationCode` | X.509 algorithm identifier wire model, TLV, DER | yes |
| `Certificate`, `TbsCertificate`, `CertificationRequest`, `TbsCertificationRequest` | X.509 and PKCS#10 wire models, TLV, DER (PEM for `Certificate` and `CertificationRequest`) | yes |
| `CertificateExtension`, `CsrAttribute`, `GeneralName`, `AttributeTypeAndValue`, `RelativeDistinguishedName`, `Name` | awesn1 wire models, TLV, DER | yes |
| `ECCurve`, `ECPoint`, KDF and symmetric encryption definitions | none | no |

ASN.1 is the representation Signum ships with: awesn1 wire models, TLV elements and DER, plus PEM for types whose wire model has a PEM label. `toPem()` and `fromAsn1(pem)` exist only for those types.
Public constructors take semantic values. Semantic classes require no contextual ASN.1 registration.

The ASN.1 wrappers expose `.asn1.toRepresentation()`,
`.asn1.toTlv()`, `.asn1.toDer()`, and companion `fromAsn1(...)` overloads for models, TLVs, DER, and streams.
Signum's ASN.1 and PEM helpers use `Signum.Der`.
You can convert explicitly through the concrete type, or let the providers dispatch:

```kotlin
--8<-- "at/asitplus/signum/examples/core/SemanticRepresentationExamples.kt:core-semantic-explicit-vs-provider-conversion"
```

1. The companion of the concrete type converts explicitly.
2. The companion of the semantic interface dispatches through the registered providers and returns an equal value.
3. The awesn1 wire model (here: `SubjectPublicKeyInfo`). `toTlv()` gives you its TLV form, and `toDer()` the DER bytes.

Conversions to and from JWK, COSE_Key and platform types (JCA, `SecKey`) exist as well, but they retain no source and are computed on demand.

A decoded value retains its source wire model, and encoding it to the same model type returns that model. DER and PEM are serialized from the retained model.

```kotlin
--8<-- "at/asitplus/signum/examples/core/SemanticRepresentationExamples.kt:core-semantic-decode-retains-source"
```

1. `receivedDer` holds DER-encoded bytes that came from somewhere else. `sourceFormat` exposes the retained model's type name, or `<no source>` for a constructed value.
2. Encoding to the type the value was decoded from returns the retained source.

Encoding to another format is computed fresh, never cached, and leaves the retained source unchanged.
Programmatically constructed values have empty storage, even after encoding. Copies of a decoded value drop its source.

```kotlin
--8<-- "at/asitplus/signum/examples/core/SemanticRepresentationExamples.kt:core-semantic-construct-no-source"
```

1. A constructed value has no source, hence `sourceFormat` reports `<no source>`.
2. It still has none after encoding: the encoding was computed, not retained.

Equality compares meaning, not retained bytes. Keep storage out of semantic `equals` and `hashCode`.
Two public keys describing the same point are equal, even if one was received in compressed and the other in uncompressed form:

```kotlin
--8<-- "at/asitplus/signum/examples/core/SemanticRepresentationExamples.kt:core-semantic-equality"
```

1. `compressedDer` is the same point in compressed form. The bytes (and thus the retained sources) differ.
2. Nevertheless, both keys are equal and have the same hash code.

Unknown or malformed values become unknown carriers. They keep the value and the reason, round-trip, and do not hide the enclosing structure.
See [Unknown vs. Malformed Values](indispensable-pkix.md#unknown-vs-malformed-values) for an example.

_Indispensable Josef_ and _Indispensable Cosef_ keep received bytes in their own wire models (`JwsRaw`, `CoseSign1.Raw`, …),
so signatures verify over exactly what was received.

Because meaning is not tied to an encoding, a new representation plugs in without changing any semantic class.
The rules for authors (fresh instances from decoders, sources out of `equals` and `hashCode`, format tags on wire models) live in
[Extensibility](extensibility.md#representations-and-encoding).

## Structure and Class Overview
As the name _Indispensable_ implies, this is the base module for all KMP crypto operations.
It includes types, abstractions, and functionality considered absolutely essential to even entertain the thought
of working with and on cryptographic data.

### Package Organization

#### Fundamental Cryptographic Data Structures
The main package housing all data classes is `at.asitplus.signum.indispensable`.
It contains essentials such as:

* `PublicKey` representing a public key. Currently, we support RSA (`RsaPublicKey`) and EC (`EcdsaPublicKey`) public keys.
* `PrivateKey` representing a private key. Currently, we support RSA (`RsaPrivateKey`) and EC (`EcdsaPrivateKey`) private keys. RSA keys always include the public key, EC keys may or may not contain a public key and/or curve.
    * Has an additional specialization `PrivateKey.WithPublicKey` that always includes a public key
    * Encodes to PKCS#8 by default
    * RSA keys also support PKCS#1 encoding (`.asn1.pkcs1`)
    * EC keys also support SEC1 encoding (`.asn1.sec1`)
* `Digest` containing an enumeration of supported digests
* `ECCurve` describes the domain parameters shared by named elliptic curves. `ECCurve.entries` contains the built-in NIST curves (P-256, P-384, P-521) plus those contributed by providers.
* `ECPoint` associates a point representation with its curve. `ShortWeierstrassCurve.Point` models the homogeneous points used by Signum's ECDSA keys and EC arithmetic.
* `Signature` representing a cryptographic signature including descriptive information regarding the algorithms and signature data
* `SignatureAlgorithm` containing an enumeration of supported signature algorithms
    * `X509SignatureAlgorithm` enumeration of supported X.509 signature algorithms (maps to and from `SignatureAlgorithm`)
* `Attestation` representing a container to convey attestation statements
    * `AndroidKeystoreAttestation` contains the certificate chain from Google's root certificate down to the attested key
    * `IosHomebrewAttestation` contains the iOS attestation format introduced in Supreme 0.2.0 (see the [Attestation](supreme.md#attestation) section of the _Supreme_ manual for details).
    * `SelfAttestation` is used on the JVM. It has no specific semantics, but could be used, if an attestation-supporting HSM is used on the JVM.
* `KeyAgreementPrivateValue` denotes what the name implies. Currently, only ECDH is implemented, hence, there is a single subinterface `KeyAgreementPrivateValue.ECDH`,
which is implemented by `EcdsaPrivateKey`
* `KeyAgreementPublicValue` denotes what the name implies. Currently, only ECDH is implemented, hence, there is a single subinterface `KeyAgreementPublicValue.ECDH`,
which is implemented by `EcdsaPublicKey`
* `MessageAuthenticationCode` defines the interface for message authentication codes
    * `HMAC` defines HMAC for all supported `Digest` algorithms. The [Supreme](supreme.md) KMP crypto provider implements the actual HMAC functionality.
* `KDF` defines the interface for key derivation functions
    * `HKDF` defines the configuration of an HKDF key derivation function. The [Supreme](supreme.md) KMP crypto provider implements the actual derivation functionality.
    * `PBKDF2` defines the configuration of an PBKDF2 key derivation function. The [Supreme](supreme.md) KMP crypto provider implements the actual derivation functionality.
    * `SCrypt` defines the configuration of an scrypt key derivation function. The [Supreme](supreme.md) KMP crypto provider implements the actual derivation functionality.
* `SymmetricEncryptionAlgorithm` represents symmetric encryption algorithms. _Indispensable_ currently ships with definitions for AES-CBC, a flexible AES-CBC-HMAC, AES-GCM and ChaCha20-Poly1305, while the [Supreme](supreme.md) KMP crypto provider implements the actual functionality.
    * `BlockCipher` denotes a block cipher, `StreamCipher` a stream cipher
    * `AuthCapability` and `NonceTrait` describe whether an algorithm is authenticated and whether it needs a nonce
    * `EncryptThenMAC` describes an authenticated encryption algorithm based on a non-authenticated one and a dedicated `MessageAuthenticationCode`
* `SymmetricKey` holds key material for a `SymmetricEncryptionAlgorithm`
* `SealedBox` stores the output of a symmetric cipher. `Ciphertext` provides accessors for its components, such as the encrypted data and, depending on the algorithm, nonce, authentication tag and AAD
* `AsymmetricEncryptionAlgorithm` describes asymmetric encryption algorithms (RSA with the supported paddings)

#### Keys

Public keys parse from PEM or DER, and encode back to either:

```kotlin
--8<-- "at/asitplus/signum/examples/core/KeyExamples.kt:core-pubkey-pem-der"
```

1. PEM in: `fromAsn1` takes the PEM string as it is. DER out.
2. The DER bytes parse to an equal key.

Private keys encode to PKCS#8 by default, while EC keys also support SEC1:

```kotlin
--8<-- "at/asitplus/signum/examples/core/KeyExamples.kt:core-privkey-pkcs8-sec1"
```

1. The PKCS#8 PEM parses to an `EcdsaPrivateKey`.
2. A SEC1 PEM parses to the same key.
3. EC keys also encode to SEC1 through `.asn1.sec1`.

If you only have the private scalar, the public key is derived for you:

```kotlin
--8<-- "at/asitplus/signum/examples/core/KeyExamples.kt:core-pubkey-derive"
```

1. The private scalar of an EC private key.
2. Constructing `EcdsaPrivateKey.WithPublicKey` from the scalar and the curve computes the public key.

#### Signatures and Algorithm Identifiers

An ECDSA signature consists of `r` and `s`. It can come as an X.509/JCA DER signature or as fixed-width raw `r‖s`, as used by JOSE and COSE.
The [signature format interop example](examples.md#signature-format-interop) shows how to convert between the two.

```kotlin
--8<-- "at/asitplus/signum/examples/core/SignatureExamples.kt:core-signature-types"
```

1. An `EcdsaSignature` that does not know its curve yet.
2. Adding the curve makes it a definite signature, which also provides the fixed-width `p1363Bytes`.
3. RSA signatures are just their raw bytes. Both kinds are `Signature`s.

Signature algorithms convert to and from their X.509 algorithm identifiers:

```kotlin
--8<-- "at/asitplus/signum/examples/core/SignatureExamples.kt:core-algid-x509"
```

1. `toRepresentation()` returns the awesn1 `X509AlgorithmIdentifier` wire model.
2. The DER encoding parses back to the algorithm.

#### PKI-Related Data Structures
The `pki` package contains data classes relevant in the PKI context:

* `Certificate` contains a signed certificate and its `TbsCertificate` contents
* `CertificationRequest` contains a CSR abstraction, and `CsrAttribute` its attributes

Typed extensions, names, trust anchors and validation interfaces are documented in [_Indispensable PKIX_](indispensable-pkix.md).

Certificates and CSRs are plain data classes. Parsing exposes the fields you would expect:

```kotlin
--8<-- "at/asitplus/signum/examples/core/CertificateExamples.kt:core-cert-parse"
```

1. Certificates parse from PEM, DER, TLV and the awesn1 wire model.

Checking a certificate's own signature is a single operation:

```kotlin
--8<-- "at/asitplus/signum/examples/core/CertificateExamples.kt:core-cert-signature-check"
```

1. _Indispensable_ itself ships no signature verification operations. Installing [_Supreme_](supreme.md) registers them.
2. `Certificate.verifier()` selects the verifier for the certificate's signature algorithm, bound to the certificate's own public key. (This one is self-signed. For an issued certificate, you need the issuer's key.)
3. This verifies one signature. It is **not** chain validation.

!!! warning
    Verifying a single signature does not make a certificate trustworthy: validity, trust anchors, revocation and constraints are out of its scope.
    See [_Indispensable PKIX_](indispensable-pkix.md) for the validation interfaces.

CSRs work the same way:

```kotlin
--8<-- "at/asitplus/signum/examples/core/CertificateExamples.kt:core-csr-parse"
```

1. CSRs parse from PEM, DER, TLV and the awesn1 wire model.

#### EC Math

Points on the supported curves support arithmetic, normalization and conversion from raw coordinates:

```kotlin
--8<-- "at/asitplus/signum/examples/core/EcMathExamples.kt:core-ecpoint"
```

1. Every curve exposes its generator.
2. Points can be added, and `normalize()` converts them to affine coordinates.
3. Scalar multiplication works from either side of the operator.
4. A point can be rebuilt from its uncompressed coordinates.

##  Conversion from/to Platform Types

Obviously, a world outside this library's data structures exists.
The following functions provide interop functionality with platform types.

=== "JVM/Android"

    Keys, signatures and certificates convert to and from their JCA counterparts:

    ```kotlin
    --8<-- "at/asitplus/signum/examples/core/JcaConversionExamples.kt:core-jca-pubkey"
    ```

    1. `PublicKey.toJcaPublicKey()` returns the JCA representation of the public key.
    2. `java.security.PublicKey.toPublicKey()` creates a Signum `PublicKey`.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/core/JcaConversionExamples.kt:core-jca-privkey"
    ```

    1. `PrivateKey.toJcaPrivateKey()` returns the JCA representation of the private key.
    2. `java.security.PrivateKey.toPrivateKey()` creates a Signum `PrivateKey.WithPublicKey`.

    Algorithms know how to configure JCA, and signatures convert from and to the JCA-native encoding:

    ```kotlin
    --8<-- "at/asitplus/signum/examples/core/JcaConversionExamples.kt:core-jca-signature"
    ```

    1. `parseJCASignature()` parses a JCA-encoded signature using its signature algorithm.
    2. `getJCASignatureInstance()` gets a pre-configured JCA instance for this algorithm.
    3. `Signature.jcaSignatureBytes` returns the JCA-native encoded representation of a signature.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/core/JcaConversionExamples.kt:core-jca-certificate"
    ```

    1. `Certificate.toJcaCertificate()` converts the certificate to a JCA-native `X509Certificate`. It suspends, because the underlying certificate factory is shared; `toJcaCertificateBlocking()` is the blocking variant.
    2. `java.security.cert.Certificate.toKmpCertificate()` converts a JCA-native certificate back to a Signum `Certificate`.

    A few more helpers:

    * `SignatureAlgorithm.getJCASignatureInstancePreHashed()` (and its `SpecializedSignatureAlgorithm` counterpart) gets a pre-configured JCA instance for pre-hashed data
    * `Digest.getJCAMessageDigestInstance()` gets a JCA `MessageDigest` for a digest
    * `ECCurve.jcaName` returns the curve's name used by JCA, and `ECCurve.byJcaName()` returns the curve matching the provided JCA curve name
    * `EcdsaPublicKey.toJcaPublicKey()`, `RsaPublicKey.toJcaPublicKey()` and the private key counterparts are convenience helpers returning the more specific JCA types

=== "iOS"

    Keys convert between Signum and the Security framework. `toSecKey()` hands you an owned handle to the native key, and
    `toPrivateKey()` / `toPublicKey()` convert native keys back:

    ```kotlin
    --8<-- "at/asitplus/signum/examples/core/IosConversionExamples.kt:core-ios-seckey"
    ```

    1. `toSecKey()` returns an owned handle (a wrapper that takes care of releasing the native key); `.value` is the `SecKeyRef`
       that you pass to the Security framework. The same function exists on `PublicKey`.
    2. The native-to-Signum direction is available on `SecKeyRef?`. Private keys come back as `PrivateKey.WithPublicKey`.

    Signature algorithms know their native identifiers, and signatures convert between Signum's representation and
    the one the Security framework produces and expects:

    ```kotlin
    --8<-- "at/asitplus/signum/examples/core/IosConversionExamples.kt:core-ios-signature"
    ```

    1. The Security framework's algorithm constant. `secKeyAlgorithmPreHashed` is its counterpart for pre-hashed data.
    2. Parses a signature that the Security framework produced into a Signum `Signature`.
    3. Encodes a Signum `Signature` the way the Security framework expects it. This replaces the deprecated `Signature.iosEncoded`.


## ASN.1 Engine Addons

Relevant classes like `PublicKey`, `PrivateKey`, `Certificate`, `CertificationRequest`, etc. all
have `asn1` extensions and their respective companions have `fromAsn1` extensions.
This is the pattern through which Signum's semantic classes meet ASN.1, and it is built on the source representations described [above](#semantic-data-classes-vs-representations).
ASN.1 is the representation Signum ships with; other representations can be added (see [Extensibility](extensibility.md#representations-and-encoding)).
The ASN.1 engine itself is [awesn1](https://a-sit-plus.github.io/awesn1/); see the [ASN.1 migration notice](indispensable-asn1.md) for how it relates to Signum.

### Generic Patterns

The `.asn1` accessor provides `toRepresentation()` (the awesn1 wire model), `toTlv()`, `toDer()` and `toDer(sink)`.
The matching `fromAsn1(...)` overloads accept the awesn1 wire model, a TLV element, DER bytes, a `Source` and a hex-encoded DER string (`fromAsn1.fromHexString(...)`).
All of them use the single `Signum.Der`.
The wire model returned by `toRepresentation()` is serializable with kotlinx.serialization (Signum's semantic types themselves are not `@Serializable` to DER).

`.asn1.toPem()` and `fromAsn1(pem)` exist only for types whose ASN.1 wire model has a PEM label: public keys, private keys, certificates and CSRs.
Signatures, digests, algorithm identifiers and names have no PEM form, so they offer the wire model, TLV and DER only.
`fromAsn1.list(pem)` parses multiple PEM blocks.
The [awesn1 page](indispensable-asn1.md#where-signum-meets-awesn1) shows both: a public key parses from and encodes to PEM, while a signature algorithm's identifier does not.

#### Low-Level Addons

This module provides the following low-level addons for [Kotlin MP BigNum](https://github.com/ionspin/kotlin-multiplatform-bignum):

* `Asn1Primitive.decodeToBigInteger()` throws on error
* `Asn1Primitive.decodeToBigIntegerOrNull()` returns `null` on error
* `BigInteger.decodeFromAsn1ContentBytes()`
* `encodeToAsn1Primitive()` produces an ASN.1 primitive  `BigInteger`
* `encodeToAsn1ContentBytes()` producing the content bytes of an `Asn1Primitive` for `BigInteger`
* `Asn1Integer.toBigInteger()` and `BigInteger.toAsn1Integer()` convert between awesn1's `Asn1Integer` and `BigInteger`


### Notes on Object Identifiers
All ASN.1 object identifiers from Peter Guttmann's
[dumpasn1.cfg](https://www.cs.auckland.ac.nz/~pgut001/dumpasn1.cfg) are available as extension properties on `KnownOIDs`, provided by the [awesn1 OID addon](https://a-sit-plus.github.io/awesn1/addons/#working-with-known-oids), which _Indispensable_ depends on.
Hence, handy constants such as `KnownOIDs.ecdsaWithSHA256` are available, but also rather obscure ones such as
`KnownOIDs.asAdjacencyAttest`. To also describe these properties, call the `KnownOIDs.describeAll()` extension once.

While it is convenient to have virtually the whole world's OIDs available as constants, including descriptions, this adds to the size of klibs and any Xcode frameworks. Thus, it may make sense to exclude the OID addon from your framework export.

## Examples

* [Signature format interop](examples.md#signature-format-interop): one ECDSA signature as raw `r‖s` and as DER

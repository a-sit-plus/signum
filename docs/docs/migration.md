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

## No More KmmResult

## Renamed Types

## Moved Packages

## Keys, Signers and Verifiers

### Ephemeral Signers

### Signing and Verifying

### Signers from Private Keys

### Exporting Private Keys

### Platform Key Stores

#### JVM

#### Android

#### iOS

### EphemeralKey

### Verifier Configuration

### DSL Imports

### Suspending Operations

## Algorithms, Curves and Entries

## Encryption, MACs, Digests and Key Derivation

### Symmetric Encryption

### Digests

### MACs

### Key Derivation

### Asymmetric Encryption

### Key Agreement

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

## Platform Notes

## Dependency Updates

<!-- migration:core:end -->

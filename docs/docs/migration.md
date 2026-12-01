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

### Headers

### Signing

### Parsing

### JWT Claims

### JSON Web Keys

## COSE (Indispensable Cosef)

### Creating COSE_Sign1

### Verifying COSE_Sign1

### Header Parameters

### COSE Keys

<!-- migration:jc:end -->

<!-- migration:core:start -->

## Serialization Details

## Platform Notes

## Dependency Updates

<!-- migration:core:end -->

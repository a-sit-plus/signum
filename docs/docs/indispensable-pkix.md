<!-- TODO: PKIX logo (assets/pkix-dark-large.png / pkix-light-large.png) -->

[![Maven Central](https://img.shields.io/maven-central/v/at.asitplus.signum/indispensable-pkix?label=maven-central)](https://mvnrepository.com/artifact/at.asitplus.signum/indispensable-pkix/)

# Indispensable PKIX: Certificate Extensions, Names, Trust Anchors and Validation Interfaces

This [Kotlin Multiplatform](https://kotlinlang.org/docs/multiplatform.html) library adds the PKIX vocabulary to the X.509 data
structures of [Indispensable](indispensable.md):

* Typed certificate extensions (`BasicConstraints`, `KeyUsage`, `ExtendedKeyUsage`, `SubjectKeyIdentifier`,
  `AuthorityKeyIdentifier`, `SubjectAlternativeName`, `IssuerAlternativeName`, `NameConstraints`, `CertificatePolicies`, …)
* Typed general names (`DNSName`, `RFC822Name`, `UriName`, `IPAddressName`, `DirectoryName`, `RegisteredIDName`, `OtherName`, …)
  and typed X.500 attributes (`CommonName`, `Country`, `Organization`, …)
* `TrustAnchor` and `TrustStore` as plain data and interfaces
* Interfaces for certificate validation (`CertificateValidator`, `CertificateChainValidator`, `ChainConstructor`) as extension points

_Indispensable_ itself already models certificates, certification requests, names and extensions in a generic way. _Indispensable PKIX_
teaches them about the standard PKIX types. Without it, extensions and names are still parsed, but as generic values.

!!! tip
    **Check out the [full API docs](dokka/indispensable-pkix/index.html)** for an overview of all PKIX-specific data types!

## Using it in your Projects

This library was built for [Kotlin Multiplatform](https://kotlinlang.org/docs/multiplatform.html) and is declared like every other Signum module:

| What | Coordinates |
|:--|:--|
| PKIX types, extensions, names, trust anchors, validation interfaces | `at.asitplus.signum:indispensable-pkix:4.0.0` |
| Signing certificates and certification requests (used in the examples) | `at.asitplus.signum:supreme:1.0.0` |

_Indispensable PKIX_ builds on _Indispensable_, which it uses as an API dependency.
Signing is not part of this module: create certificates and CSRs by handing them to a `Signer`, for example one from [_Supreme_](supreme.md).

!!! tip "Extensible by design"
    Signum is open for extension: third-party libraries can add certificate extensions, attributes, names, OtherNames, policy qualifiers and CSR attributes, plus certificate validators through the validation interfaces, that integrate with the rest of Signum just like the built-ins do.
    See [Extensibility](extensibility.md) for how this works, and the [cursory signature scheme](examples.md#bring-your-own-signature-scheme) for a complete walkthrough.

## Semantic Types and Representations

Every PKIX type is a _semantic_ class that is independent of how it is encoded. The ASN.1 encoding is one _representation_ of it.
A decoded value remembers the representation it came from and encodes back to exactly that representation.
A value you construct yourself starts without one.

| Semantic type(s) | ASN.1 representation | Remembers its source when decoded |
|:--|:--|:--|
| `CertificateExtension` and its typed subclasses (`BasicConstraints`, `KeyUsage`, `SubjectAlternativeName`, …) | `X509CertificateExtension` | yes |
| `GeneralName` and its typed forms (`DNSName`, `RFC822Name`, `DirectoryName`, `OtherName`, …) | `X509GeneralName` | yes |
| `AttributeTypeAndValue` and the typed X.500 attributes (`CommonName`, `Country`, …) | `X500AttributeTypeAndValue` | yes |
| `Name` and `RelativeDistinguishedName` | `X500Name` and its RDNs | yes |
| `CsrAttribute` and `ExtensionRequest` | `Pkcs10CsrAttribute` | yes |
| `GeneralSubtree` | its ASN.1 structure | yes |
| `TrustAnchor`, `TrustStore`, validation context and results | none: in-memory data and interfaces | not applicable |

Read the [data structure overview in Indispensable](indispensable.md) for the core types and [Representations and Encoding](extensibility.md#representations-and-encoding)
for how decoding, encoding and the retained source work.

Semantic equality ignores the retained source: a constructed value equals its decoded counterpart. The same holds for signed objects.
A certificate or CSR you sign with a Supreme signer equals the one decoded from its encoding.
Comparing signature algorithms ignores format-specific metadata such as the required curve of an ECDSA algorithm.
The X.509 encoding does not carry it, so a decoded algorithm has none.

## Installation and Registry Ordering

Typed extensions, names and attributes are registered as providers.
`Signum.installPkix()` registers all built-in ones. **Call it before you parse any certificate, CSR, extension or name.**
Otherwise they decode as generic values.

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/PkixExamples.kt:pkix-install"
```
1. Registers all built-in typed extensions, names and attributes. This must happen before anything is parsed.
2. `BasicConstraints` is encoded to DER and decoded again as a generic `CertificateExtension`. With PKIX installed, the result is a `BasicConstraints` instance.

Custom providers register afterwards. The built-in installation does not register any contextual serializers, because semantic classes need none.
The same call is needed in a program that signs certificates with _Supreme_: call `Signum.installSupreme()` as well.
See [Extensibility](extensibility.md#registration-and-ordering) for the registry and its startup order.

## Typed Extensions

With PKIX installed, the extensions of a parsed certificate are instances of their typed classes.
`findExtension<T>()` returns the typed extension, or `null` if the certificate has none.
The certificate in the snippet below is the leaf of a chain issued by a third party.

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/PkixExamples.kt:pkix-ext-read"
```
1. `foreignChainPem` holds a PEM-encoded certificate chain issued by a third party. `.leaf` selects its end-entity certificate.
2. Returns the typed extension, or `null` if the certificate has none. The type argument selects the extension.
3. This certificate has no `BasicConstraints` extension, so the result is `null`.

To create an extension, call the constructor of its class and encode it. The `critical` flag has a default (`BasicConstraints` is critical unless you say otherwise).
The [Mini PKI example](examples.md#mini-pki-certificate-chain-creation) uses the full set when issuing a certificate chain.

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/PkixExamples.kt:pkix-ext-build"
```
1. Constructs the extension from its fields. `critical` keeps its default, which is `true` for `BasicConstraints`.
2. Encodes the extension to DER.
3. Decodes the DER bytes again. The result equals `constraints`, because semantic equality ignores the retained source.

## Names

### Distinguished Names

`Name.fromString` parses RFC 2253 strings, and `toRfc2253String()` writes them. The attributes are typed.

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/PkixExamples.kt:pkix-dn-rfc2253"
```
1. Parses an RFC 2253 string into a `Name` of typed attributes.
2. Writes the name back as an RFC 2253 string.
3. `Name.commonNames` collects the values of all `CommonName` attributes of the name.
4. The last RDN of the string holds the country, which is a typed `Country` attribute.

### General Names

`GeneralName`s (as used in subject and issuer alternative names, name constraints and more) are typed, too.
`OtherName` is an open family selected by OID. Register an `OtherNameAsn1Provider` to add your own.

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/PkixExamples.kt:pkix-generalnames"
```
1. Builds typed general names, one per supported kind.
2. `IPAddressName.fromString` accepts addresses and CIDR ranges, IPv4 and IPv6.
3. A `DirectoryName` wraps a full distinguished name.
4. Wraps the names in a `SubjectAlternativeName` extension.
5. Encodes the extension and decodes it again. The decoded general names keep their types.

Names that mean the same are equal, no matter whether you built them or decoded them.
A `DNSName` never equals an `RFC822Name` with the same text.

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/PkixExamples.kt:pkix-san-equality"
```
1. An extension built in code.
2. The same extension, decoded from its DER encoding.
3. Built and decoded extensions are equal.
4. So are their lists of general names.

## Unknown vs. Malformed Values

Extensions, names and attributes that Signum has no provider for stay readable as _unknown_ values.
The same happens to values of a known type whose payload is malformed.
An unknown value keeps the exact bytes it was decoded from: you can still read its OID and critical flag, and it encodes back to identical bytes.

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/PkixExamples.kt:pkix-unknown-retained"
```
1. The DER encoding of a critical extension with an OID that nobody registered.
2. Decodes the bytes. As no provider matches, the result is an unknown extension.
3. The OID and the critical flag stay readable.
4. Encodes the extension again.
5. The re-encoded bytes are identical to the input. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.

!!! note
    `CertificateExtension.Unknown` is marked as `@SignumInternals`, so you need an opt-in to refer to the class itself.
    You do not need one to read, store or re-encode the extension.

If you add a provider later, decode the retained source representation of the unknown value again to get the typed one.
The [foreign PKI example](examples.md#working-with-someone-elses-pki) shows both cases on a certificate chain created by someone else.

## Trust Anchors and Trust Stores

A `TrustAnchor` is either a `TrustAnchor.Certificate` or a `TrustAnchor.PublicKey` together with a name.
`matchesCertificate` tells whether a certificate is the anchor itself (certificate anchors) or carries the anchor's key and subject (key anchors).
The anchors in the snippet are created from the root of the foreign chain from above.

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/TrustExamples.kt:pkix-trustanchor"
```
1. `chain` is the foreign certificate chain from above, parsed leaf first. `.leaf` and `.root` select its ends.
2. A certificate anchor trusts exactly this certificate.
3. A key anchor trusts a public key together with the name it belongs to.
4. Both anchors match the certificate they were created from.
5. A certificate anchor does not match any other certificate.

A `TrustStore` is a source of `TrustAnchor`s. `TrustStore(anchors)` wraps a fixed set; implement the interface to back it with something else.

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/TrustExamples.kt:pkix-truststore"
```
1. The second certificate of the foreign chain from above, which is its root.
2. Creates an anchor from it.
3. Wraps a fixed set of anchors into a `TrustStore`.
4. Reads the anchors back from the store.

**Trust anchors and trust stores are data. Neither verifies signatures nor decides whether a chain is trustworthy.**

## Validation Interfaces

!!! warning
    This version of Signum ships **no concrete certificate chain validator**. The module defines the interfaces below so that validators can plug in.
    Do not assume that building a `TrustStore` or calling anything in this module validates a certificate path.
    The validation API is annotated `@ExperimentalPkiApi` and requires an opt-in.

* `CertificateChainValidator` has a single function, `validate`. It receives an `AnchoredCertificateChain` and a `CertificateValidationContext`.
  It returns, for every certificate, the set of critical extension OIDs it processed, or throws a `CertificateException`.
* `CertificateValidator` is the stateless specialization: implement `check` for a single certificate and use the default `validate`,
  which applies `check` to each certificate on the path (ordered from trust anchor to leaf) and annotates a `CertificateException` with the index of the failing certificate.
* `CertificateValidationContext` carries the validation date, the trust anchors, policy flags and the expected extended key usages.
* `AnchoredCertificateChain` pairs a leaf-first certificate chain with the `TrustAnchor` it is anchored at. `ChainConstructor` builds such chains for a given chain and context.
* `CertificateValidationResult` models the outcome of a validation run as `Success`, `Failure` (with `ValidatorFailure`s) or `BuildPathFailure` (one `Failure` per attempted chain).

The following snippet is a deliberately tiny `CertificateValidator`. It rejects every certificate that lacks a chosen extension, and reports the extension as processed if it is critical.
It runs through the default `validate`, once on a chain it accepts and once on a chain it rejects.
It demonstrates the extension point, not path validation.

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/CertificateValidatorExamples.kt:pkix-validator-custom"
```
1. Opts in to the experimental PKI API. The validator only needs the extension OID it requires.
2. `check` is called for every certificate on the path and returns the OIDs of the critical extensions it processed.
3. Looks for the required extension. If there is none, it throws a `CertificateException`, which rejects the certificate.
4. Reports the extension as processed only if it is critical.
5. Requires the `KeyUsage` extension.
6. Runs the validator over a certificate chain with the default `validate`.
7. Anchors the chain at its last certificate, which is the root.
8. `validate` applies `check` to every certificate on the path. The context carries the validation date (`validationDate`, a fixed instant) and the trust anchors.
9. `accepted` is a leaf-first chain whose leaf carries a `KeyUsage` extension, so validation succeeds and returns the processed OIDs per certificate.
10. `rejected` is a chain whose leaf lacks `KeyUsage`, so validation throws a `CertificateException`, captured here.

## Examples

* [Mini PKI: certificate chain creation](examples.md#mini-pki-certificate-chain-creation): a root, an intermediate and a leaf certificate, signed with _Supreme_ signers
* [CSR to certificate](examples.md#csr-to-certificate): a client creates a signed CSR with an extension request; a backend verifies it and issues a certificate
* [Working with someone else's PKI](examples.md#working-with-someone-elses-pki): typed extensions, unknown extensions and byte-exact re-encoding of a foreign chain

![Indispensable PKIX](assets/indispensable-pkix-large.png)


# Certificate Extensions, Names, Trust Anchors and Validation Interfaces

_Indispensable_ parses certificates, certification requests, names and extensions, but only generically: to
_Indispensable_, an extension is an OID and a bag of bytes. _Indispensable PKIX_ teaches it what those bytes mean.
With it installed:

* extensions decode into classes like `BasicConstraints`, `KeyUsage`, `SubjectAlternativeName` or `NameConstraints`;
* general names become `DNSName`, `RFC822Name`, `IPAddressName` and so on;
* X.500 attributes become `CommonName`, `Country`, `Organization` and their siblings.

On top of that, it models trust anchors and trust stores as plain data, and defines the interfaces
`CertificateValidator`, `CertificateChainValidator` and `ChainConstructor` for plugging in certificate validation.

!!! tip
    The [API docs](dokka/indispensable-pkix/index.html) list every PKIX type the module has to offer.

## Using it in your Projects

_Indispensable PKIX_ is built for [Kotlin Multiplatform](https://kotlinlang.org/docs/multiplatform.html) and runs
wherever _Indispensable_ does. Declare it like any other _Signum_ module:

| What | Coordinates |
|:--|:--|
| PKIX types, extensions, names, trust anchors, validation interfaces | `at.asitplus.signum:indispensable-pkix:<indispensableVersion>` |
| Signing certificates and certification requests (used in the examples) | `at.asitplus.signum:supreme:<supremeVersion>` |

_Indispensable PKIX_ brings _Indispensable_ along as an API dependency. The [overview](overview.md#using-it-in-your-projects) shows the latest
release of every module.
It does not sign anything itself: to create a certificate or CSR, hand it to a `Signer`, for example one from
[_Supreme_](supreme.md).

!!! tip "Extensible by design"
    Third-party libraries can add certificate extensions, attributes, names, OtherNames, policy qualifiers and CSR attributes, and plug in certificate validators through the validation interfaces. _Signum_ treats them like its own.
    [Extensibility](extensibility.md) explains how, and the [cursory signature scheme](examples.md#bring-your-own-signature-scheme) walks through a complete extension.

## Semantic Types and Representations

Every PKIX type is a _semantic_ class: it models what a value means, independent of how it is encoded. The ASN.1
encoding is one _representation_ of it. A decoded value remembers the representation it came from and encodes back to
it. A value you construct yourself starts without one.

| Semantic type(s) | ASN.1 representation | Remembers its source when decoded |
|:--|:--|:--|
| `CertificateExtension` and its typed subclasses (`BasicConstraints`, `KeyUsage`, `SubjectAlternativeName`, …) | `X509CertificateExtension` | yes |
| `GeneralName` and its typed forms (`DNSName`, `RFC822Name`, `DirectoryName`, `OtherName`, …) | `X509GeneralName` | yes |
| `AttributeTypeAndValue` and the typed X.500 attributes (`CommonName`, `Country`, …) | `X500AttributeTypeAndValue` | yes |
| `Name` and `RelativeDistinguishedName` | `X500Name` and its RDNs | yes |
| `CsrAttribute` and `ExtensionRequest` | `Pkcs10CsrAttribute` | yes |
| `GeneralSubtree` | its ASN.1 structure | yes |
| `TrustAnchor`, `TrustStore`, validation context and results | none: in-memory data and interfaces | not applicable |

The core types and how decoding, encoding and the retained source work are covered in
[Semantic Data Classes vs. Representations](indispensable.md#semantic-data-classes-vs-representations).
[Representations and Encoding](extensibility.md#representations-and-encoding) has the rules for writing your own.

Equality compares meaning and ignores the retained source, so a constructed value equals its decoded counterpart.
Signed objects are no exception: a certificate or CSR you sign with a _Supreme_ signer equals the one decoded from its
encoding. Signature algorithms compare without format-specific metadata, such as the curve an ECDSA algorithm is bound
to. X.509 does not encode that curve, so a decoded algorithm cannot know it.

## Installation and Registry Ordering

Typed extensions, names and attributes come from providers, and `Signum.installPkix()` registers all the built-in
ones. **Call it before you parse any certificate, CSR, extension or name.** Anything parsed earlier decodes as a generic
value.

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/PkixExamples.kt:pkix-install"
```
1. Registers all built-in typed extensions, names and attributes, before anything is parsed.
2. `BasicConstraints` goes to DER and comes back as a `BasicConstraints`, because PKIX is installed. Without it, _Indispensable_ has no provider for typed extensions, and encoding `BasicConstraints` throws `UnsupportedCryptoException`.

Your own providers register afterwards. If your program also signs certificates with _Supreme_, call
`Signum.installSupreme()` as well. [Registration and Ordering](extensibility.md#registration-and-ordering) covers the
registry and its startup order.

## Typed Extensions

With PKIX installed, a parsed certificate's extensions are instances of their typed classes. `findExtension<T>()`
fetches one, or returns `null` if the certificate has none. Here, we look at the leaf of a chain someone else issued:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/PkixExamples.kt:pkix-ext-read"
```
1. `foreignChainPem` holds a PEM-encoded certificate chain issued by a third party. `.leaf` is its end-entity certificate.
2. The type argument picks the extension. The result is the typed extension, or `null` if there is none.
3. This certificate has no `BasicConstraints` extension, so the result is `null`.

Creating an extension is a constructor call. The `critical` flag has a sensible default per extension
(`BasicConstraints` is critical unless you say otherwise).

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/PkixExamples.kt:pkix-ext-build"
```
1. Builds the extension from its fields. `critical` keeps its default, `true` for `BasicConstraints`.
2. Encodes the extension to DER.
3. Decodes the DER bytes again. The result equals `constraints`, because equality ignores the retained source.

!!! tip "Complete workflows: a certificate chain, and a CSR turned into a certificate"
    Full examples can be found at [Mini PKI: Certificate Chain Creation](examples.md#mini-pki-certificate-chain-creation),
    which issues a root, an intermediate and a leaf certificate, and [CSR to Certificate](examples.md#csr-to-certificate),
    where a back-end verifies a CSR with an extension request and issues the certificate.

## Names

### Distinguished Names

`Name.fromString` parses RFC 4514 strings, and `toString()` writes them. The parser also reads the legacy forms
of RFC 2253 and RFC 1779, such as quoted values and the `OID.` prefix. In between, every attribute is typed:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/PkixExamples.kt:pkix-dn-rfc4514"
```
1. Parses an RFC 4514 string into a `Name` of typed attributes.
2. `toString()` writes the name as an RFC 4514 string. Parsing it again gives back every value. Equal names can
   have different strings (`CN=Alice` and `CN=alice`), so compare names, not strings.
3. `Name.commonNames` lists all `CommonName` attributes, and `text` is the value of one.
4. The last RDN of the string holds the country, a typed `Country` attribute.

Two names are equal if they match as RFC 5280 Section 7.1 prescribes: the same RDNs in the same order, the attributes
of each RDN in any order, and their values compared under `caseIgnoreMatch` with the string preparation of RFC 4518.
So `CN=Alice  Smith` equals `cn=alice smith`, a PrintableString equals a UTF8String with the same text, and soft
hyphens, zero-width spaces and fullwidth forms make no difference. The same rule applies to every attribute type with
a text value, and `hashCode` agrees with it.

We deviate from RFC 4518 in one place, on purpose. It is defined over Unicode 3.2, and we use the Unicode 17 tables
with Unicode's `NFKC_Casefold`, which also ignores invisible fillers such as U+3164 HANGUL FILLER. That changes the
result for 52 characters that existed in 2002, and it lets names with newer characters match case-insensitively
instead of exactly. Values without well-defined text, such as TeletexString or invalid encodings,
match only identical values.

The second deviation is structural. RFC 5280 lets an RDN repeat an attribute type (`L=a+L=b`, even `L=a+L=a`), and we
don't: creating, parsing or decoding such an RDN throws, and so does decoding a certificate or CSR that contains one.
CAs practically never issue them, and they are ambiguous. Under RFC 5280, `L=a+L=a` does not match `L=a`, and a set
of attributes cannot express that.

### General Names

`GeneralName`s, as used in subject and issuer alternative names, name constraints and elsewhere, are typed, too.
`OtherName` is an open family, keyed by OID: register an `OtherNameAsn1Provider` to add your own.

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/PkixExamples.kt:pkix-generalnames"
```
1. One typed general name of each common kind.
2. `IPAddressName.fromString` accepts IPv4 and IPv6 addresses, and CIDR ranges for name constraints. An alternative
   name holds a plain address only (RFC 5280 Section 4.2.1.6), so a range there is rejected.
3. A `DirectoryName` wraps a full distinguished name.
4. Wraps the names in a `SubjectAlternativeName` extension.
5. A round trip through DER. The decoded general names keep their types.

Names that mean the same are equal, whether you built them or decoded them. So the case of a DNS name does not matter,
nor does the case of the host in an email address or a URI. Names that only look the same are not equal: a `DNSName`
never equals an `RFC822Name` with the same text.

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/PkixExamples.kt:pkix-san-equality"
```
1. An extension built in code.
2. The same extension, decoded from its DER encoding.
3. Built and decoded extensions are equal.
4. So are their lists of general names.

## Unknown vs. Malformed Values

Real-world certificates carry extensions nobody has heard of, and now and then one that is plain broken. _Signum_
does not choke on either. Extensions, names and attributes without a provider stay readable as _unknown_ values, and
so do values of a known type with a malformed payload. An unknown value keeps the exact bytes it was decoded from: you
can still read its OID and critical flag, and it encodes back to identical bytes.

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/PkixExamples.kt:pkix-unknown-retained"
```
1. The DER encoding of a critical extension with an OID that nobody registered.
2. Decodes the bytes. No provider matches, so the result is an unknown extension.
3. The OID and the critical flag stay readable.
4. Encodes the extension again.
5. The re-encoded bytes are identical to the input. This example runs as part of _Signum_'s test suite, which is why it asserts. Production code has no use for this line.

!!! note
    `CertificateExtension.Unknown` is marked `@SignumInternals`, so naming the class itself needs an opt-in.
    Reading, storing or re-encoding the extension does not.

Registered the missing provider later? Decode the unknown value's retained source representation again, and you get
the typed value.

!!! tip "Typed and unknown extensions on someone else's certificate chain"
    A full example, including byte-exact re-encoding of the foreign chain, can be found at
    [Working with Someone Else's PKI](examples.md#working-with-someone-elses-pki).

## How Strict Decoding Is

Postel's Maxim haunts us all. Be liberal in what you accept, it says, and certificate parsers that listened too
closely have paid for it. We are strict by default and relax a check only where real certificates forced us to, and we may relax
more when relevant real-world data does not parse. So here is where the line runs, for anyone who bases
authorization decisions on decoded certificates.

None of these ever becomes a typed value. Either the structure fails to decode, or the value decodes to an _unknown_
one:

* a certificate, or a CSR extension request, that carries the same extension OID twice;
* an `iPAddress` in a subject or issuer alternative name that is not a plain IPv4 or IPv6 address. Address ranges
  belong in name constraints only;
* a key usage BIT STRING that is not canonical DER;
* DNS names that are empty, start or end with a dot, are longer than 2048 characters, or have labels longer than 255;
* URIs with an authority but without a valid host in it, such as `ldap:///CN=…`. A URI that has no authority in the
  first place, such as `urn:uuid:…`, is fine. Its `hostDNS` and `hostIP` are both `null`;
* RSA public keys with an even modulus or exponent, or an exponent below 3.

_Signum_ accepts, and leaves to you:

* **A known value with a broken payload.** It decodes to an _unknown_ value instead of failing the certificate (see
  [above](#unknown-vs-malformed-values)). So a typed accessor that returns `null`, such as
  `TbsCertificate.subjectAlternativeNames`, can mean "present, but uninterpretable". Look at the extensions themselves
  when the difference matters.
* **Control characters in names.** `RFC822Name`, `UriName` and the `SmtpUtf8Mailbox` other name keep whatever text
  the certificate holds, and their `toString()` renders it unescaped. Only `Name.toString()` escapes, as RFC 4514
  requires. Sanitize before you log or display.
* **Everything a validator checks.** Decoding verifies no signature and checks no validity period, constraint or
  revocation status. That is what the [validation interfaces](#validation-interfaces) are for.

## Trust Anchors and Trust Stores

A `TrustAnchor` is either a `TrustAnchor.Certificate` or a `TrustAnchor.PublicKey` together with a name.
`matchesCertificate` tells you whether a certificate is the anchor itself (certificate anchors) or carries the anchor's
key and subject (key anchors). The snippet builds both kinds from the root of the foreign chain from above:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/TrustExamples.kt:pkix-trustanchor"
```
1. `chain` is the foreign certificate chain from above, parsed leaf first. `.leaf` and `.root` are its two ends.
2. A certificate anchor trusts exactly this certificate.
3. A key anchor trusts a public key together with the name it belongs to.
4. Both anchors match the certificate they were created from.
5. A certificate anchor does not match any other certificate.

A certificate anchor also exposes the name constraints of its certificate. If it has some, but they are malformed or
you forgot `Signum.installPkix()`, creating the anchor throws an `UnsupportedCryptoException`. Otherwise you would trust
it without the limits it states.

A `TrustStore` is a source of `TrustAnchor`s. `TrustStore(anchors)` wraps a fixed set. To back a store with anything
else, implement the interface.

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/TrustExamples.kt:pkix-truststore"
```
1. The second certificate of the foreign chain from above, which is its root.
2. Turns it into an anchor.
3. Wraps a fixed set of anchors into a `TrustStore`, which is part of the experimental validation API and needs an opt-in.
4. Reads the anchors back from the store.

**Trust anchors and trust stores are data. Neither verifies a signature nor decides whether a chain is trustworthy.**

## Validation Interfaces

!!! warning "No certificate path validation included"
    _Signum_ ships **no certificate chain validator**. This module defines the interfaces below so that validators can plug in, but nothing in it validates a certificate path, building a `TrustStore` included.
    All types below, `PolicyNode` and `TrustStore` are annotated `@ExperimentalPkiApi`: using them requires an opt-in, and they may change in any release.

* `CertificateChainValidator` has a single function, `validate`, which takes an `AnchoredCertificateChain` and a `CertificateValidationContext`.
  It returns the set of critical extension OIDs it processed for every certificate, or throws a `CertificateException`.
* `CertificateValidator` is the stateless specialization. Implement `check` for a single certificate, and the default `validate`
  applies it to each certificate on the path (from trust anchor to leaf) and tags a `CertificateException` with the index of the failing certificate, counted from the trust anchor's side.
* `CertificateValidationContext` carries the validation date, the trust anchors, policy flags and the expected extended key usages.
* `AnchoredCertificateChain` pairs a leaf-first certificate chain with the `TrustAnchor` it is anchored at. `ChainConstructor` builds such chains for a given chain and context.
* `CertificateValidationResult` models the outcome of a validation run as `Success`, `Failure` (with `ValidatorFailure`s) or `BuildPathFailure` (one `Failure` per distinct chain; attempts that differ only in their trust anchor share one).

Here is a deliberately tiny `CertificateValidator`. It rejects every certificate that lacks a chosen extension, and
reports the extension as processed if it is critical. We run it through the default `validate` twice, once on a chain
it accepts and once on a chain it rejects. It shows off the extension point; please do not mistake it for path
validation.

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/CertificateValidatorExamples.kt:pkix-validator-custom"
```
1. Opts in to the experimental PKI API. All the validator needs is the OID of the extension it insists on.
2. `check` runs for every certificate on the path and returns the OIDs of the critical extensions it processed.
3. Looks for the required extension. Without it, a `CertificateException` rejects the certificate.
4. Reports the extension as processed only if it is critical.
5. Requires the `KeyUsage` extension.
6. Runs the validator over a certificate chain with the default `validate`.
7. Anchors the chain at its last certificate, the root.
8. `validate` applies `check` to every certificate on the path. The context carries the validation date (`validationDate`, a fixed instant) and the trust anchors.
9. `accepted` is a leaf-first chain whose leaf has a `KeyUsage` extension, so validation succeeds and returns the processed OIDs per certificate.
10. `rejected` is a chain whose leaf lacks `KeyUsage`, so validation throws a `CertificateException`, which we capture here.

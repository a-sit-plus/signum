# ASN.1 (awesn1)

!!! info "ASN.1 is now handled by _Awesome Syntax Notation 1_ (awesn1)"
    ASN.1 is now handled by _Awesome Syntax Notation 1_ ([awesn1](https://a-sit-plus.github.io/awesn1/)). Everything
    the _Indispensable ASN.1_ engine could do, awesn1 does too, and then some.
    The `indispensable-asn1` and `indispensable-oids` artifacts are **no longer published**.

If you are using _Indispensable_, awesn1 is already on your classpath. In most cases, migrating means updating
imports.

## What Changes for You

There is no automatic redirect from the old artifacts: swap the coordinates yourself.

| Old coordinates (no longer published) | New coordinates |
|---------------------------------------|-----------------|
| `at.asitplus.signum:indispensable-asn1` | `at.asitplus.awesn1:core` |
| `at.asitplus.signum:indispensable-asn1` (for serialization) | `at.asitplus.awesn1:kxs` |
| `at.asitplus.signum:indispensable-oids` | `at.asitplus.awesn1:oids` |

Packages move accordingly:

| Old package | New package |
|-------------|-------------|
| `at.asitplus.signum.indispensable.asn1` | `at.asitplus.awesn1` |
| `at.asitplus.signum.indispensable.asn1.encoding` | `at.asitplus.awesn1.encoding` |

_Indispensable_ exposes awesn1 `crypto`, `oids` and `kxs-io` as `api` dependencies. If you depend on it, you do not
need to declare them again, and most of the migration is a matter of updating imports. The awesn1 version that ships
with this release of Signum is `0.10.1`.

## Why awesn1

awesn1 started out as Signum's ASN.1 engine and has since grown up:

* It is hardened against hostile input and fuzzed (see its [Hardening](https://a-sit-plus.github.io/awesn1/hardening/) page).
* It maps `@Serializable` Kotlin classes straight to DER, using kotlinx.serialization as a first-class citizen.
* It integrates with `kotlinx-io`.
* It comes with far better documentation than this page ever had, including interactive examples.

## Feature Comparison

Every public declaration of `indispensable-asn1` and `indispensable-oids` 3.26.0 was looked up in the awesn1 0.10.1
sources. Rows are grouped by the headings of the old page.

| Feature (3.26.0) | awesn1 home | awesn1 docs | Status |
|------------------|-------------|-------------|--------|
| Decoding: element model, parser entry points, `Asn1Decodable` contracts, primitive decoders | `core` (`at.asitplus.awesn1`, `.encoding`) | [Parse entry points](https://a-sit-plus.github.io/awesn1/lowlevel/#parse-entry-points) | `renamed` |
| Encoding: `Asn1Encodable` contract, primitive encoders, DER output | `core` | [Raw ASN.1 encoding](https://a-sit-plus.github.io/awesn1/lowlevel/#raw-asn1-encoding) | `renamed` |
| Custom tagging (explicit and implicit) | `core` | [Tagging](https://a-sit-plus.github.io/awesn1/lowlevel/#tagging-explicit-and-implicit) | `same` |
| `ObjectIdentifier` | `core` | [Object identifiers](https://a-sit-plus.github.io/awesn1/lowlevel/#object-identifiers-oid-deep-dive) | `renamed` |
| `Asn1Integer` (variable length integer), JCA `BigInteger` conversions | `core` | [Low-Level](https://a-sit-plus.github.io/awesn1/lowlevel/) | `same` |
| `Asn1Real` | `core` | [Low-Level](https://a-sit-plus.github.io/awesn1/lowlevel/) | `improved` |
| `Asn1String`, `Asn1Time`, `Asn1BitString`, `BitSet`, `BERTags` | `core` | [String types and validation](https://a-sit-plus.github.io/awesn1/lowlevel/#asn1-string-types-and-validation) | `same` |
| Builder DSL (`Asn1.Sequence { … }`) | `core` | [Builder DSL reference](https://a-sit-plus.github.io/awesn1/lowlevel/#asn1-builder-dsl-reference) | `renamed` |
| Pretty-printing (`prettyPrint()`) | `core` | [Debugging and inspection](https://a-sit-plus.github.io/awesn1/lowlevel/#debugging-and-inspection) | `improved` |
| PEM | `core` | [PEM armor](https://a-sit-plus.github.io/awesn1/core/#pem-armor) | `improved` |
| `KnownOIDs` and `describeAll()` | `oids` | [Working with known OIDs](https://a-sit-plus.github.io/awesn1/addons/#working-with-known-oids) | `renamed` |
| Generated OID constants (2,759 values) | `oids` | [Working with known OIDs](https://a-sit-plus.github.io/awesn1/addons/#working-with-known-oids) | `same` (22 constants carry new names) |
| `Enumerable` / `Enumeration<T>` | none (not ASN.1) | none | `moved to Signum`: the `Enumerable` marker is removed; `Enumeration<out T>` now lives in _Indispensable_ (`at.asitplus.signum`) and returns a `Set` (see the [changelog](CHANGELOG.md)) |

New in awesn1:

| Feature | awesn1 home | awesn1 docs |
|---------|-------------|-------------|
| kotlinx.serialization to and from DER | `kxs` | [Serialization](https://a-sit-plus.github.io/awesn1/kxs/) |
| `kotlinx-io` sources and sinks | `io`, `kxs-io` | [Addons: io](https://a-sit-plus.github.io/awesn1/addons/#io) |
| Serializable X.509 and PKCS#10 data structures | `crypto` | [Crypto](https://a-sit-plus.github.io/awesn1/crypto/) |
| Hardening against hostile input | `core`, `kxs` | [Hardening](https://a-sit-plus.github.io/awesn1/hardening/) |

## Where Signum Meets awesn1

ASN.1 is the _source representation_ that Signum ships with: Signum's semantic types (`PublicKey`, `Certificate`,
`SignatureAlgorithm`, …) are converted from and to ASN.1 through `.asn1` and `fromAsn1`. Other representations can be
added; see [Representations and Encoding](extensibility.md#representations-and-encoding).
Everything below runs through the single `Signum.Der` configuration, which also carries the `maxInputLength` limit
applied when decoding from a `Source`.

### PEM-Capable Types

`fromAsn1(...)` accepts PEM, DER bytes, awesn1 TLV and the awesn1 structured type (the wire model). The `.asn1`
encoders produce them again:

```kotlin
--8<-- "at/asitplus/signum/examples/core/Asn1InteropExamples.kt:asn1-seam-pem"
```

1. `toPem()` exists only where the awesn1 wire type carries a PEM label: public keys (SPKI), private keys,
   certificates and CSRs.
2. `toDer()` returns the DER-encoded bytes.
3. `toTlv()` returns the awesn1 `Asn1Element`, which is what you feed to the awesn1 builder or low-level API.
4. `toRepresentation()` returns the awesn1 wire model (here `SubjectPublicKeyInfo`). That model is `@Serializable`
   and can be encoded through `Signum.Der`. Signum's semantic types are not.
5. The same `fromAsn1` takes a PEM string, DER bytes, a TLV element or the wire model.

### Types Without PEM

Signatures, digests, algorithm identifiers and names have no PEM label. They offer DER, TLV and the structured
representation only:

```kotlin
--8<-- "at/asitplus/signum/examples/core/Asn1InteropExamples.kt:asn1-seam-nopem"
```

1. The awesn1 wire type behind `toRepresentation()`.
2. `fromAsn1(...)` accepts DER, TLV and the wire type here, but no PEM.

### Embedding Signum Objects in awesn1 Structures

```kotlin
--8<-- "at/asitplus/signum/examples/core/Asn1InteropExamples.kt:asn1-seam-builder"
```

1. `toTlv()` yields an `Asn1Element`, so a Signum object can be dropped straight into the awesn1 builder DSL.

For everything else, refer to awesn1's own documentation. For the semantic-type model itself, see
[_Indispensable_](indispensable.md#semantic-data-classes-vs-representations).

## Further Reading

* [awesn1 Overview](https://a-sit-plus.github.io/awesn1/)
* [Serialization](https://a-sit-plus.github.io/awesn1/kxs/)
* [Low-Level](https://a-sit-plus.github.io/awesn1/lowlevel/)
* [Hardening](https://a-sit-plus.github.io/awesn1/hardening/)
* [Crypto](https://a-sit-plus.github.io/awesn1/crypto/)
* [Addons](https://a-sit-plus.github.io/awesn1/addons/)
* [API docs](https://a-sit-plus.github.io/awesn1/dokka/)

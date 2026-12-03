![indispensable-cosef](assets/cosef-dark-large.png#only-light) ![indispensable-cosef](assets/cosef-light-large.png#only-dark)

[![Maven Central](https://img.shields.io/maven-central/v/at.asitplus.signum/indispensable-cosef?label=maven-central)](https://mvnrepository.com/artifact/at.asitplus.signum.indispensable-cosef/)

# Indispensable COSE Data Structures

This [Kotlin Multiplatform](https://kotlinlang.org/docs/multiplatform.html) library provides platform-independent COSE data
types and utility functions. It comes with predefined COSE algorithm identifiers and compliant CBOR
serialization, leveraging kotlinx.serialization.
There's really not much more to it; it's data structures with self-describing names that interop with
_Indispensable_ data classes such as `SignatureAlgorithm`, `Signature`,  and `PublicKey`.

`CoseSigned` (COSE_Sign1), `CoseMac` (COSE_Mac0) and `CborWebToken` come with `serialize()` and `deserialize()` functions
that take a `KSerializer` for the payload type and take care of the COSE-specific parts.
The preconfigured serializer ensuring compliant serialization of all COSE-related data structures is called `coseCompliantSerializer`.

!!! tip
      **Do check out the full API docs [here](dokka/indispensable-cosef/index.html)** to get an overview about all COSE-specific data types included!


## Using it in your Projects

This library was built for [Kotlin Multiplatform](https://kotlinlang.org/docs/multiplatform.html). Currently, it supports all KMP targets except `watchosDeviceArm64`.

Simply declare the desired dependency to get going: `at.asitplus.signum:indispensable-cosef:4.0.0`.

!!! tip "Extensible by design"
    Signum is open for extension: third-party libraries can add signature schemes, digests and other building blocks that integrate with the rest of Signum just like the built-ins do.
    See [Extensibility](extensibility.md) for how this works, and the [cursory signature scheme](examples.md#bring-your-own-signature-scheme) for a complete walkthrough.
    COSE algorithms (`CoseAlgorithm`) are a closed set in this release, and external curves are rejected by the COSE mapping; see [current limitations](extensibility.md#current-limitations).

## Semantic Types and Representations

_Indispensable Cosef_ is a pure wire-format layer: its data classes are the representations, and they map to the semantic
types of _Indispensable_.

| COSE type | Semantic counterpart | Retains source? |
|-----------|----------------------|-----------------|
| `CoseKey` | `PublicKey`, `SymmetricKey` (via `toCoseKey()` / `toPublicKey()`) | No |
| `CoseAlgorithm` | `SignatureAlgorithm`, `MessageAuthenticationCode`, `Digest` (via `toCoseAlgorithm()` / `algorithm`) | No |
| `CoseSigned`, `CoseMac` | none; these are COSE wire models | Received protected-header bytes only (`CoseBytes.rawProtectedHeader`) |
| `CoseHeader`, `CborWebToken` | none; these are COSE wire models | No |

Decoding a COSE structure never populates the semantic source slot, and converting a `CoseKey` to a `PublicKey` retains nothing
of the COSE_Key it came from. What _is_ retained are the received protected-header bytes, because signatures and MACs are computed over
them; see [Protected-Header Retention](#protected-header-retention) below.
How semantic types relate to their representations is explained in [Indispensable](indispensable.md#semantic-data-classes-vs-representations)
and [Extensibility](extensibility.md#representations-and-encoding).

## COSE_Key

A `CoseKey` is the COSE representation of a public key or a symmetric key. Converting a `PublicKey` is a one-liner, and so is the way back.
Serialization goes through `coseCompliantSerializer`.

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-key-from-key"
```

1. The `CoseKey` carries key type, curve and coordinates.
2. Always use `coseCompliantSerializer` for COSE data structures.

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-key-to-key"
```

1. Fails if the COSE_Key carries no public key parameters, for example because it is a symmetric key.

Symmetric keys, for example for use with HMAC, are COSE_Keys too:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-key-symmetric"
```

1. The key operations are optional and tell a recipient what the key may be used for.

## Algorithm Mapping

COSE identifies algorithms by integer values. `CoseAlgorithm` maps them to and from Signum's algorithm types:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-alg-mapping"
```

1. `toCoseAlgorithm()` exists for signature algorithms, MACs, digests and symmetric encryption algorithms.
2. Signature and MAC algorithms carry their Signum counterpart, so the mapping works in both directions.

`CoseAlgorithm` is a sealed interface. There is no way to register additional algorithm identifiers; see
[current limitations](extensibility.md#current-limitations).

## COSE_Sign1

Creating a `COSE_Sign1` takes three steps: prepare the signature input, sign it, and assemble the structure.
Signing itself is not part of this module; any Signum `Signer` (see [Supreme](supreme.md)) does the job.

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-prepare"
```

1. This is the `Sig_structure` of [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052.html), context `Signature1`. It is what gets signed.

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-create"
```

1. `toBeSigned` is the `Sig_structure` built with `CoseSigned.prepare`. Sign its CBOR encoding with any _Signum_ `Signer`.
2. `create` encodes the protected header and keeps those bytes, so serialization reproduces exactly what was signed.
3. The result is the CBOR encoding of the `COSE_Sign1`.

Verification does the reverse. The signature input is rebuilt from the **received** structure:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-verify"
```

1. COSE allows other algorithm kinds in the `alg` header; for a COSE_Sign1 only a signature algorithm makes sense.
2. Throws `InvalidSignature` if the signature does not match.

!!! info
    Verifying requires you to bring the public key. This module does no trust decisions; deciding which key to trust is up to your application.

&rarr; For a complete walkthrough with CWT claims and a certificate in the protected header, see
[COSE_Sign1 as a CWT](examples.md#cose_sign1-as-a-cwt).

### Payloads of Unknown Structure

The payload type is usually known in advance. When it is not, decode the payload as `CborRaw`: a read-only view of a single CBOR data item that keeps
its exact bytes and all of its tags. Typed payloads are decoded deterministically: a byte string tagged with 24 (embedded CBOR, which is how
`create` writes typed payloads) is unwrapped, anything else is decoded as it is. `CborRaw` makes that tag visible instead of guessing:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-payload-cborraw"
```

1. `CborRaw.ByteStringSerializer` reads the payload bytes as one CBOR data item, without assuming any structure.
2. `payload` is `null` only for `nil`, i.e., a detached payload. An empty byte string is not the same and does not decode to `null`.
3. `tags` lists the tags of the data item, outermost first. `unwrapEmbedded()` parses the content of a tag-24 byte string.
4. Navigating the data item is plain Kotlin: `get` looks up map entries, `entries()` lists all of them in order (duplicates included), and `items()` lists array elements.

Serializing a `CoseSigned<CborRaw>` writes the payload bytes back unchanged, so forwarding the structure keeps the signature valid.

## Headers

`CoseHeader` models protected and unprotected headers, including the standard labels. A few of them deserve a closer look.

### x5chain

`x5chain` carries an ordered list of DER-encoded X.509 certificates, e.g. the signer's certificate and its issuers:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-header-x5chain"
```

1. Per RFC 9360, the first certificate is the one holding the key that signed the structure.

!!! warning
    Decoding a header does **not** validate the chain. [_Indispensable PKIX_](indispensable-pkix.md#validation-interfaces) provides the interfaces to do that.

### x5t

`x5t` identifies a certificate by its hash instead of embedding it:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-header-x5t"
```

1. The hash algorithm is a `CoseAlgorithm.Hash`, so it is also encoded as a COSE algorithm identifier.

`x5u` (a URL to fetch a certificate from) is available as `certificateUrl`. Signum never fetches it for you.

### crit

`crit` lists header labels a recipient **must** understand; if it encounters one it does not know, it must reject the message. The list must not be empty.
Signum parses and serializes the labels, but enforcing `crit` is your job:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-header-crit"
```

1. Label 16 (`typ`) is present in this header, which is what RFC 9052 requires of every label listed in `crit`.
2. The labels your application understands.

## Protected-Header Retention

Signatures and MACs cover the protected header **as the sender encoded it**
([RFC 9052, Section 4.4](https://www.rfc-editor.org/rfc/rfc9052.html#section-4.4)). Two encoders may write the very same header with its entries in
a different order, and re-encoding a parsed header does not necessarily reproduce the signed bytes.
Signum therefore keeps the received bytes of the protected header (`CoseBytes.rawProtectedHeader`) next to the parsed `CoseHeader`.
They are used to rebuild the signature or MAC input, for serialization, and for equality of `CoseSigned` and `CoseMac`.
The one exception concerns an empty header sent as an empty map (`h'a0'`): as RFC 9052 requires, it enters the signature
or MAC input as a zero-length byte string, while serialization still writes the received bytes.

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-raw-protected-header"
```

1. `foreignBytes` holds a `COSE_Sign1` written by a sender that encodes its protected header differently from _Signum_ (entries in a different order).
2. The bytes exactly as they were transferred.
3. `publicKey` is the sender's public key. The cast assumes a signature algorithm; check it as shown in [COSE_Sign1](#cose_sign1).
4. Verification runs over the received bytes, not over a re-encoding of the parsed header.
5. Forwarding the structure writes the received bytes unchanged.
6. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.

!!! warning
    **Never** build the signature input by re-encoding `protectedHeader` yourself. It verifies only for senders that encode their headers just like Signum does.
    Use `prepareCoseSignatureInput()` (or `prepareCoseMacInput()`) on the received structure.

## COSE_Mac0

`COSE_Mac0` works just like `COSE_Sign1`, but with a symmetric key and a MAC instead of a signature: `CoseMac.prepare`, compute the tag, `CoseMac.create`,
then `serialize()`; and on the receiving side `deserialize()` and `prepareCoseMacInput()`.

&rarr; See [COSE_Mac0](examples.md#cose_mac0) for the complete flow.

!!! note
    Signum has no public constant-time comparison for MAC tags, and the example compares tags with `contentEquals`.
    For production use, compare tags with a constant-time comparison from your platform or crypto library.

## Examples

&rarr; [COSE_Sign1 as a CWT](examples.md#cose_sign1-as-a-cwt): CWT claims and `x5chain` in the protected header; sign, serialize, verify<br>
&rarr; [COSE_Mac0](examples.md#cose_mac0): the same flow with an HMAC key

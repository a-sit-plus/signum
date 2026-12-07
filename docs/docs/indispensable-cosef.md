![indispensable-cosef](assets/cosef-dark-large.png#only-light) ![indispensable-cosef](assets/cosef-light-large.png#only-dark)

[![Maven Central](https://img.shields.io/maven-central/v/at.asitplus.signum/indispensable-cosef?label=maven-central)](https://mvnrepository.com/artifact/at.asitplus.signum.indispensable-cosef/)

# Indispensable COSE Data Structures

This [Kotlin Multiplatform](https://kotlinlang.org/docs/multiplatform.html) library provides platform-independent COSE data
types and utility functions. It comes with predefined COSE algorithm identifiers and compliant CBOR
serialization, leveraging kotlinx.serialization.
Its data structures interoperate with _Indispensable_ data classes such as `SignatureAlgorithm`, `Signature`, and `PublicKey`,
and keep the bytes that signatures and MACs cover while providing typed access to headers and payloads.

* COSE_Key: convert Signum keys from and to COSE keys &rarr; [COSE_Key](#cose_key)
* Header models owned by your application, with the placement of each parameter in the protected or unprotected bucket &rarr; [Header Models](#header-models)
* `COSE_Sign1`, `COSE_Sign` and `COSE_Mac0`, created through `CoseSigner` and `CoseMacCreator` &rarr; [COSE_Sign1](#cose_sign1)
* Raw messages that keep the received bytes, unknown parameters included, and typed views on top &rarr; [Raw and Typed Views](#raw-and-typed-views)

The preconfigured serializer ensuring compliant serialization of all COSE-related data structures is called `coseCompliantSerializer`.

!!! tip
      **Do check out the full API docs [here](dokka/indispensable-cosef/index.html)** to get an overview about all COSE-specific data types included!


## Using it in your Projects

This library was built for [Kotlin Multiplatform](https://kotlinlang.org/docs/multiplatform.html). Currently, it supports all KMP targets except `watchosDeviceArm64`.

Simply declare the desired dependency to get going: `at.asitplus.signum:indispensable-cosef:4.0.0`.
Signing needs a signing provider such as [_Supreme_](supreme.md), which is not pulled in transitively.

!!! tip "Extensible by design"
    Signum is open for extension: third-party libraries can add signature schemes, digests and other building blocks that integrate with the rest of Signum just like the built-ins do.
    See [Extensibility](extensibility.md) for how this works, and the [cursory signature scheme](examples.md#bring-your-own-signature-scheme) for a complete walkthrough.
    COSE signature algorithms are provider-based: a third-party scheme brings its own `CoseSignatureAlgorithmProvider`, see [JOSE and COSE](extensibility.md#jose-and-cose).
    The other COSE algorithms are a fixed set in this release, and external curves are rejected by the COSE mapping; see [current limitations](extensibility.md#current-limitations).

## Semantic Types and Representations

_Indispensable Cosef_ is a pure wire-format layer: its data classes are the representations, and they map to the semantic
types of _Indispensable_.

| COSE type | Semantic counterpart | Retains source? |
|-----------|----------------------|-----------------|
| `CoseKey` | `PublicKey`, `SymmetricKey` (via `toCoseKey()` / `toPublicKey()`) | No |
| `CoseAlgorithm` | `SignatureAlgorithm`, `MessageAuthenticationCode`, `Digest` (via `toCoseAlgorithm()` / `algorithm`) | No |
| `CoseSignatureValue` | `Signature` (the `signature` bytes of a `COSE_Sign1` or `COSE_Signature`; IEEE P1363 for ECDSA) | Yes: a decoded `Signature` retains it, and `coseBytes` returns the received bytes |
| `CoseSign1`, `CoseSign`, `CoseMac0` | none; these are COSE wire models | The received message (`raw`), byte-exact |
| `CoseHeader` implementations, `CoseHeaderWrapped`, `CborWebToken` | none; these are COSE wire models | No |

A signature decoded from a COSE structure retains its `CoseSignatureValue` as source representation. Any other value decoded from a COSE
structure retains no source representation, and converting a `CoseKey` to a `PublicKey` retains nothing of the COSE_Key it came from. What _is_ retained is the received message: signatures and MACs are computed over its protected-header
and payload bytes, and forwarding it must not lose parameters; see [Protected-Header Retention](#protected-header-retention) below.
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

Signature algorithms (`CoseAlgorithm.Signature`) come from registered `CoseSignatureAlgorithmProvider`s: the built-in ECDSA and RSA
algorithms, ML-DSA through [`cosef-mldsa`](#ml-dsa), and whatever third-party providers add (see [JOSE and COSE](extensibility.md#jose-and-cose)).
MAC, content encryption, hash and HPKE algorithms are a fixed set; see [current limitations](extensibility.md#current-limitations).
Algorithm values are compared by identity, and since `CoseAlgorithm` and its families are open, `when` over them needs an `else` branch.
`CoseKeyType`, `CoseEllipticCurve` and `CoseKeyOperation` are classes with companion constants and `entries`, no longer enums.
`toCoseAlgorithm()` throws `UnsupportedCryptoException` for algorithms without a COSE identifier, such as RSA-PSS with non-default
parameters, and decoding an unknown identifier throws a `SerializationException`.

## Header Models

A COSE structure has two header buckets: the protected header, which the signature or MAC covers, and the unprotected header, which it does not.
`CoseHeader` is an interface, and your application declares a serializable model containing exactly the parameters it uses.
As in [_Indispensable Josef_](indispensable-josef.md#custom-headers-and-typed-access), one model covers both buckets:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseHeaders.kt:cose-header-model"
```

1. `CoseHeader` defines the common parameters, all absent by default. A model overrides those it uses.
2. Every parameter needs its COSE label, here `1` (`alg`). Annotations on the interface are not inherited.
3. Optional parameters default to `null` and are left out of the encoding.

Where a parameter goes is not part of the model: by default all parameters are protected, and you name the labels to leave unprotected
when signing. `CoseHeaderWrapped` holds a header together with this placement, mirroring `JwsHeaderWrapped`. `EmptyCoseHeader` is the
header without parameters. Models can carry private parameters, with an integer or a text label:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseHeaders.kt:cose-header-buckets"
```

1. A private-use integer label.
2. Without a `@CborLabel`, the serial name is the text label.
3. The key ID only helps selecting the key. The example below leaves it unprotected, so the signature does not cover it.

Signing and decoding check both buckets against RFC 9052 over **all** of their labels, including those your model does not declare:
no label twice in a bucket or in both buckets, `crit` only in the protected one, referring to parameters present there, and not
`IV` together with `Partial IV`. Header labels are integers or text strings.

## COSE_Sign1

`CoseSigner` creates a `COSE_Sign1` from your header model and payload with any _Signum_ `Signer` (see [Supreme](supreme.md)):

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-create"
```

1. `sign1` splits the header into its buckets, builds the `Sig_structure` of [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052.html) (context `Signature1`), and signs it. The header's algorithm selects the signer, which must match it.
2. The result is the CBOR encoding of the `COSE_Sign1`.

Verification does the reverse. The signature input is rebuilt from the **received** structure:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-verify"
```

1. The type arguments are the header model and the payload type. Decoding verifies nothing.
2. COSE allows other algorithm kinds in the `alg` header; for a COSE_Sign1 only a signature algorithm makes sense.
3. Throws `InvalidSignature` if the signature does not match.

!!! info
    Verifying requires you to bring the public key. This module does no trust decisions; deciding which key to trust is up to your application.

To place parameters in the unprotected bucket, name their labels:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-buckets"
```

1. The key ID (label 4) goes into the unprotected bucket; all other parameters stay protected. A `CoseHeaderWrapped` can be passed instead of header and labels.
2. Decoding combines both buckets into one `AppHeader`. `unprotectedLabels` tells you which parameters were unprotected.

`sign1` also takes `externalAad`, and `detached = true` creates a structure without payload. The created view then holds the payload bytes to transport
externally in `detachedPayload`, and verification requires `signatureInput(detachedPayload = …)`. External AAD must be supplied for verification exactly as on creation.
An attached empty byte string stays attached, and passing detached payload bytes for an attached message is rejected.

&rarr; For a complete walkthrough with CWT claims and a certificate in the protected header, see
[COSE_Sign1 as a CWT](examples.md#cose_sign1-as-a-cwt).

`CwtClaims` defines the common CWT claims, like `JwtPayload` in _Indispensable Josef_. Implement it in your own claims model and narrow the
`cwtClaims` property of your header model to that type. `CborWebToken` implements it as well. Payloads that are no CWT need not implement it.

### Raw and Typed Views

Decoding takes two steps, which you can also take separately: the raw message needs no model at all, and the typed view adds the header
model and the payload type:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-raw-typed"
```

1. `CoseSign1.Raw` keeps the protected header and the payload as received bytes, and the unprotected header as a `CborRaw` (see [below](#payloads-of-unknown-structure)).
2. `typed` decodes the header and the payload. Its `raw` property is the message it was decoded from.

`Raw(bytes)` and `encodeToByteArray()` are byte-exact, for raw messages and typed views alike: a forwarded message keeps its protected header,
its payload and its unprotected header, including parameters your model does not declare and their encoding.
Messages are written untagged; an outer COSE tag (18, 17 or 98) is accepted when parsing. A new empty protected header is written as an empty
byte string, and a received one is kept as it was, whether it is an empty byte string or an encoded empty map. Either way, the signature
or MAC covers it as an empty byte string, as [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052.html#section-4.4) specifies.

`sign1(header, payload, payloadSerializer, headerSerializer, …)` and `typed(payloadSerializer, headerSerializer)` take explicit serializers, in the
same order as `JwsSigner` and `JwsFlattened.Raw.typed`. To embed a typed view in your own serializable classes, create its serializer with
`CoseTypedSerializerTemplate` from the header and payload serializers.

!!! warning
    Embedded inline in another serializable class (through `coseCompliantSerializer`), a COSE message is decoded and encoded by kotlinx-serialization,
    which cannot hand out or write the bytes of the unprotected header map. Its items are rebuilt one by one instead: CBOR tags inside the unprotected
    header are lost, and its encoding is normalized. The protected header and the payload stay byte-exact, so signatures and MACs still verify.

### Payloads of Unknown Structure

When signing, a `ByteArray` payload is used as it is, a `CborRaw` payload is written verbatim, and any other payload is CBOR-encoded, wrapped in a
byte string and tagged with 24. Re-serializing a typed view reuses the original payload bytes instead of encoding the decoded value again.
For the date claims of your own CWT models, use `InstantLongSerializer`, which reads both integer and floating-point NumericDates.

The payload type is usually known in advance. When it is not, decode the payload as `CborRaw`: a read-only view of a single CBOR data item that keeps
its exact bytes and all of its tags, which is also how raw messages hold the unprotected header. Typed payloads are decoded deterministically: a byte string tagged with 24 (embedded CBOR, which is how
`CoseSigner` writes typed payloads) is unwrapped, anything else is decoded as it is. `CborRaw` makes that tag visible instead of guessing:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-payload-cborraw"
```

1. `CborRaw` has no default serializer: `CborRaw.ByteStringSerializer` reads the payload bytes as one CBOR data item, without assuming any structure. As in _Indispensable Josef_, the payload serializer comes first.
2. `payload` is `null` only for `nil`, i.e., a detached payload. An empty byte string is not the same and does not decode to `null`.
3. `tags` lists the tags of the data item, outermost first. `unwrapEmbedded()` parses the content of a tag-24 byte string.
4. Navigating the data item is plain Kotlin: `get` looks up map entries, `entries()` lists all of them in order (duplicates included), and `items()` lists array elements.

## COSE_Sign

A `COSE_Sign` carries several signatures over the same payload, each with its own header buckets. `CoseSigner` takes all the signers it may choose from:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign-multi"
```

1. Each signature's algorithm (and key ID, if any) selects one of the signers. All of them are checked before the first one signs. The body header is a `CoseHeaderWrapped` as well.
2. One `CoseHeaderWrapped` per signature. Body and signature headers must not share parameters.
3. The type arguments are the body header model, the signature header model, and the payload type. The signatures keep their order.
4. `signatureInput(index)` builds the `Sig_structure` with context `Signature` for the signature at `index`. `trustedKeys` are the signers' public keys.

All signatures share one serialization of the payload. Even with a single signature, a `COSE_Sign` is not a `COSE_Sign1`: its signature input uses
the context `Signature` and five elements, while `COSE_Sign1` uses `Signature1` and four. The typed view interprets every signature when it is
created, so a signature without an algorithm or with a malformed encoding fails right there; the raw message stays available for inspection and
forwarding.

### Key Selection

`CoseSigner` keeps every signer you register, including several for the same algorithm. The algorithm and the key ID (`kid`) in the header select one:
an exact key ID match takes precedence over signers without a key ID, and several exact matches are ambiguous. Without an exact match, a key ID is
allowed only for a sole compatible signer that has no key ID of its own. Several compatible signers need a key ID that tells them apart, and unknown
or conflicting key IDs are rejected before anything is signed. A signer's key ID is `publicKey.coseKid` where available, and key IDs are compared
by their bytes. `CoseMacCreator` compares a supplied key ID with its own, if one is configured.

!!! info
    A key ID only selects a key. It is no trust anchor: whether a key is trusted is up to your application.

## Headers

Header parameters are properties of your header models. Content types, critical labels and certificate hashes have their own types,
`CoseContentType`, `CoseHeaderLabel` and `CoseCertificateHash`, which carry their serializers. A few parameters deserve a closer look.

### x5chain

`x5chain` carries an ordered list of DER-encoded X.509 certificates, e.g. the signer's certificate and its issuers:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseHeaders.kt:cose-header-x5chain-model"
```

1. `X5ChainSerializer` writes a single certificate as a byte string and a chain as an array of byte strings, as RFC 9360 requires, and reads both.
2. `x5t`, see below.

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

`crit` lists header labels a recipient **must** understand; if it encounters one it does not know, it must reject the message. The list must not be empty,
and it must refer to parameters present in the protected header:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseHeaders.kt:cose-header-crit-model"
```

1. `CriticalHeadersSerializer` rejects an empty list.

Signum checks where `crit` is placed and what it refers to, but what the critical parameters mean is up to your application. Signing therefore
requires you to confirm every critical parameter, and after decoding, enforcing `crit` is your job:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-header-crit"
```

1. The labels your application understands.
2. Label 16 (`typ`) is present in this header, which is what RFC 9052 requires of every label listed in `crit`.
3. Signing fails unless `processCritical` accepts every critical label.
4. Reject received messages whose critical parameters you do not understand.

## Protected-Header Retention

Signatures and MACs cover the protected header **as the sender encoded it**
([RFC 9052, Section 4.4](https://www.rfc-editor.org/rfc/rfc9052.html#section-4.4)). Two encoders may write the very same header with its entries in
a different order, and re-encoding a parsed header does not necessarily reproduce the signed bytes.
Signum therefore keeps the received bytes of the protected header (`raw.plainProtectedHeader`) next to the parsed header.
They are used to rebuild the signature or MAC input, for serialization, and for equality.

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
    Use `signatureInput()` (or `macInput()`) on the received structure.

## COSE_Mac0

`COSE_Mac0` works just like `COSE_Sign1`, but with a symmetric key and a MAC instead of a signature: `CoseMacCreator` takes the MAC algorithm and the key,
and its `mac0` function creates the structure from a header and its placement. On the receiving side, decode the bytes as `CoseMac0` and compare the tag recomputed over `macInput()`.
Check the tag with the algorithm and key you trust, not the ones the message names, before you use its content.

&rarr; See [COSE_Mac0](examples.md#cose_mac0) for the complete flow.

!!! note
    Signum has no public constant-time comparison for MAC tags, and the example compares tags with `contentEquals`.
    For production use, compare tags with a constant-time comparison from your platform or crypto library.

## ML-DSA

`at.asitplus.signum:cosef-mldsa:<mldsaVersion>` adds the ML-DSA algorithms of [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964):
ML-DSA-65 (`-49`) and ML-DSA-87 (`-50`), as `CoseAlgorithm.Signature.ML_DSA_65` and `ML_DSA_87` (extension properties imported from
`at.asitplus.signum.indispensable.cosef.mldsa`). It is a bridge between _Indispensable Cosef_ and _Indispensable ML-DSA_, and it has the
ML-DSA version; see [Post-Quantum Signatures](features.md#post-quantum-signatures). Signing and verifying additionally needs `supreme-mldsa`.

```kotlin
--8<-- "at/asitplus/signum/examples/cosefmldsa/MlDsaCoseExample.kt:cosef-mldsa-install"
```

1. ML-DSA signing and verification, as provided by `supreme-mldsa`.
2. Registers the ML-DSA COSE algorithms. **Nothing installs them implicitly, also not for applications that only verify:** until this call, `-49` and `-50` are unknown algorithms, and decoding them fails. Call both at application startup, before other threads use Signum: registration must not run concurrently with lookups (see [Threads and Late Registration](extensibility.md#threads-and-late-registration)).

```kotlin
--8<-- "at/asitplus/signum/examples/cosefmldsa/MlDsaCoseExample.kt:cosef-mldsa-sign"
```

1. ML-DSA signers map to their COSE algorithm, just like ECDSA and RSA signers. `AlgHeader` is a minimal header model with only `alg`.
2. Decoding checks that the signature has exactly the length of the parameter set.
3. This example is part of _Signum_'s test suite, so this assertion is enforced. Verification throws `InvalidSignature` if the signature does not match.

ML-DSA-44 (`-48`) is not supported, and a COSE structure carrying it is rejected like any other unknown algorithm.
AKP keys ([RFC 9964 Section 3](https://www.rfc-editor.org/rfc/rfc9964#section-3)) are not supported either: an ML-DSA public key has no
`CoseKey` representation.

## Migrating

Header models with explicit placement replace `CoseSigned`, `CoseMac` and the `CoseHeader` data class of earlier versions.
The [migration guide](migration.md#cose-indispensable-cosef) compares both APIs.

## Examples

&rarr; [COSE_Sign1 as a CWT](examples.md#cose_sign1-as-a-cwt): CWT claims and `x5chain` in the protected header; sign, serialize, verify<br>
&rarr; [COSE_Mac0](examples.md#cose_mac0): the same flow with an HMAC key

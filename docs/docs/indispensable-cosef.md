![Indispensable Cosef](assets/indispensable-cosef-large.png)


# Indispensable COSE Data Structures

_Indispensable Cosef_ does for COSE what _Indispensable Josef_ does for JOSE: data types, algorithm identifiers and
spec-compliant CBOR serialization through kotlinx.serialization and `coseCompliantSerializer`. Everything connects to
_Indispensable_: a [COSE_Key](#cose_key) converts to a `PublicKey` and back, and a
[`CoseAlgorithm`](#algorithm-mapping) maps to a `SignatureAlgorithm`.

You bring your own header models and decide which parameters are protected and which are not
([Header Models](#header-models)). `CoseSigner` and `CoseMacCreator` create `COSE_Sign1`, `COSE_Sign` and `COSE_Mac0`
([COSE_Sign1](#cose_sign1)). Received messages keep the exact bytes that signatures and MACs cover, unknown parameters
included, and typed views sit on top ([Raw and Typed Views](#raw-and-typed-views)).

!!! tip
    The [API docs](dokka/indispensable-cosef/index.html) list every COSE data type this module has to offer.


## Using it in your Projects

_Indispensable Cosef_ is built for [Kotlin Multiplatform](https://kotlinlang.org/docs/multiplatform.html) and runs on
every target of the data modules: the JVM, Android, the Apple platforms, JavaScript and Wasm, Linux, Windows (MinGW)
and Android native. The [feature matrix](features.md#targets) has the details.

Add `at.asitplus.signum:indispensable-cosef:4.0.0` to your dependencies, and you are good to go. Parsing and
serializing need nothing else. Signing, verifying and MACs need an operation provider such as [_Supreme_](supreme.md),
which you add yourself: it does not come along transitively.

!!! tip "Extensible by design"
    Third-party libraries can add signature schemes, digests and other building blocks that work with the rest of
    _Signum_ exactly like the built-in ones. [Extensibility](extensibility.md) explains how, and the
    [cursory signature scheme](examples.md#bring-your-own-signature-scheme) walks through a complete one.
    COSE signature algorithms come from providers, so a third-party scheme brings its own
    `CoseSignatureAlgorithmProvider` ([JOSE and COSE](extensibility.md#jose-and-cose)). The other COSE algorithms are a
    fixed set in this release, and the COSE mapping rejects curves contributed by third-party providers
    ([Current Limitations](extensibility.md#current-limitations)).

## Semantic Types and Representations

_Indispensable Cosef_ is a pure wire-format layer. Its data classes *are* the representations, and they map to the
semantic types of _Indispensable_:

| COSE type | Semantic counterpart | Retains source? |
|-----------|----------------------|-----------------|
| `CoseKey` | `PublicKey` (via `coseKey` / `toPublicKey()`) | Yes: a decoded key retains its COSE_Key, and `coseKey` returns it unchanged |
| `CoseKey` | `SymmetricKey` (via `toCoseKey()` / `toSymmetricKey()`) | No |
| `CoseAlgorithm` | `SignatureAlgorithm`, `MessageAuthenticationCode`, `Digest` (via `toCoseAlgorithm()` / `algorithm`) | No |
| `CoseSignatureValue` | `Signature` (the `signature` bytes of a `COSE_Sign1` or `COSE_Signature`; IEEE P1363 for ECDSA) | Yes: a decoded `Signature` retains it, and `coseBytes` returns the received bytes |
| `CoseSign1`, `CoseSign`, `CoseMac0` | none; these are COSE wire models | The received message (`raw`), byte-exact |
| `CoseHeader` implementations, `CoseHeaderWrapped`, `CborWebToken` | none; these are COSE wire models | No |

Signatures and public keys remember where they came from: a signature decoded from a COSE structure keeps its
`CoseSignatureValue`, and a public key decoded from a `CoseKey` keeps that COSE_Key ([COSE_Key](#cose_key)). Every
other decoded value forgets. What is kept as well is the received message itself, because signatures and MACs are
computed over its protected-header and payload bytes, and forwarding it must not lose a single parameter
([Protected-Header Retention](#protected-header-retention)).
[_Indispensable_](indispensable.md#semantic-data-classes-vs-representations) and
[Extensibility](extensibility.md#representations-and-encoding) explain how semantic types and representations relate.

## COSE_Key

A `CoseKey` is the COSE representation of a public key or a symmetric key. `coseKey` turns a `PublicKey` into one,
and `toPublicKey()` brings it back. EC2 keys on P-256, P-384 and P-521 and RSA keys are built in, ML-DSA keys arrive
as AKP keys with [`cosef-mldsa`](#ml-dsa), and any other key type needs a provider that claims it
([Keys as JWK and COSE_Key](extensibility.md#keys-as-jwk-and-cose_key)). Serialization goes through
`coseCompliantSerializer`.

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-key-from-key"
```

1. `coseKey` carries key type, curve and coordinates, and nothing else. A `kid`, an `alg` or key operations go in with `copy`.
2. Always use `coseCompliantSerializer` for COSE data structures.

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-key-to-key"
```

1. Throws an `UnsupportedCryptoException` if no provider converts the COSE_Key, for example because it is a symmetric key.

Like a JWK in _Indispensable Josef_, a COSE_Key stays with the key decoded from it, and `coseKey` hands it back instead
of computing a new one:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-key-retained"
```

1. `forwarded` is `received`, the very same instance, `kid` and all.

A key that never was a COSE_Key gets a fresh one with `kty` and its key parameters. An EC2 key that prefers point
compression is encoded with a compressed point, `y` being the sign bit.

### COSE Key Thumbprints

COSE has thumbprints, too. [RFC 9679](https://www.rfc-editor.org/rfc/rfc9679) hashes the required parameters of a
COSE_Key, deterministically encoded, with SHA-256. Like its JOSE cousin, the thumbprint ignores the `kid` and all other
metadata, which makes it a good `kid` itself:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-key-thumbprint"
```

1. The bare SHA-256 digest, 32 bytes.
2. The URI form of [RFC 9679 Section 5.7](https://www.rfc-editor.org/rfc/rfc9679#section-5.7): `urn:ietf:params:oauth:ckt:sha-256:` followed by the unpadded base64url encoding of the digest.
3. A COSE `kid` is a byte string, so the thumbprint goes in as it is.

The required parameters are `kty`, `crv`, `x` and `y` for EC2 keys, `kty`, `n` and `e` for RSA keys, `kty` and `k`
for symmetric keys, and `kty`, `alg` and `pub` for AKP keys
([RFC 9964 Section 6](https://www.rfc-editor.org/rfc/rfc9964#section-6)). `toMinimalCoseKey()` shows you what goes
into the hash. A compressed EC2 point is decompressed first, as
[RFC 9679 Section 4.2](https://www.rfc-editor.org/rfc/rfc9679#section-4.2) demands, so both forms of a key share one
thumbprint. Keys of any other type, and keys that lack a required parameter, have no thumbprint and throw an
`IllegalArgumentException`.

Symmetric keys, say for HMAC, are COSE_Keys too:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-key-symmetric"
```

1. The key operations are optional and tell a recipient what the key may be used for.

## Algorithm Mapping

COSE names its algorithms with integers, which is compact on the wire and opaque everywhere else. `CoseAlgorithm`
maps them to and from _Signum_'s algorithm types:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-alg-mapping"
```

1. `toCoseAlgorithm()` exists for signature algorithms, MACs, digests and symmetric encryption algorithms.
2. Signature and MAC algorithms carry their _Signum_ counterpart, so the mapping works in both directions.

Signature algorithms (`CoseAlgorithm.Signature`) come from registered `CoseSignatureAlgorithmProvider`s: the built-in
ECDSA and RSA algorithms, ML-DSA through [`cosef-mldsa`](#ml-dsa), and whatever third-party providers add
([JOSE and COSE](extensibility.md#jose-and-cose)). MAC, content encryption, hash and HPKE algorithms are a fixed set
([Current Limitations](extensibility.md#current-limitations)).
Algorithms are compared by identity, and since `CoseAlgorithm` and its families are open, a `when` over them needs an
`else` branch. `CoseKeyType`, `CoseEllipticCurve` and `CoseKeyOperation` are classes with companion constants and
`entries`, no longer enums.

Not every _Signum_ algorithm has a COSE identifier. `toCoseAlgorithm()` throws `UnsupportedCryptoException` for those,
such as RSA-PSS with non-default parameters, and decoding an unknown identifier throws a `SerializationException`.

## Header Models

A COSE structure has two header buckets: the protected header, which the signature or MAC covers, and the unprotected
header, which it does not. We don't guess which parameters your application needs. `CoseHeader` is an interface, and you
declare a serializable model with exactly the parameters you use. As in
[_Indispensable Josef_](indispensable-josef.md#custom-headers-and-typed-access), one model covers both buckets:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseHeaders.kt:cose-header-model"
```

1. `CoseHeader` defines the common parameters, all absent by default. Your model overrides the ones it uses.
2. Every parameter needs its COSE label, here `1` (`alg`). Kotlin does not inherit annotations from interfaces, so the label goes on your model.
3. Optional parameters default to `null` and stay out of the encoding.

Where a parameter goes is not part of the model. Everything is protected unless you name the labels to leave
unprotected when signing. `CoseHeaderWrapped` holds a header together with this placement, mirroring
`JwsHeaderWrapped`, and `EmptyCoseHeader` is the header with no parameters at all. Models can also carry private
parameters, with an integer or a text label:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseHeaders.kt:cose-header-buckets"
```

1. A private-use integer label.
2. Without a `@CborLabel`, the serial name is the text label.
3. The key ID only helps to select the key. The example below leaves it unprotected, so the signature does not cover it.

Signing and decoding check both buckets against RFC 9052, over **all** of their labels, including those your model does
not declare:

* no label appears twice, neither within a bucket nor across both;
* `crit` sits in the protected bucket only, and refers to parameters present there;
* `IV` and `Partial IV` never appear together.

Header labels are integers or text strings.

## COSE_Sign1

`CoseSigner` turns your header model and payload into a `COSE_Sign1`, signed by any _Signum_ `Signer`
([_Supreme_](supreme.md) has plenty):

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-create"
```

1. `sign1` splits the header into its buckets, builds the `Sig_structure` of [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052.html) (context `Signature1`) and signs it. The header's algorithm selects the signer.
2. The result is the CBOR encoding of the `COSE_Sign1`.

Verification goes the other way, and it rebuilds the signature input from the **received** structure:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-verify"
```

1. The type arguments are the header model and the payload type. Decoding verifies nothing.
2. COSE allows other kinds of algorithm in the `alg` header. For a COSE_Sign1, only a signature algorithm makes sense.
3. Throws `InvalidSignature` if the signature does not match.

!!! info
    You bring the public key. This module makes no trust decisions: which keys to trust is up to your application.

To move parameters into the unprotected bucket, name their labels:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-buckets"
```

1. The key ID (label 4) goes into the unprotected bucket, and everything else stays protected. Instead of header and labels, you can pass a `CoseHeaderWrapped`.
2. Decoding merges both buckets into one `AppHeader`. `unprotectedLabels` tells you which parameters were unprotected.

`sign1` also takes `externalAad`, and `detached = true` leaves the payload out of the structure. The created view then
holds the payload bytes you transport separately in `detachedPayload`, and verification needs
`signatureInput(detachedPayload = …)`. External AAD must be supplied for verification exactly as it was on creation.
An attached empty byte string stays attached, and detached payload bytes for an attached message are rejected.

&rarr; [COSE_Sign1 as a CWT](examples.md#cose_sign1-as-a-cwt) walks through the whole thing, with CWT claims and a
certificate in the protected header.

`CwtClaims` defines the common CWT claims, like `JwtPayload` does in _Indispensable Josef_. Implement it in your claims
model and narrow the `cwtClaims` property of your header model to that type. `CborWebToken` implements it as well.
Payloads that are not CWTs need not bother.

### Raw and Typed Views

Decoding takes two steps, and you can take them one at a time: the raw message needs no model at all, and the typed
view adds the header model and the payload type:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-raw-typed"
```

1. `CoseSign1.Raw` keeps the protected header and the payload as received bytes, and the unprotected header as a `CborRaw` ([Payloads of Unknown Structure](#payloads-of-unknown-structure)).
2. `typed` decodes the header and the payload. Its `raw` property is the message it was decoded from.

`Raw(bytes)` and `encodeToByteArray()` are byte-exact, for raw messages and typed views alike. A forwarded message keeps
its protected header, its payload and its unprotected header, including parameters your model does not declare, down
to their encoding.
Messages are written untagged, and an outer COSE tag (18, 17 or 98) is accepted when parsing. A new empty protected
header is written as an empty byte string. A received one is kept as it was, whether it arrived as an empty byte string
or as an encoded empty map. Either way, the signature or MAC covers it as an empty byte string, as
[RFC 9052 Section 4.4](https://www.rfc-editor.org/rfc/rfc9052.html#section-4.4) specifies.

`sign1(header, payload, payloadSerializer, headerSerializer, …)` and `typed(payloadSerializer, headerSerializer)` take
explicit serializers, in the same order as `JwsSigner` and `JwsFlattened.Raw.typed`. To embed a typed view in your own
serializable classes, `CoseTypedSerializerTemplate` creates its serializer from the header and payload serializers.

!!! warning "Embedded messages lose their unprotected-header bytes"
    Embedded inline in another serializable class (through `coseCompliantSerializer`), a COSE message is decoded and
    encoded by kotlinx-serialization, which cannot hand out or write the raw bytes of the unprotected header map. Its
    items are rebuilt one by one instead: CBOR tags inside the unprotected header are lost, and its encoding is
    normalized. The protected header and the payload stay byte-exact, so signatures and MACs still verify.

### Payloads of Unknown Structure

When signing, a `ByteArray` payload is used as it is, a `CborRaw` payload is written verbatim, and any other payload
is CBOR-encoded, wrapped in a byte string and tagged with 24. Re-serializing a typed view reuses the original payload
bytes rather than encoding the decoded value again.
For the date claims of your own CWT models, use `InstantLongSerializer`, which reads NumericDates both as integers and
as floating-point numbers.

Usually you know the payload type in advance. When you don't, decode the payload as `CborRaw`: a read-only view of a
single CBOR data item that keeps its exact bytes and all of its tags. Raw messages hold the unprotected header the same
way. Typed payloads decode deterministically: a byte string tagged with 24 (embedded CBOR, which is how `CoseSigner`
writes typed payloads) is unwrapped, anything else is decoded as it is. `CborRaw` shows you that tag instead of
guessing:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-payload-cborraw"
```

1. `CborRaw` has no default serializer: `CborRaw.ByteStringSerializer` reads the payload bytes as one CBOR data item, without assuming any structure. As in _Indispensable Josef_, the payload serializer comes first.
2. `payload` is `null` only for `nil`, that is, a detached payload. An empty byte string is something else and does not decode to `null`.
3. `tags` lists the tags of the data item, outermost first. `unwrapEmbedded()` parses the content of a tag-24 byte string.
4. Navigating the data item is plain Kotlin: `get` looks up map entries, `entries()` lists all of them in order (duplicates included), and `items()` lists array elements.

## COSE_Sign

A `COSE_Sign` carries several signatures over the same payload, each with its own header buckets. `CoseSigner` takes
all the signers it may choose from:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign-multi"
```

1. Each signature's algorithm (and key ID, if any) selects one of the signers. All selections are checked before the first signature is made. The body header is a `CoseHeaderWrapped` as well.
2. One `CoseHeaderWrapped` per signature. Body and signature headers must not share parameters.
3. The type arguments are the body header model, the signature header model, and the payload type. The signatures keep their order.
4. `signatureInput(index)` builds the `Sig_structure` with context `Signature` for the signature at `index`. `trustedKeys` are the signers' public keys.

All signatures share one serialization of the payload. And no, a `COSE_Sign` with a single signature is not a
`COSE_Sign1`: its signature input uses the context `Signature` and five elements, while `COSE_Sign1` uses `Signature1`
and four. The typed view interprets every signature when it is created, so a signature without an algorithm or with a
malformed encoding fails right there. The raw message stays available for inspection and forwarding.

### Key Selection

`CoseSigner` keeps every signer you register, several for the same algorithm included, and the algorithm and key ID
(`kid`) in the header select one. Signing with the wrong key is a mistake you notice too late, so the rules are strict:

* An exact key ID match beats signers without a key ID. Several exact matches are ambiguous.
* Without an exact match, a key ID is only accepted for a sole compatible signer that has no key ID of its own.
* Several compatible signers need a key ID that tells them apart.
* Unknown or conflicting key IDs are rejected before anything is signed.

A signer's key ID is `publicKey.coseKid` where available, and key IDs are compared by their bytes. `CoseMacCreator`
compares a supplied key ID with its own, if one is configured.

!!! info
    A key ID selects a key, nothing more. It is no trust anchor: whether a key is trusted is up to your application.

## Headers

Header parameters are properties of your header models. Content types, critical labels and certificate hashes have
types of their own, `CoseContentType`, `CoseHeaderLabel` and `CoseCertificateHash`, which bring their serializers along.
A few parameters deserve a closer look.

### x5chain

`x5chain` carries an ordered list of DER-encoded X.509 certificates, typically the signer's certificate and its
issuers:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseHeaders.kt:cose-header-x5chain-model"
```

1. `X5ChainSerializer` writes a single certificate as a byte string and a chain as an array of byte strings, as RFC 9360 requires, and reads both.
2. `x5t`, covered [below](#x5t).

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-header-x5chain"
```

1. Per RFC 9360, the first certificate is the one holding the key that signed the structure.

!!! warning "A decoded chain is not a validated chain"
    Decoding a header does **not** validate the chain. [_Indispensable PKIX_](indispensable-pkix.md#validation-interfaces)
    provides the interfaces to do that.

### x5t

`x5t` identifies a certificate by its hash, which is a lot smaller than embedding it:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-header-x5t"
```

1. The hash algorithm is a `CoseAlgorithm.Hash`, so it is also encoded as a COSE algorithm identifier.

`x5u`, a URL to fetch a certificate from, is available as `certificateUrl`. _Signum_ never fetches it for you: whom
your application talks to is your decision.

### crit

`crit` lists header labels a recipient **must** understand. A recipient that finds one it does not know must reject
the message. The list must not be empty, and it must refer to parameters present in the protected header:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseHeaders.kt:cose-header-crit-model"
```

1. `CriticalHeadersSerializer` rejects an empty list.

_Signum_ checks where `crit` sits and what it refers to, but only your application knows what the critical parameters
mean. So signing asks you to confirm every one of them, and after decoding, enforcing `crit` is your job:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-header-crit"
```

1. The labels your application understands.
2. Label 16 (`typ`) is present in this header, which is what RFC 9052 requires of every label listed in `crit`.
3. Signing fails unless `processCritical` accepts every critical label.
4. Reject received messages whose critical parameters you do not understand.

## Protected-Header Retention

Signatures and MACs cover the protected header **as the sender encoded it**
([RFC 9052, Section 4.4](https://www.rfc-editor.org/rfc/rfc9052.html#section-4.4)). Two encoders may write the very
same header with its entries in a different order, so re-encoding a parsed header does not necessarily reproduce the
signed bytes. That is why _Signum_ keeps the received bytes of the protected header (`raw.plainProtectedHeader`) next to
the parsed header, and uses them to rebuild the signature or MAC input, for serialization, and for equality.

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-raw-protected-header"
```

1. `foreignBytes` holds a `COSE_Sign1` written by a sender that encodes its protected header differently from _Signum_ (entries in a different order).
2. The bytes exactly as they were transferred.
3. `publicKey` is the sender's public key. The cast assumes a signature algorithm; check it as shown in [COSE_Sign1](#cose_sign1).
4. Verification runs over the received bytes, not over a re-encoding of the parsed header.
5. Forwarding the structure writes the received bytes unchanged.
6. This example runs as part of _Signum_'s test suite, which is why it asserts. Production code has no use for this line.

!!! warning "Don't re-encode the protected header"
    **Never** build the signature input by re-encoding `protectedHeader` yourself. It only verifies for senders that
    happen to encode their headers exactly like _Signum_ does. Use `signatureInput()` (or `macInput()`) on the received
    structure.

## COSE_Mac0

`COSE_Mac0` is `COSE_Sign1`'s symmetric sibling: a MAC instead of a signature. `CoseMacCreator` takes the MAC
algorithm and the key, and its `mac0` function creates the structure from a header and its placement. On the receiving
end, decode the bytes as `CoseMac0`, recompute the tag over `macInput()` and compare. Use the algorithm and key you
trust, not the ones the message names, and check the tag before you touch the content.

&rarr; [COSE_Mac0](examples.md#cose_mac0) shows the complete flow.

!!! note
    _Signum_ has no public constant-time comparison for MAC tags, and the example compares tags with `contentEquals`.
    In production, compare tags in constant time, using what your platform or crypto library provides.

## ML-DSA

Post-quantum COSE is one dependency away. `at.asitplus.signum:cosef-mldsa:<mldsaVersion>` adds the ML-DSA algorithms
of [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964): ML-DSA-65 (`-49`) and ML-DSA-87 (`-50`), as
`CoseAlgorithm.Signature.ML_DSA_65` and `ML_DSA_87` (extension properties imported from
`at.asitplus.signum.indispensable.cosef.mldsa`). It bridges _Indispensable Cosef_ and _Indispensable ML-DSA_ and
carries the ML-DSA version ([ML-DSA](mldsa.md#using-it-in-your-projects)). Signing and verifying also need
`supreme-mldsa`.

```kotlin
--8<-- "at/asitplus/signum/examples/cosefmldsa/MlDsaCoseExample.kt:cosef-mldsa-install"
```

1. ML-DSA signing and verification, courtesy of `supreme-mldsa`.
2. Registers the ML-DSA COSE algorithms and the AKP key format. **Nothing installs them implicitly, not even for applications that only verify:** until this call, `-49` and `-50` are unknown algorithms, and decoding them fails. Make both calls at startup, before other threads use _Signum_, because registration must not run concurrently with lookups ([Threads and Late Registration](extensibility.md#threads-and-late-registration)).

```kotlin
--8<-- "at/asitplus/signum/examples/cosefmldsa/MlDsaCoseExample.kt:cosef-mldsa-sign"
```

1. ML-DSA signers map to their COSE algorithm, exactly like ECDSA and RSA signers. `AlgHeader` is a minimal header model with nothing but `alg`.
2. Decoding checks that the signature has exactly the length of its parameter set.
3. This example runs as part of _Signum_'s test suite, which is why it asserts. Verification throws `InvalidSignature` if the signature does not match.

ML-DSA-44 (`-48`) is not supported: a COSE structure carrying it is rejected like any other unknown algorithm.

ML-DSA keys travel as COSE_Keys, too, of the AKP key type (`kty` 7) of
[RFC 9964 Section 3](https://www.rfc-editor.org/rfc/rfc9964#section-3). It carries the raw public key in `pub`
(label -1) and always names its algorithm in `alg`. The bridge converts them in both directions:

```kotlin
--8<-- "at/asitplus/signum/examples/cosefmldsa/MlDsaCoseExample.kt:cosef-mldsa-akp"
```

1. `{1: 7, 3: -50, -1: h'…'}`: AKP, ML-DSA-87 and the raw public key, all 2592 bytes of it.
2. The COSE Key Thumbprint of an AKP key covers `kty`, `alg` and `pub` ([RFC 9964 Section 6](https://www.rfc-editor.org/rfc/rfc9964#section-6)), which makes it a fine `kid`. The example keys of RFC 9964 use it exactly that way.
3. The bridge claims AKP keys whose `alg` is an ML-DSA algorithm and turns them into `MlDsaPublicKey`s, with the `kid` as `coseKid`.

!!! warning "Private AKP keys do not decode"
    _Signum_ does public AKP keys only. A COSE_Key that carries a private key (`priv`, label -2) fails to decode with a
    `SerializationException`, and so do the example keys of RFC 9964 Appendix A.2 as published, because they carry one.
    Drop `priv`, and they decode.

## Migrating

Header models with explicit placement replace `CoseSigned`, `CoseMac` and the `CoseHeader` data class of earlier
versions. The [migration guide](migration.md#cose-indispensable-cosef) puts the old and the new API side by side.

## Examples

&rarr; [COSE_Sign1 as a CWT](examples.md#cose_sign1-as-a-cwt): CWT claims and `x5chain` in the protected header; sign, serialize, verify<br>
&rarr; [COSE_Mac0](examples.md#cose_mac0): the same flow with an HMAC key

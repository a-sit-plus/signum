![Indispensable Cosef](assets/indispensable-cosef-large.png)


# Indispensable COSE Data Structures

_Indispensable Cosef_ does for COSE what _Indispensable Josef_ does for JOSE: data types, algorithm identifiers and
spec-compliant CBOR serialization through kotlinx.serialization and `coseCompliantSerializer`. Everything connects to
_Indispensable_: a [COSE_Key](#cose_key) converts to a `PublicKey` and back, and a
[`CoseAlgorithm`](#algorithm-mapping) maps to a `SignatureAlgorithm`.

You bring your own header models and decide which parameters are protected and which are not
([Header Models](#header-models)). `CoseSigner` and `CoseMacCreator` create
[`COSE_Sign1`](#cose_sign1), [`COSE_Sign`](#cose_sign) and [`COSE_Mac0`](#cose_mac0). Received messages keep the
exact bytes that signatures and MACs cover, unknown parameters included, and typed views sit on top
([Raw and Typed Views](#raw-and-typed-views)).

<div id="kxs-limitations" markdown>

!!! warning "kotlinx.serialization has no structured CBOR"
    The CBOR format of kotlinx.serialization (kxs) hands a serializer only a `Decoder`. The serializer never sees the
    bytes or the tags, because the decoder consumes them before it gets to the item. The fix,
    [pull request #3036 "Structured CBOR"](https://github.com/Kotlin/kotlinx.serialization/pull/3036), was opened in
    July 2025 and merged into a feature branch in June 2026. No release has shipped it since.

    So behind `coseCompliantSerializer` sits a format of our own, `StructuredCose`. kxs still does the decoding and
    encoding, and `StructuredCose` gives every `CborRaw` its exact bytes, tags included, at any depth. That costs time:
    every input is parsed twice.

    The public API knows `coseCompliantSerializer` only as a `BinaryFormat`, not as a `Cbor` and not as a
    `StructuredCose`. That is deliberate: once a kxs release ships structured CBOR, we switch to it, and your code does
    not notice.

    **If you would rather have this fixed where it belongs, upvote
    [issue #2975](https://github.com/Kotlin/kotlinx.serialization/issues/2975) and join
    [discussion #3165](https://github.com/Kotlin/kotlinx.serialization/discussions/3165).**

    A plain `Cbor` cannot see the bytes, so it refuses `CborRaw` values and COSE messages outright rather than quietly
    mangling them. `StructuredCose` delegates to kxs, so every kxs upgrade risks a breaking change that
    we must review by hand. A test pins the kxs members we delegate, so an upgrade that adds one fails our build
    before it reaches you. Upgrade kxs ahead of us at your own risk.

    One more kxs quirk remains visible: for a nullable property, kxs reads an empty map (`A0`) the same way as
    `null`. A model whose optional map-valued property arrives as `{}` therefore decodes it as absent.

</div>

!!! tip
    The [API docs](dokka/indispensable-cosef/index.html) list every COSE data type this module has to offer.


## Using it in your Projects

_Indispensable Cosef_ is built for [Kotlin Multiplatform](https://kotlinlang.org/docs/multiplatform.html) and runs on
every target of the data modules: the JVM, Android, the Apple platforms, JavaScript and Wasm, Linux, Windows (MinGW)
and Android native. The [feature matrix](features.md#targets) has the details.

Add `at.asitplus.signum:indispensable-cosef:<indispensableVersion>` to your dependencies (the latest release is in the
[overview](overview.md#using-it-in-your-projects)), and you are good to go, as far as parsing and serializing are
concerned. Signing, verifying and MACs need an operation provider such as [_Supreme_](supreme.md), which you add
yourself: it does not come along transitively.

!!! tip "Extensible by design"
    Third-party libraries can add signature schemes, digests and other building blocks that work with the rest of
    _Signum_ the same way as the built-in ones. [Extensibility](extensibility.md) explains how, and the
    [cursory signature scheme](examples.md#bring-your-own-signature-scheme) walks through a complete one.
    COSE signature algorithms come from providers, so a third-party scheme brings its own
    `CoseSignatureAlgorithmProvider` ([JOSE and COSE](extensibility.md#jose-and-cose)). The other COSE algorithms are a
    fixed set **in this release** ([Current Limitations](extensibility.md#current-limitations)).

## Semantic Types and Representations

_Indispensable Cosef_ is a pure wire-format layer. Its data classes *are* the representations, and they map to the
semantic types of _Indispensable_:

| COSE type | Semantic counterpart | Retains source? |
|-----------|----------------------|-----------------|
| `CoseKey` | `PublicKey` (via `coseKey` / `toPublicKey()`) | Yes: a decoded key retains its COSE_Key, and `coseKey` returns it unchanged |
| `CoseKey` | `SymmetricKey` (via `toCoseKey()` / `toSymmetricKey()`) | No |
| `CoseKeySet` | none; a list of `CoseKey`s | No |
| `CoseAlgorithm` | `SignatureAlgorithm`, `MessageAuthenticationCode`, `SymmetricEncryptionAlgorithm`, `Digest` (via `toCoseAlgorithm()` / `algorithm`, `digest` for hashes) | No |
| `CoseSignatureValue` | `Signature` (the `signature` bytes of a `COSE_Sign1` or `COSE_Signature`; IEEE P1363 for ECDSA) | Yes: a decoded `Signature` retains it, and `coseBytes` returns the received bytes |
| `CoseSign1`, `CoseSign`, `CoseMac0` | none; these are COSE wire models | The received message (`raw`, a `CoseRaw`): the authenticated bytes verbatim, the unprotected header as received |
| `CoseHeader` and `CwtClaims` implementations, `CoseHeaderWrapped` | none; these are COSE wire models | No |

Signatures and public keys remember where they came from: a signature decoded from a COSE structure keeps its
`CoseSignatureValue`, and a public key decoded from a `CoseKey` keeps that COSE_Key ([COSE_Key](#cose_key)). Other
decoded values do not. Received messages are kept as well, because signatures and MACs are computed over their
protected-header and payload bytes, and re-encoding a message must not drop any of its parameters
([Protected-Header Retention](#protected-header-retention)).
[_Indispensable_](indispensable.md#semantic-data-classes-vs-representations) and
[Extensibility](extensibility.md#representations-and-encoding) explain how semantic types and representations relate.

## COSE_Key

A `CoseKey` is the COSE representation of a public key or a symmetric key. `coseKey` turns a `PublicKey` into one,
and `toPublicKey()` brings it back. EC2 keys on P-256, P-384 and P-521 and RSA keys are built in, ML-DSA keys arrive
as AKP keys with [`cosef-mldsa`](#ml-dsa), and any other key type needs a provider that claims it
([Keys as JWK and COSE_Key](extensibility.md#keys-as-jwk-and-cose_key)). OKP keys (Ed25519, Ed448 and the like,
RFC 9053 Section 7.2) are such a key type: `CoseKey` reads and writes them as `CoseKeyType.OKP` with
`CoseKeyParams.OkpParams`, their `crv` as a `CoseEllipticCurve.UNKNOWN`, but only a provider turns them into public
keys. Serialization absolutely has to go
through `coseCompliantSerializer`, due to
[current limitations of kotlinx.serialization](#kxs-limitations). A `CoseKey` holds public and symmetric keys only, and
decoding keeps what it can name and drops the rest ([Unknown Values](#unknown-values)).

The `curve` of EC2 key parameters is the `crv` wire value, a `CoseEllipticCurve` (`P256`, `P384`, `P521`, or an
`UNKNOWN` that keeps the integer), not the curve itself. `toEcCurve()` gives you the `ECCurve`.

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-key-from-key"
```

1. `coseKey` only sets the key type, curve and coordinates. A `kid`, an `alg` or key operations go in with `copy`.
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

1. `forwarded` is `received`, the same instance, including its `kid`.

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

The required parameters are `kty`, `crv` and `x` for OKP keys, `kty`, `crv`, `x` and `y` for EC2 keys, `kty`, `n`
and `e` for RSA keys, `kty` and `k` for symmetric keys
([RFC 9679 Section 4](https://www.rfc-editor.org/rfc/rfc9679#section-4)), and `kty`, `alg` and `pub` for AKP keys
([RFC 9964 Section 6](https://www.rfc-editor.org/rfc/rfc9964#section-6)). `toMinimalCoseKey()` shows you what goes
into the hash. A compressed EC2 point is decompressed first, as
[RFC 9679 Section 4.2](https://www.rfc-editor.org/rfc/rfc9679#section-4.2) demands, so both forms of a key share one
thumbprint. Keys of any other type, and keys that lack a required parameter, have no thumbprint and throw an
`IllegalArgumentException`. A compressed EC2 key on a curve we do not know cannot be decompressed, so it throws an
`UnsupportedCryptoException`.

Symmetric keys, say for HMAC, are COSE_Keys too:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-key-symmetric"
```

1. The key operations are optional and tell a recipient what the key may be used for.

Encryption keys convert with `toCoseKey()`, which names the COSE algorithm of AES-GCM and ChaCha20-Poly1305 keys as
`alg`. For any other `SymmetricKey`, `toCoseKey()` throws an `UnsupportedCryptoException`, unless you pass one of these
algorithms as the named `algorithm` argument. If your key is meant for something else, construct the `CoseKey` yourself,
with `CoseKeyParams.SymmKeyParams` and the `alg` your protocol asks for. Keys with a dedicated MAC key do not convert at
all. The COSE key carries the secret key, so the conversion requires the `SecretExposure` opt-in.

`operations` is a set, so a key operation listed twice counts once. COSE allows text strings next to the registered
integers, and a value we do not know survives decoding as a `CoseKeyOperation.UNKNOWN` with its `identifier`.

## COSE_KeySet

`CoseKeySet` is the COSE counterpart of a JWK Set: a COSE_KeySet
([RFC 9052 Section 7](https://www.rfc-editor.org/rfc/rfc9052.html#section-7)) holds a list of `CoseKey`s in its `keys`
member. Picking a key by `kid` is up to you. Encode and decode it with `coseCompliantSerializer`:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-key-set"
```

1. `previousKey` and `currentKey` are public keys. Each goes in with its own `kid`, so that a recipient can tell them apart.
2. A received set decodes every key as a `CoseKey` does, and fails as a whole if one of them is malformed.
3. Pick by `kid`. COSE key IDs are byte strings, so compare them with `contentEquals`. A key of a type we do not know stays in the set, and its `toPublicKey()` throws.

!!! warning "A published key set is public"
    A key set you publish must only contain **public** keys. Symmetric COSE_Keys carry the secret key itself.

A received set may hold keys you cannot use, and it does not sort them out for you
([Key Sets Keep What They Cannot Use](#key-sets-keep-what-they-cannot-use)).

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
an `UNKNOWN` subclass, no longer enums.

Not every _Signum_ algorithm has a COSE identifier. `toCoseAlgorithm()` throws `UnsupportedCryptoException` for those,
such as RSA-PSS with non-default parameters. In the other direction, an unknown identifier in a header `alg` throws a
`SerializationException`, while the `alg` of a `CoseKey` is more forgiving and keeps it as `CoseAlgorithm.UNKNOWN`.  
COSE identifiers are integers or text strings, so `identifier` is a `CoseIdentifier`. The known families also offer
the integer as `coseValue`. Unlike the known algorithms, `UNKNOWN` compares by its identifier, so a COSE_Key with an
`alg` nobody registered still equals itself after a round trip. [Unknown Values](#unknown-values) lists what happens
to everything else we do not know.

## Header Models

A COSE structure has two header buckets: the protected header, which the signature or MAC covers, and the unprotected
header, which it does not. We don't guess which parameters your application needs. `CoseHeader` is an interface, and you
declare a serializable model with the parameters you use. As in
[_Indispensable Josef_](indispensable-josef.md#custom-headers-and-typed-access), one model covers both buckets:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseHeaders.kt:cose-header-model"
```

1. `CoseHeader` defines the common parameters, all absent by default. Your model overrides the ones it uses.
2. Every parameter needs its COSE label, here `1` (`alg`). Kotlin does not inherit annotations from interfaces, so the label goes on your model.
3. Optional parameters default to `null` and stay out of the encoding.

`CoseHeader` names its parameters after `JwsHeader` (`keyId`, `crit`, …), and `CoseHeader.Labels` has their labels as
constants, should you prefer `CoseHeader.Labels.ALGORITHM` to a bare `1`.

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

Header labels are integers or text strings, and never both for one parameter. A parameter with a `@CborLabel` answers
to that integer only. kotlinx.serialization would also accept its serial name as a text key, so an unprotected `"typ"`
could stand in for a protected `16`. COSE treats the two as different labels, and so do we: decoding fails instead.
The same holds for maps inside header values and payloads, which also never hold a key twice.

## COSE_Sign1

`CoseSigner` turns your header model and payload into a `COSE_Sign1`, signed by any _Signum_ `Signer`
([_Supreme_](supreme.md) has plenty):

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-create"
```

1. `sign1` splits the header into its buckets, builds the `Sig_structure` of [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052.html) (context `Signature1`) and signs it. The header's algorithm selects the signer.
2. The result is the CBOR encoding of the `COSE_Sign1`.

Like `JwsSigner`, `CoseSigner` maps every signer's algorithm to COSE when you construct it, and refuses a signer whose
algorithm has no COSE identifier with an `UnsupportedCryptoException`. Better at construction than halfway through
signing. One difference to JOSE: JWS ties `ES256` to P-256, but COSE's generic `ES256` names no curve.
[RFC 9053 Section 2.1](https://www.rfc-editor.org/rfc/rfc9053.html#section-2.1) only suggests pairing SHA-256 with
P-256, and _Signum_ accepts SHA-256 ECDSA keys on any curve for it. COSE leaves the curve binding to `ESP256`.

Verification goes the other way, and it rebuilds the signature input from the **received** structure:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-verify"
```

1. The type arguments are the header model and the payload type. Decoding verifies nothing.
2. As in the JOSE examples, the algorithm you accept is fixed in code: `ESP384`, ECDSA with SHA-384 on P-384. Your trusted key already rules out most of what a message could name, and the check also keeps out weaker algorithms for the same key, such as the generic `ES256`.
3. Throws `InvalidSignature` if the signature does not match.

!!! info
    You bring the public key. This module makes no trust decisions: which keys to trust is up to your application.

Whatever goes wrong while decoding a message, you get a `SerializationException`, with the original exception as its
cause. That includes exceptions thrown by your own header and payload serializers, so one `catch` covers them all. The
one exception that passes unchanged is `UnsupportedCryptoException`, which says "nobody supports this", not "this is
malformed".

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

!!! tip "CWT claims, certificate, signature and verification in one example"
    A full example, with CWT claims and a certificate in the protected header, can be found at
    [COSE_Sign1 with CWT Claims](examples.md#cose_sign1-with-cwt-claims).

A CWT in the sense of [RFC 8392](https://www.rfc-editor.org/rfc/rfc8392.html) carries its claims in the payload. The
payload has to be the encoded claims map itself, so encode your claims model with `coseCompliantSerializer` and pass the
resulting `ByteArray` to `sign1`. A model passed directly is wrapped in CBOR tag 24.

`CwtClaims` defines the common CWT claims, like `JwtPayload` does in _Indispensable Josef_. We do not ship a claim set
of our own: implement `CwtClaims` in your claims model, with the claims your protocol uses, and narrow the
`cwtClaims` property of your header model to that type. Annotations are not inherited, so every claim needs its key,
and `CwtClaimKeys` has the keys of the IANA-registered claims and confirmation methods, grouped by specification.
Serializers are not inherited either. `aud` may be a single text string or an array of them
([RFC 8392 Section 3.1.3](https://www.rfc-editor.org/rfc/rfc8392.html#section-3.1.3)), so `audience` is a list, and
your override needs `@Serializable(with = CwtAudienceSerializer::class)` to read both forms. The time claims need
`InstantLongSerializer`, which reads NumericDates both as integers and as floating-point numbers. Payloads that are
not CWTs need not bother.

### Raw and Typed Views

Decoding takes two steps, and you can take them one at a time: the raw message needs no model at all, and the typed
view adds the header model and the payload type:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-raw-typed"
```

1. `CoseSign1.Raw` keeps the protected header and the payload as received bytes, and the unprotected header as a `CborRaw` ([Payloads of Unknown Structure](#payloads-of-unknown-structure)).
2. `typed` decodes the header and the payload. Its `raw` property is the message it was decoded from.

What is signed stays verbatim, for raw messages and typed views alike: the protected header, the payload and the
signature or MAC tag come out of `encodeToByteArray()` as they went into `Raw(bytes)`. The unprotected header is
written as it arrived, including parameters your model does not declare and any indefinite lengths.

Everything else round-trips to an equal message, not necessarily to the same bytes. The outer array gets a definite
length, and a byte string the sender chunked comes out in one piece. No signature covers any of that, so the
re-encoded message verifies like the original. If you need to forward a message byte for byte, send the bytes you
received. A decoded message does not keep a copy of them, since that would double its size.

The outer COSE tag (18, 17 or 98) is not kept either. Whether to tag is up to the application profile
([RFC 9052 Section 2](https://www.rfc-editor.org/rfc/rfc9052.html#section-2)), and no signature covers it, so messages
are written untagged, received ones included. If your profile wants the tag, ask for it with
`encodeToByteArray(tagged = true)`. In your own classes, `@ValueTags(18u)` on the property does the same.
`CoseSign1.CBOR_TAG`, `CoseMac0.CBOR_TAG` and `CoseSign.CBOR_TAG` hold the tag numbers.

The tag is also the only thing that tells the three kinds of message apart. `CoseSign1.Raw`, `CoseMac0.Raw` and
`CoseSign.Raw` share the sealed base `CoseRaw`, and decoding a `CoseRaw` (`CoseRawSerializer`) picks the type by the
outer tag, like `JwsRaw` picks the JWS serialization by its shape. An untagged message is rejected: it could be
anything, and we don't guess. If you know what you expect, decode that type directly. For the same reason,
`CoseRawSerializer` always writes the tag, so that it can read its own output.

A new empty protected header is written as an empty byte string. A received one is kept as it was, whether it
arrived as an empty byte string or as an encoded empty map. Either way, the signature or MAC covers it as an empty byte string, as
[RFC 9052 Section 4.4](https://www.rfc-editor.org/rfc/rfc9052.html#section-4.4) specifies.

`sign1(header, payload, payloadSerializer, headerSerializer, …)` and `typed(payloadSerializer, headerSerializer)` take
explicit serializers, in the same order as `JwsSigner` and `JwsFlattened.Raw.typed`. As in _Indispensable Josef_,
`typed` is an extension function, so outside the package it needs an import:
`at.asitplus.signum.indispensable.cosef.typed`. To embed a typed view in your own serializable classes,
`CoseTypedSerializerTemplate` creates its serializer from the header and payload serializers.

Embedded in your own serializable classes, raw values behave the same, as long as you encode and decode with
`coseCompliantSerializer`:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-structured-embedded"
```

1. A `COSE_Sign1` inside your own class, its unprotected header carrying a tagged parameter.
2. Decoding and re-encoding through `coseCompliantSerializer` keeps the tagged parameter. This message arrived untagged and with definite lengths, so here the whole message comes back byte for byte.

!!! warning "COSE structures need `coseCompliantSerializer`"
    A COSE message, a `CoseKey`, a `CoseKeySet` or any `CborRaw` in your own class keeps its bytes through
    `coseCompliantSerializer`, as described above, which also checks a message the same way as `Raw(bytes)`. A plain
    `Cbor` sees neither the received bytes nor the tags, so it throws a `SerializationException` naming
    `coseCompliantSerializer`. (A `CoseKey` or `CoseKeySet` still encodes there.)

    Your own types without `CborRaw` inside are fine under a plain `Cbor`. Where an API insists on a `Cbor`, configure
    one yourself: `coseCompliantSerializer` is no `Cbor`, and does not hand one out.

### Payloads of Unknown Structure

When signing, a `ByteArray` payload is used as it is, a `CborRaw` payload is written verbatim, and any other payload
is CBOR-encoded, wrapped in a byte string and tagged with 24. Re-serializing a typed view reuses the original payload
bytes rather than encoding the decoded value again.

Usually you know the payload type in advance. When you don't, decode the payload as `CborRaw`: a read-only view of a
single CBOR data item that keeps its exact bytes and all of its tags. Raw messages hold the unprotected header the same
way. Typed payloads decode deterministically: a byte string tagged with 24 (embedded CBOR, which is how `CoseSigner`
writes typed payloads) is unwrapped, anything else is decoded as it is. `CborRaw` shows you that tag instead of
guessing:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-payload-cborraw"
```

1. `CborRaw` has no default serializer: `CborRaw.ByteStringSerializer` reads the payload bytes as one CBOR data item, without assuming any structure. As in _Indispensable Josef_, the payload serializer comes first.
2. `payload` is `null` only for `nil`, that is, a detached payload. An empty byte string is not `nil`, and it does not decode as a `CborRaw` either, because it holds no data item.
3. `unwrapEmbeddedOrNull()` parses the content of a tag-24 byte string and returns `null` for any other item. To look at the tags yourself, `tags` lists them, outermost first.
4. Navigating the data item is plain Kotlin: `get` looks up map entries, `entries()` lists all of them in order, and `items()` lists array elements. A map never holds a key twice: decoding rejects that, as RFC 8949 Section 5.6 asks.

`CborRaw` builds nothing from scratch, with two exceptions that only wrap an item you already have. `tagged(tag)` puts
a tag in front of it, and `embedded()` wraps it as `24(<< … >>)`, the reverse of `unwrapEmbedded()`. Both write the
shortest heads and leave the item's own bytes alone. They fill a gap in kotlinx.serialization, which cannot tag a
value at the top level: a CWT published with tag 61
([RFC 8392, Section 6](https://www.rfc-editor.org/rfc/rfc8392.html#section-6)), for example, or the embedded
structures ISO/IEC 18013-5 signs and hashes. For the tag of a COSE message itself,
`encodeToByteArray(tagged = true)` is shorter. The [migration guide](migration.md#tags-and-embedded-items) shows both.

A `CborRaw` property of your own class names its serializer. `CborRaw.InlineSerializer` keeps the data item in place,
byte-exact under `coseCompliantSerializer` and refused by any other format. `CborRaw.ByteStringSerializer` wraps it in a
byte string, as payloads are.

### What Decoding Keeps in Memory

A decoded message holds its protected header, payload and signature (or tag) as byte arrays, and its unprotected
header as a `CborRaw`, so it takes up about as much memory as the encoded message. Decoding parses your input in place
and copies only what it keeps, so your input array is yours again as soon as decoding returns.

A `CborRaw` owns its bytes as well. Its accessors (`items()`, `entries()`, `get`, `untagged`) hand you a
copy of the child, so walking a deeply nested item by hand copies it once per level you step into. If you need the
whole structure, decode it into a model instead: serializers copy each value once.

Decoding needs stack as well. kotlinx.serialization decodes nested items recursively, so nesting that passes the
[256-level limit](indispensable.md#decoding-untrusted-input) can still overflow a small thread stack. We test 64 levels
on every target with its default stack size, which is 512 KB on Apple background threads. If you accept deeper
nesting from untrusted sources, decode on a thread with a larger stack.

## COSE_Sign

A `COSE_Sign` carries several signatures over the same payload, each with its own header buckets. `CoseSigner` takes
all the signers it may choose from:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign-multi"
```

1. Each signature's algorithm (and key ID, if any) selects one of the signers. All selections are checked before the first signature is made. The body header is a `CoseHeaderWrapped` as well.
2. One `CoseHeaderWrapped` per signature, each naming the algorithm that selects its signer.
3. The type arguments are the body header model, the signature header model, and the payload type. The signatures keep their order.
4. `trusted` pairs each signature with the algorithm and public key you expect for it, so the message only has to agree with your code.
5. `signatureInput(index)` builds the `Sig_structure` with context `Signature` for the signature at `index`.

All signatures share one serialization of the payload. And no, a `COSE_Sign` with a single signature is not a
`COSE_Sign1`: its signature input uses the context `Signature` and five elements, while `COSE_Sign1` uses `Signature1`
and four. The typed view interprets every signature when it is created, so a signature fails right there if its
encoding is malformed, or if neither its own header nor the body's protected bucket names an algorithm. An algorithm
in the body's unprotected bucket does not count, because no signature covers it. The raw message stays available for inspection and forwarding.

Zero signatures is not a `COSE_Sign` either: [RFC 9052 Section 4.1](https://www.rfc-editor.org/rfc/rfc9052.html#section-4.1)
demands at least one, and `CoseSign.Raw` rejects an empty `signatures` array with a `SerializationException`.

### Key Selection

`CoseSigner` keeps every signer you register, several for the same algorithm included, and the algorithm and key ID
(`keyId`, `kid` on the wire) in the header select one. Signing with the wrong key is a mistake you notice too late, so
the rules are strict:

* An exact key ID match beats signers without a key ID. Several exact matches are ambiguous.
* Without an exact match, a key ID is only accepted for a sole compatible signer that has no key ID of its own.
* Several compatible signers need a key ID that tells them apart.
* Unknown or conflicting key IDs are rejected before anything is signed.

A signer's key ID is `publicKey.coseKid` where available, and key IDs are compared by their bytes. `CoseMacCreator`
compares a supplied key ID with its own, if one is configured.

!!! info
    A key ID only selects a key. It is no trust anchor: whether a key is trusted is up to your application.

## Headers

Header parameters are properties of your header models. Content types, critical labels and certificate hashes have
types of their own, `CoseContentType`, `CoseIdentifier` and `CoseCertificateHash`, which bring their serializers along.
`typ` is a `CoseContentType`, too: both it and the content type are either a media type or a CoAP content format.
A few parameters deserve a closer look.

### x5chain

`x5chain` carries an ordered list of DER-encoded X.509 certificates, typically the signer's certificate and its
issuers. The header holds them as DER bytes, and `CertificateChain(chain)` parses them when you need them. So a
malformed certificate does not stop you from decoding the message, and you pay for parsing only when you need the
chain.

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
([RFC 9052, Section 4.4](https://www.rfc-editor.org/rfc/rfc9052.html#section-4.4)). Two encoders may write the same
header with its entries in a different order, so re-encoding a parsed header does not necessarily reproduce the
signed bytes. That is why _Signum_ keeps the received bytes of the protected header (`raw.plainProtectedHeader`) next to
the parsed header, and uses them to rebuild the signature or MAC input, for serialization, and for equality.

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-raw-protected-header"
```

1. `foreignBytes` holds a `COSE_Sign1` written by a sender that encodes its protected header differently from _Signum_ (entries in a different order).
2. The bytes exactly as they were transferred.
3. `publicKey` is the sender's public key, and `ESP384` the algorithm you expect from them, checked as in [COSE_Sign1](#cose_sign1).
4. Verification runs over the received bytes, not over a re-encoding of the parsed header.
5. Re-encoding writes the received protected header bytes unchanged, and the payload and signature with them. This sender used definite lengths and no tag, so here the whole message comes back byte for byte.
6. This example runs as part of _Signum_'s test suite, which is why it asserts. Production code has no use for this line.

!!! warning "Don't re-encode the protected header"
    **Never** build the signature input by re-encoding `protectedHeader` yourself. It only verifies for senders that
    happen to encode their headers exactly like _Signum_ does. Use `signatureInput()` (or `macInput()`) on the received
    structure.

## COSE_Mac0

`COSE_Mac0` is `COSE_Sign1`'s symmetric sibling: a MAC instead of a signature. `CoseMacCreator` takes the MAC
algorithm and the key, and its `mac0` function creates the structure from a header and its placement. On the receiving
end, decode the bytes as `CoseMac0`, recompute the tag over `macInput()` and compare it with `tag`. Use the algorithm
and key you trust, not the ones the message names, and check the tag before you touch the content. The raw message
`CoseMac0.Raw` holds the received tag bytes as `plainTag`, next to `plainProtectedHeader` and `plainPayload`.

!!! tip "A complete COSE_Mac0: create, serialize and verify with an HMAC key"
    A full example can be found at [COSE_Mac0](examples.md#cose_mac0).

!!! note
    _Signum_ has no public constant-time comparison for MAC tags, and the example compares tags with `contentEquals`.
    In production, compare tags in constant time, using what your platform or crypto library provides.

## Unknown Values

COSE says less than JOSE about things you do not understand, but it points the same way. A COSE_Key may carry
parameters besides the registered ones (its CDDL ends in `* label => values`), and a key set must cope with a key that
is malformed or that nobody understands ([RFC 9052 Section 7](https://www.rfc-editor.org/rfc/rfc9052.html#section-7)).
The exceptions are the values you cannot process a message without: its `alg`, and every parameter listed in `crit`
([RFC 9052 Section 3.1](https://www.rfc-editor.org/rfc/rfc9052.html#section-3.1)).

COSE adds a twist of its own: most identifiers are `int / tstr`. The IANA registries hand out integers, but a text
string in `alg` or `key_ops` is perfectly valid COSE. Nobody registered it, that's all. So a text string counts as
unknown, and a `CoseIdentifier` keeps either kind (`Numeric` or `Text`).

"Ignore" means "do not act on it", not "forget it was ever there". _Indispensable Cosef_ does not always make that
distinction, and where it does not, [_Indispensable Josef_](indispensable-josef.md#unknown-values) does not either. We
kept the two consistent, limitations included, so you only have to learn the rules once. This is what an unknown value
turns into:

<div class="sg-table-fill" markdown>

| Where | An unknown value becomes | Written back |
|-------|--------------------------|--------------|
| COSE_Key `alg` | `CoseAlgorithm.UNKNOWN`, with its identifier | yes |
| COSE_Key `key_ops` | `CoseKeyOperation.UNKNOWN`, with its identifier; duplicates merge | yes |
| COSE_Key `kty` | `CoseKeyType.UNKNOWN`, with its integer; the key parameters are dropped | yes, without the key parameters |
| COSE_Key `crv` | `CoseEllipticCurve.UNKNOWN`, with its integer | yes |
| COSE_Key text `kty` or `crv` | `null`, and for `kty` the key parameters are dropped | **no** |
| any other COSE_Key label, private key parameters included | dropped | **no** |
| header `alg` | a `SerializationException` | — |
| other header parameters | left out of the typed header; an integer label beyond 32 bits is a `SerializationException` | yes, in the received bytes |
| labels in `crit` | accepted, once their placement checks out | yes |

</div>

Headers are fully covered: a received message keeps its protected header bytes and its unprotected header as a
`CborRaw`, so a parameter we do not model is still part of what you verify and what you forward. Keys and key sets are
not, yet, and we are not proud of it. The rows marked **no** are known limitations, and the warning and the two
sections below say what they mean for you.

"Unknown" means unknown at the time of decoding: a key decoded before the provider of its algorithm was registered,
such as an ML-DSA key decoded before `Signum.installCosefMlDsa()`, keeps its `UNKNOWN` algorithm after registration,
and `toPublicKey()` throws an `UnsupportedCryptoException` for it. Register your providers at startup
([ML-DSA](#ml-dsa)), or decode the key again.

<div id="unknown-members" markdown>

!!! warning "Current Limitation: Unknown Labels Are Lost"
    A COSE_Key with an unknown integer `kty` or `crv` keeps it as a `CoseKeyType.UNKNOWN` or
    `CoseEllipticCurve.UNKNOWN`, and both are written back. Without a known key type, nobody can tell whether label -1
    is a curve, a modulus or a secret, so `keyParams` is `null` for an unknown `kty`, and the key parameters are not
    written back. A text `kty` or `crv` is lost: it decodes to `null`, as if the parameter were absent, and a key
    without `kty` encodes without one, which
    [RFC 9052 Section 7.1](https://www.rfc-editor.org/rfc/rfc9052.html#section-7.1) does not allow.

    Unknown labels are lost, too. `CoseKey` reads only the labels it models, so a COSE_Key that came with other
    parameters comes back without them. This includes the private key parameters (EC2 `d`, the RSA private
    parameters, AKP `priv`): like a `JsonWebKey`, a `CoseKey` holds public and symmetric keys only. That
    complies with the RFC, but a key you decode and encode again is not the key you received.

    **Don't re-encode what you could not read.** A `CoseKey` with an unknown or missing `type` cannot be written out as
    the COSE_Key you received. Skip it, or keep the item you received as a `CborRaw` and forward that instead.

    This is a limitation of this release, listed with the others under [Current Limitations](extensibility.md#current-limitations).

</div>

Malformed keys, however, are rejected outright. A label that appears twice, a tagged label, or a value of the wrong type
fails decoding with a `SerializationException`.

### Key Sets Keep What They Cannot Use

[RFC 9052 Section 7](https://www.rfc-editor.org/rfc/rfc9052.html#section-7) wants every key of a COSE_KeySet processed
on its own, and a key that is malformed or not understood ignored, while the others carry on. `CoseKeySet` ignores
nothing.

* A key with an unknown `kty` stays in `keys`, with a `CoseKeyType.UNKNOWN` `type`. Filter those out before you pick a key.
* A single malformed key, such as one with a parameter of the wrong CBOR type, fails the whole set.
* RFC 9052 Section 7 requires at least one key, but an empty COSE_KeySet decodes without complaint, as an empty
  `JsonWebKeySet` does in _Indispensable Josef_.

### Typed Decoding Accepts Every Critical Parameter

[RFC 9052 Section 3.1](https://www.rfc-editor.org/rfc/rfc9052.html#section-3.1) is strict: a recipient must understand
every parameter listed in `crit`. Typed decoding checks where `crit` sits and what it names
([Header Models](#header-models)), and then hands you the header, whatever `crit` says.

!!! warning "Reject what you do not process"
    **Check `header.crit` against the labels your application handles** before you accept a message, and reject the
    message if `crit` names anything else. Signing already refuses unprocessed critical parameters. Receiving leaves
    that check to you, as the [crit](#crit) example shows.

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
2. Registers the ML-DSA COSE algorithms and the AKP key format. **Nothing installs them implicitly, not even for applications that only verify:** until this call, `-49` and `-50` are unknown algorithms: a message header carrying one fails to decode, and an ML-DSA COSE_Key does not convert to a key. Make both calls at startup, before other threads use _Signum_, because registration must not run concurrently with lookups ([Threads and Late Registration](extensibility.md#threads-and-late-registration)).

```kotlin
--8<-- "at/asitplus/signum/examples/cosefmldsa/MlDsaCoseExample.kt:cosef-mldsa-sign"
```

1. ML-DSA signers map to their COSE algorithm, like ECDSA and RSA signers. `AlgHeader` is a minimal header model with nothing but `alg`.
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
2. The COSE Key Thumbprint of an AKP key covers `kty`, `alg` and `pub` ([RFC 9964 Section 6](https://www.rfc-editor.org/rfc/rfc9964#section-6)), which makes it a fine `kid`. The example keys of RFC 9964 use it that way.
3. The bridge claims AKP keys whose `alg` is an ML-DSA algorithm and turns them into `MlDsaPublicKey`s, with the `kid` as `coseKid`.

We do public keys only: `CoseKey` does not model `priv` (label -2), so decoding a private AKP COSE_Key, such as the
example keys of RFC 9964 Appendix A.2, yields its public key and leaves the private key behind, like every other
parameter `CoseKey` does not model ([Unknown Values](#unknown-values)).

!!! warning "Installing the bridge changes COSE_Key decoding"
    Once the bridge is installed, `-49` and `-50` in the `alg` of a COSE_Key decode to the bridge's algorithms instead
    of `CoseAlgorithm.UNKNOWN`. A key decoded before installation keeps its `UNKNOWN` algorithm: it is not equal to the
    same key decoded after installation, and its `toPublicKey()` throws an `UnsupportedCryptoException`. Install at
    startup and the problem never arises.

## Migrating

Header models with explicit placement replace `CoseSigned`, `CoseMac` and the `CoseHeader` data class of earlier
versions, and your own `CwtClaims` replace `CborWebToken`. `CoseKey` decodes differently, too
([Unknown Values](#unknown-values)). The [migration guide](migration.md#cose-indispensable-cosef) puts the old and the
new API side by side.

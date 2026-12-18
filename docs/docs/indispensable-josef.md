![Indispensable Josef](assets/indispensable-josef-large.png)


# Indispensable JOSE Data Structures

_Indispensable Josef_ brings JOSE to every Kotlin target: JWS, JWK, JWT and JWE. Its algorithm identifiers and
kotlinx.serialization serializers follow the RFCs. Everything connects to _Indispensable_: a
[JSON Web Key](#json-web-keys) converts to a `PublicKey` and back, and a [`JwsAlgorithm`](#algorithm-mapping) maps to a
`SignatureAlgorithm`.

JWS comes in all three serializations: compact, flattened and general. We keep the signed bytes as received, so
verification never depends on re-encoding, and you still get typed headers and payload
([JWS Representations](#jws-representations)). Signing goes through a `JwsSigner`
([Signing and Verification](#signing-and-verification)). JWE is modelled and parsed, but not encrypted or decrypted
([JWE Scope](#jwe-scope)).

!!! tip
    The [API docs](dokka/indispensable-josef/index.html) list every JOSE data type this module has to offer.

## Using it in your Projects

_Indispensable Josef_ is built for [Kotlin Multiplatform](https://kotlinlang.org/docs/multiplatform.html) and runs on
every target of the data modules: the JVM, Android, the Apple platforms, JavaScript and Wasm, Linux, Windows (MinGW)
and Android native. The [feature matrix](features.md#targets) has the details.

Add `at.asitplus.signum:indispensable-josef:<indispensableVersion>` to your dependencies (the latest release is in the
[overview](overview.md#using-it-in-your-projects)), and you are good to go, as far as parsing and serializing are
concerned. Signing and verifying need an operation provider such as [_Supreme_](supreme.md), which you add yourself:
it does not come along transitively.

!!! tip "Extensible by design"
    Third-party libraries can add signature schemes, digests and other primitives that work with the rest of _Signum_
    the same way as the built-in ones. [Extensibility](extensibility.md) explains how, and the
    [cursory signature scheme](examples.md#bring-your-own-signature-scheme) walks through a complete one.
    JWS signature algorithms come from providers, so a third-party scheme brings its own `JwsSignatureAlgorithmProvider`
    ([JOSE and COSE](extensibility.md#jose-and-cose)). MAC and JWE algorithms are a fixed set **in this release**
    ([Current Limitations](extensibility.md#current-limitations)).

## Semantic Types and Representations

JOSE gets no keys or algorithms of its own. A JWK is one more *representation* of a _Signum_ key, and `ES256` is one
more name for a _Signum_ signature algorithm. [_Indispensable_](indispensable.md#semantic-data-classes-vs-representations)
and [Extensibility](extensibility.md#representations-and-encoding) explain how _Signum_ separates semantic classes from
their representations. For JOSE, they map like this:

| Semantic type | JOSE representation(s) | Retains its source? |
|:--|:--|:--|
| `PublicKey` | `JsonWebKey`: EC and RSA built in, AKP for [ML-DSA](#ml-dsa) and through providers, OKP and EC keys on other curves through providers | Yes: a decoded key retains its JWK, and `jsonWebKey` returns it unchanged |
| `SymmetricKey` | `JsonWebKey` of type `oct` (`k`) | No |
| `SignatureAlgorithm`, `MessageAuthenticationCode` | `JwsAlgorithm` identifiers such as `ES256` | No |
| `Signature` | `JwsSignatureValue`, the bytes of a JWS signature (IEEE P1363 for ECDSA) | Yes: a decoded signature retains it, and `joseBytes` returns the received bytes |
| `SymmetricEncryptionAlgorithm` | `JweAlgorithm` identifiers for key wrap, such as `A128KW`, and `JweEncryption` identifiers for content encryption, such as `A256GCM` | No |
| JWS payload, custom header | `JwsCompact<H, P>`, `JwsFlattened<H, P>`, `JwsGeneral<H, P>` (typed views) | No semantic source; each view retains its raw wire object |
| Received JWS | `JwsCompact.Raw`, `JwsFlattened.Raw`, `JwsGeneral.Raw`, `SignatureElement` | Keeps the received bytes in its own wire fields |
| JWE header and encrypted value | `JweHeader`, `JweEncrypted` (compact serialization) | Keeps the received protected-header bytes in its own wire fields |
| JWT claims | Application class implementing `JwtPayload`, encoded as JWS payload JSON | No |

**A JWK stays with its key.** A key decoded from a JWK keeps that JWK, so `jsonWebKey` hands back the JWK you
received, `kid`, `use` and `x5c` included ([JSON Web Keys](#json-web-keys)).
The JWS and JWE wire types go one step further and keep the received bytes, because a signature must verify over the
received bytes, not over a re-encoding.

## Key Design Principles

A JWS signature covers bytes, not meaning. Two JSON documents with the same header values and the same payload can
still differ in member order, whitespace or escaping, and then their signatures differ, too. For every supported JWS
form, the signing input is `ASCII(BASE64URL(protected-header bytes)) || '.' || ASCII(BASE64URL(payload bytes))`.

So we keep the received data as it is and put typed views around it. Parsing a protected header into a typed
`JwsHeader` and serializing it again may well produce different bytes, which is why a typed view is never used to
reconstruct an incoming signing input. Three layers divide the work:

| Layer | Purpose | Main Types |
|:--|:--|:--|
| Wire/data | Preserve cryptographically relevant bytes and serialization shape | `JwsRaw`, `JwsCompact.Raw`, `JwsFlattened.Raw`, `JwsGeneral.Raw`, `SignatureElement` |
| Typed/domain | Decode payloads, custom headers, and signatures while retaining the wire object | `JwsTyped<J, H, P>`, `JwsCompact<H, P>`, `JwsFlattened<H, P>`, `JwsGeneral<H, P>` |
| Effective header | Combine modelled header values and retain their protection status | `JwsHeaderWrapped<H>` with `H : JwsHeader` |

!!! warning "One message, many texts"
    A compact JWS has a single valid text: its parts must be canonical, unpadded base64url, and anything else is
    rejected. The JSON forms are not that strict. Members may come in any order, with any whitespace, and encoding a
    decoded message writes our order, not the one you received.

    On top of that, anyone can turn a valid ECDSA signature into a second valid one, without the key. So **do not key a
    replay cache or a deduplication store on the received string, or on the signature.** Key it on a digest of the
    signing input instead.

`JwsTyped<J, H, P>` holds on to the wire object as `raw` and decodes its payload, headers and signatures.
Compact and flattened views expose `header` and `signature`, general views the ordered `headers` and `signatures`.
Store or forward `raw`. `JwsTypedSerializerTemplate` creates a serializer for each concrete JWS form: it writes the
retained raw representation and rebuilds the decoded view when reading.
You create signed values with `JwsSigner` and decode received ones with `.typed()`. Typed constructors and copying are
internal, so a typed view can never drift away from the bytes it stands for.

## JSON Web Keys

`JsonWebKey` is the serializable JWK model. `jsonWebKey` turns a _Signum_ public key into one, and `toPublicKey()`
brings it back. EC keys on P-256, P-384 and P-521 and RSA keys are built in, ML-DSA keys arrive as AKP keys with
[`josef-mldsa`](#ml-dsa), and any other key type needs a provider that claims it
([Keys as JWK and COSE_Key](extensibility.md#keys-as-jwk-and-cose_key)). OKP keys (Ed25519, Ed448 and the like,
[RFC 8037](https://www.rfc-editor.org/rfc/rfc8037)) are such a key type: `JsonWebKey` reads and writes them as
`JwkType.OKP`, with their `crv` as a `JwkCurve.UNKNOWN`, but _Signum_ has no EdDSA, so only a provider turns them
into public keys ([Verify Ed448 JWTs with Bouncy Castle](examples.md#verify-ed448-jwts-with-bouncy-castle)). EC keys on
any other curve need a provider, too, and their `crv` is a `JwkCurve.UNKNOWN` as well. Symmetric `oct` keys have
[a conversion of their own](#symmetric-keys).

A JWK's `curve` is the `crv` wire value, a `JwkCurve` (`P256`, `P384`, `P521`, or an `UNKNOWN` that keeps the name),
not the curve itself. `toEcCurve()` gives you the `ECCurve`. **Compare `curve` with `JwkCurve.P256`, never with
`ECCurve.SECP_256_R_1`:** that comparison compiles, and it is always false.

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jwk-from-key"
```

1. `jsonWebKey` only sets `kty` and the key members. Whatever else you want to publish, such as the `kid`, goes in with `copy`.

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jwk-to-key"
```

1. `jwkId` is the `kid` the JWK carried. It travels with the key, but is not part of its identity: equality ignores it.

A key that came from a JWK remembers it. Ask it for its `jsonWebKey`, and you get the JWK it was decoded from, not a
stripped-down copy:

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jwk-retained"
```

1. `forwarded` is `received`, the same instance, with the `use` and `kid` its publisher gave it.

We keep the JWK because its metadata is part of what the publisher said about the key. Forwarding a key should not
quietly drop its `use`, its `key_ops` or its certificate chain on the way: a JWK that came in with an `x5c` goes out
with one. `toPublicKey()` checks that chain: if its leaf certificate does not parse or holds another key, it throws
an `UnsupportedCryptoException` ([RFC 7517 Section 4.7](https://www.rfc-editor.org/rfc/rfc7517#section-4.7)). A key
that never was a JWK has nothing to remember, so it gets `kty` and its key members only.

### Thumbprints

`jwkThumbprint` hashes the required members of a JWK and returns the result as an
[RFC 9278](https://www.rfc-editor.org/rfc/rfc9278.html) URI. The `kid` and all other metadata stay out of it, and the
members are hashed in their canonical form even if a sender padded them, so the same key always has the same
thumbprint. The one exception: we know the coordinate length of P-256, P-384 and P-521 only, so on any other curve,
padded EC coordinates go into the hash as they are.

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jwk-thumbprint"
```

1. The URI has the form `urn:ietf:params:oauth:jwk-thumbprint:sha-256:<digest>`.
2. The part after the last colon is the bare [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html) thumbprint: the unpadded base64url encoding of the SHA-256 digest.
   That is what you want as a `kid`.

Which members count as required depends on the key type: `crv`, `kty`, `x` and `y` for EC keys, `e`, `kty` and `n`
for RSA keys, `k` and `kty` for `oct` keys, `crv`, `kty` and `x` for OKP keys
([RFC 8037 Section 2](https://www.rfc-editor.org/rfc/rfc8037#section-2)), and `alg`, `kty` and `pub` for AKP keys
([RFC 9964 Section 6](https://www.rfc-editor.org/rfc/rfc9964#section-6)). `toMinimalJsonWebKey()` shows you what goes
into the hash.

A JWK of any other key type, or one that lacks a required member, has no thumbprint, and `jwkThumbprint` throws an
`IllegalArgumentException`. Hashing whatever members happen to be there would produce a value that no other
implementation computes the same way, which is not much of a thumbprint.

### Symmetric Keys

Symmetric keys convert to `oct` JWKs, with the permitted key operations as trailing arguments.

!!! warning "An `oct` JWK is the secret key"
    A symmetric JWK carries the secret key itself in `k`. **Never put one into a JWKS you publish.**

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jwk-symmetric"
```

1. The trailing arguments are written to `key_ops`. The key's JWE key-wrap algorithm (`A128KW` here) becomes the JWK's `alg`. The JWK carries the secret key, so the conversion requires the `SecretExposure` opt-in.

Only AES key wrap and AES-GCM keys have a JWE key-wrap algorithm of their own. For any other key, `toJsonWebKey` throws
an `UnsupportedCryptoException`, unless you pass one of these algorithms as the named `algorithm` argument. If your key
is meant for something else, construct the `JsonWebKey` yourself, with the `alg` your protocol asks for.

## Algorithm Mapping

`JwsAlgorithm` and `JweAlgorithm` name algorithms the JOSE way and map to and from _Signum_ algorithms.
JWS signature algorithms (`JwsAlgorithm.Signature`) come from registered `JwsSignatureAlgorithmProvider`s: the built-in
ECDSA and RSA algorithms, ML-DSA through [`josef-mldsa`](#ml-dsa), and whatever third-party providers add
([JOSE and COSE](extensibility.md#jose-and-cose)). MAC and JWE algorithms are a fixed set. Algorithms are compared by
identity, and since the types are open, a `when` over them needs an `else` branch.

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-alg-mapping"
```

1. `JwsAlgorithm.Signature` values carry the Signum `SignatureAlgorithm` they stand for.
2. `JwsAlgorithmSerializer` writes and reads the bare identifier string, such as `"ES384"`.

Not every _Signum_ algorithm has a JOSE name. `toJwsAlgorithm()` throws `UnsupportedCryptoException` for those, such as
ECDSA with SHA-1 or RSA-PSS with non-default parameters. In the other direction, an unknown identifier in a JWS header
throws a `SerializationException`, while the `alg` of a `JsonWebKey` is more forgiving and keeps it as
`JsonWebAlgorithm.UNKNOWN`. Unlike the known algorithms, `UNKNOWN` compares by its identifier, so a JWK with an `alg`
nobody registered still equals itself after a round trip. Other members are not that lucky:
[Unknown Values](#unknown-values) lists what happens to each.

## JWS Representations

All three JWS serializations are supported, each with its own raw type:

| Form | Type | Header Representation |
|:--|:--|:--|
| Compact | `JwsCompact.Raw` | One protected header; no unprotected header |
| Flattened JSON | `JwsFlattened.Raw` | One signature with optional protected and unprotected fragments |
| General JSON | `JwsGeneral.Raw` | Shared payload and one or more `SignatureElement`s, each with its own header fragments |

### Protected and Unprotected Headers

A JWS header can be split into a signed and an unsigned part, so each signature offers three views of it:

* **Protected:** the signed header, from the first compact segment or the JSON `protected` member.
  Its decoded JSON bytes stay in `plainProtectedHeader`.
* **Unprotected:** the optional `unprotectedHeader: JsonObject`. It is kept separate, and nobody signed it.
* **Combined:** `header: H` on compact and flattened typed views, or the ordered `headers: List<H>` on general views,
  merges each signature's fragments and rejects duplicate names. `unprotectedHeaderMembers` lists the unprotected wire
  names emitted by the header serializer, one set per signature on general views.

A typed header on its own does not know which of its members were signed. To check, ask the typed view's placement
metadata or look at the original fragments. Parameters your header class does not model stay in those fragments, so
forwarding the retained `raw` loses nothing.

### Serialization and Conversion Rules

* Incoming signing inputs come from the retained `plainProtectedHeader` and `plainPayload` bytes, never from
  re-serialized typed headers and payloads.
* `plainProtectedHeader`, `plainPayload` and `plainSignature` hold decoded bytes. `JwsSigner` takes care of serializing
  typed payloads and of base64url encoding.
* Header parameters are protected unless you say otherwise: wire names passed to `JwsHeaderWrapped` as
  `unprotectedMembers` end up unprotected, and `unprotectedHeaderMembers` tells you which ones did. Protected and
  unprotected fragments may complement each other, but typed decoding rejects names that appear in both.
* Conversions keep the protected bytes and the header placement. Compact JWS has no unprotected header, so only a
  fully protected flattened JWS converts to compact form, and the signatures of a general JWS must share one payload.
  `toCompact()` and `toFlattened()` return typed views for typed receivers and raw representations for raw ones.
  `toGeneral()` combines a list of raw flattened values into one raw general representation.

### Parsing, Typing and Converting

Received data starts out as a raw representation. Its protected header and payload bytes are exactly the ones that
were signed.

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jws-raw-parse"
```

1. The compact string constructor splits the three segments and keeps their decoded bytes.
2. The sealed `JwsRaw` serializer tells the forms apart by their JSON shape ([Encoding and Decoding](#encoding-and-decoding)).

Next, headers and payload decode into a typed view, which keeps the raw object around. `AppHeader` and `AppClaims` are
declared in [Custom Headers](#custom-headers-and-typed-access) and [JWT Payloads](#jwt-payloads).

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jws-typed"
```

1. The type arguments are inferred from the declared type. `typed.raw` is the same `raw` instance.

Converting between forms leaves the signature input and the protected bytes untouched:

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jws-convert"
```

1. Typed views convert to typed views. Compact form is only reachable if no header member is unprotected.

## Serialization and Verification

### Encoding and Decoding

JOSE JSON goes through `joseCompliantSerializer`. It turns off pretty printing and default-value encoding, uses `type`
as the class discriminator, and ignores unknown keys when decoding typed classes.

The sealed `JwsRaw` serializer picks the concrete form from the shape of the input:

* JSON strings become `JwsCompact.Raw`.
* Objects with `signature` become `JwsFlattened.Raw`.
* Objects with `signatures` become `JwsGeneral.Raw`.

Anything ambiguous or incomplete is rejected. For standalone compact data, use `JwsCompact.Raw.toString()` and
`JwsCompact.Raw(…)`; to embed a compact string in JSON, use `JwsCompactRawStringSerializer`.

### Signing and Verification

`JwsSigner` maps JWS algorithms to _Signum_ `Signer`s and hands back typed views of what it signed.
The signers come from an operation provider such as _Supreme_, so install one first. The examples use the `AppHeader`
from [Custom Headers](#custom-headers-and-typed-access).

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jws-sign-minimal"
```

1. `JwsSigner` takes the signers it may choose from, and the header's algorithm and key ID pick one. `signer` is any _Signum_ `Signer`.
2. `AppHeader` is the application's own `JwsHeader` implementation, with `tenant` as a custom header member.
3. `AppClaims` is the application's own `JwtPayload` implementation.
4. `toString()` produces the compact serialization: header, payload and signature, separated by dots.

Choosing the signing key is where mistakes hurt most, so `JwsSigner` is strict about it. The header's algorithm and key
ID select a registered signer, and several keys may share an algorithm:

* An exact key ID match beats keys without an ID.
* Without an exact match, a key ID in the header is only accepted if exactly one compatible signer exists and it has no
  configured ID.
* A missing key ID with several compatible signers, several signers matching the same ID, and an unknown ID in a
  multi-key registration are all rejected. Registration order never decides.
* A key ID in the header must match the signer's key ID where it has one, and an embedded JWK must match its public key.

All of this is checked before anything is signed. `JwsSigner` keeps your header members and their placement as they
are: it fills in no optional members and does not touch the header you pass in. Your header serializer, in turn, must
preserve the algorithm, key ID and public key it is given.

Headers are protected by default. For flattened signing, set `unprotectedHeaderMembers`; for general signing, use
wrapped headers. General signing validates every header before it signs anything, and keeps them in order.
Compact and flattened signing accept explicit payload and header serializers. General signing only needs a payload
serializer, because wrapped headers bring their own.

!!! note "`JwsSigner` signs JSON"
    The payload is always serialized as JSON: a `String` gets its quotes, and a `ByteArray` becomes an array of numbers.
    For a payload that is not JSON, build the signing input with `JwsRaw.getSignatureInput`, sign it with any
    `Signer`, append a dot and the base64url-encoded signature, and parse the result with `JwsCompact.Raw(…)`. MACs such as `HS256` have an identifier, but neither `JwsSigner` nor the typed views
    handle them.

The result keeps the typed payload and headers you supplied, the signatures the signers produced, and the exact
serialized bytes that were signed. Mutable objects you passed in are shared with the returned views, not copied.

To verify, use the stored pairs of signing input and signature:

* `typedCompact.signatureInput` and `typedCompact.signature`
* `typedFlattened.signatureInput` and `typedFlattened.signature`
* `typedGeneral.signatureInputs` and `typedGeneral.signatures`, index by index

`JwsAlgorithm.Signature.<algorithm>.verifierFor(publicKey)` gives you a verifier for a public key you trust.
`verify` returns on success and throws `InvalidSignature` otherwise. Before verifying, **check the header's `alg`
against the algorithm you expect**: JWS lets the sender pick, and you should not.

!!! warning "Parsing is not verifying"
    **Always verify the stored signing input.** Recreating it from a typed header or payload can change the bytes.
    Parsing, typed access and `JwsHeader.jsonWebKey` neither verify a signature nor establish trust in a key. Signature
    verification, trust validation and any application-specific checks are up to your application.

Wire objects treat headers and algorithms as opaque. Typed decoding parses signatures through the registered
`JwsSignatureAlgorithmProvider`s (EC and RSA built in, ML-DSA with [`josef-mldsa`](#ml-dsa)) and rejects any other
algorithm, as well as malformed signatures such as DER-encoded or wrong-length ECDSA signatures, with a
`SerializationException`. A decoded signature keeps its `JwsSignatureValue`, so `signature.joseBytes` returns the
received bytes.

Critical header parameters get special care. Header decoding checks that `crit` is protected, nonempty and free of
duplicates, and that it only names protected parameters that are present. Signing additionally requires
`processCritical = { name -> … }` to accept every critical parameter. Decoding does not: it accepts any parameter
`crit` names, so rejecting the ones you do not process, and processing the rest, is your job before you accept a
verified message ([Typed Decoding Accepts Every Critical Parameter](#typed-decoding-accepts-every-critical-parameter)).

!!! tip "Complete workflows: a JWT and a JWS with several signers"
    Full examples can be found at [Issue and Verify a JWT](examples.md#issue-and-verify-a-jwt) and
    [Multi-Signer JWS](examples.md#multi-signer-jws).

## Custom Headers and Typed Access

Custom headers implement `JwsHeader`. Kotlin does not inherit annotations from interfaces, so declare wire names and
serializers on your implementation, and mark the properties you do not use as `@Transient`. All but `crit`: that one
always decodes.

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jws-custom-header"
```

1. Your own header members are ordinary serializable properties.
2. Keep `crit` serializable even if you never set it. You have to check what a received `crit` names, and a header model that loses it fails to decode instead of hiding it from you.
3. `JwsHeader` requires every standard member to be overridden. Those you do not use are `@Transient` and stay `null`.

For typed access to received data, use `JwsCompact<H, P>(receivedCompactString)`, or call `.typed<H, P>(serialFormat)`
or `.typed(payloadSerializer, headerSerializer, serialFormat)` on a raw representation.
`JwsHeaderWrapped(header, setOf("app_claim"))` marks members as unprotected and optionally takes an explicit header
serializer. `JwsTypedSerializerTemplate` takes header and payload serializers; its `jwsCompactSerializer()`,
`jwsFlattenedSerializer()` and `jwsGeneralSerializer()` return serializers for the matching typed views, which decode
with `joseCompliantSerializer`. Compact JWS values encode as JSON strings, flattened and general ones as JSON objects.

## JWT Payloads

Implement `JwtPayload` in your payload class to get the standard RFC 7519 claims. The same annotation caveat applies:
neither `@SerialName` nor `@Serializable(with = …)` is inherited, so your implementation declares the serial names and
the serializers itself. Forget `JwtAudienceSerializer` on `aud`, and the first token with a single audience fails to
decode. As with other typed classes, `joseCompliantSerializer` ignores unknown keys when decoding.

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JwtExample.kt:josef-jwt-claims"
```

1. RFC 7519 allows `aud` as an array of strings or, for one audience, as a plain string. `JwtAudienceSerializer` reads both into a list and writes a single audience back as a string.
2. `InstantLongSerializer` reads and writes NumericDate values.
3. Add your own claims next to the standard ones.

## JSON Web Key Sets

`JsonWebKeySet` holds its `JsonWebKey`s in its `keys` member. Picking a key by `kid` is up to you. Serialize it
with `joseCompliantSerializer`.

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jwks-serialize"
```

!!! warning "A published JWKS is public"
    A JWKS you publish must only contain **public** keys. Symmetric (`oct`) JWKs carry the secret key itself.

A received set may hold keys you cannot use, and it does not sort them out for you
([Key Sets Keep What They Cannot Use](#key-sets-keep-what-they-cannot-use)).

!!! tip "A complete JWKS: publish, select by `kid` and rotate"
    A full example, with the thumbprint as `kid`, can be found at
    [JWKS and Key Rotation](examples.md#jwks-and-key-rotation).

## Unknown Values

The JOSE RFCs have a simple rule for things you do not understand: ignore them. A JWK member nobody defined or a
header parameter nobody asked for is left alone (RFC 7517 Section 4, RFC 7515 Section 4). The exceptions are the
values a recipient must understand: the JWS and JWE `alg`, the JWE `enc`, and every name listed in `crit`. Not
understanding one of those means rejecting the message.

"Ignore" means "do not act on it", not "forget it was ever there". _Indispensable Josef_ does not always make that
distinction. This is what an unknown value turns into:

<div class="sg-table-fill" markdown>

| Where | An unknown value becomes | Written back |
|-------|--------------------------|--------------|
| JWK `alg` | `JsonWebAlgorithm.UNKNOWN`, with its identifier | yes |
| JWK `use`, `key_ops` | plain strings; duplicate `key_ops` merge | yes |
| JWK `kty` | `JwkType.UNKNOWN`, with its name | yes |
| JWK `crv` | `JwkCurve.UNKNOWN`, with its name | yes |
| any other JWK member | dropped | **no** |
| JWS header `alg` | a `SerializationException` | — |
| JWE header `alg` | `JweAlgorithm.UNKNOWN`, with its identifier | yes |
| JWE header `enc` | `null` | **no** |
| other header parameters | left out of the typed header | yes: protected ones in the received bytes, unprotected ones as the received JSON object |
| names in `crit` | accepted, once their placement checks out | yes |

</div>

Headers are fully covered: a received JWS keeps its protected header bytes, so a parameter we do not model is still
part of what you verify and what you forward. Keys and key sets are not, yet, and we are not proud of it. The rows
marked **no** are known limitations, and the warning and the two sections below say what they mean for you.

<div id="unknown-members" markdown>

!!! warning "Current Limitation: Unknown Members Are Lost"
    A JWK with an unknown `kty` or `crv` keeps it: `type` is a `JwkType.UNKNOWN` and `curve` a `JwkCurve.UNKNOWN`,
    and both are written back. Such a key converts to no public key, though: `toPublicKey()` throws an
    `UnsupportedCryptoException`. An unknown `enc` in a JWE header is lost: `encryption` is `null`.

    Unknown members are lost, too. `joseCompliantSerializer` ignores unknown keys, so a JWK that came with members we
    do not model comes back without them. That complies with the RFC, but a key you decode and encode again is not
    the key you received.

    **Don't re-encode what you could not read.** Forward the JSON you received instead of a key or header you decoded
    with unknown parts.

    This is a limitation of this release, listed with the others under [Current Limitations](extensibility.md#current-limitations).

</div>

### Key Sets Keep What They Cannot Use

RFC 7517 Section 5 asks implementations to skip keys with an unknown `kty`, keys that lack required members, and
keys with unsupported values. `JsonWebKeySet` does not skip anything.

* A key with an unknown `kty` stays in `keys`, with a `JwkType.UNKNOWN` `type`. Filter those out before you pick a key.
* A single malformed key, such as one with a member of the wrong JSON type, fails the whole set.

### Typed Decoding Accepts Every Critical Parameter

RFC 7515 Section 4.1.11 is strict: if `crit` names a parameter the recipient does not understand, the JWS is invalid.
Typed decoding checks where `crit` sits and what it names ([Signing and Verification](#signing-and-verification)),
and then hands you the header, whatever `crit` says.

!!! warning "Reject what you do not process"
    **Check `header.crit` against the parameters your application handles** before you accept a message, and reject
    the message if `crit` names anything else. Signing already refuses unprocessed critical parameters. Receiving
    leaves that check to you.

## ML-DSA

Post-quantum JWS is one dependency away. `at.asitplus.signum:josef-mldsa:<mldsaVersion>` adds the ML-DSA algorithms
of [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964): `ML-DSA-65` and `ML-DSA-87` (`JwsAlgorithm.Signature.ML_DSA_65`
and `ML_DSA_87`, extension properties imported from `at.asitplus.signum.indispensable.josef.mldsa`). It bridges
_Indispensable Josef_ and _Indispensable ML-DSA_ and carries the ML-DSA version
([ML-DSA](mldsa.md#using-it-in-your-projects)). Signing and verifying also need `supreme-mldsa`.

```kotlin
--8<-- "at/asitplus/signum/examples/josefmldsa/MlDsaJwsExample.kt:josef-mldsa-install"
```

1. ML-DSA signing and verification, courtesy of `supreme-mldsa`.
2. Registers the ML-DSA JWS algorithms and the AKP key format. **Nothing installs them implicitly, not even for applications that only verify:** until this call, `ML-DSA-65` and `ML-DSA-87` are unknown algorithms, and ML-DSA JWKs do not convert to keys. Make both calls at startup, before other threads use _Signum_, because registration must not run concurrently with lookups ([Threads and Late Registration](extensibility.md#threads-and-late-registration)).

```kotlin
--8<-- "at/asitplus/signum/examples/josefmldsa/MlDsaJwsExample.kt:josef-mldsa-sign"
```

1. ML-DSA signers map to their JWS algorithm, like ECDSA and RSA signers.
2. `AlgHeader` is a minimal `JwsHeader` with nothing but `alg` ([Custom Headers](#custom-headers-and-typed-access)). The protected header is `{"alg":"ML-DSA-65"}`.
3. Decoding checks that the signature has exactly the length of its parameter set.
4. This example runs as part of _Signum_'s test suite, which is why it asserts.
5. Throws `InvalidSignature` if the signature does not match.

ML-DSA-44 is not supported: a JWS carrying it is rejected like any other unknown algorithm.

ML-DSA keys travel as JWKs, too. [RFC 9964 Section 3](https://www.rfc-editor.org/rfc/rfc9964#section-3) puts them
into the AKP key type, a generic key type that carries the raw public key in `pub` and always names its algorithm in
`alg`. The bridge converts them in both directions:

```kotlin
--8<-- "at/asitplus/signum/examples/josefmldsa/MlDsaJwsExample.kt:josef-mldsa-akp"
```

1. `{"alg":"ML-DSA-65","kty":"AKP","pub":"…"}`, with the raw public key in `pub`: 1952 bytes of it, the price of post-quantum security.
2. The thumbprint of an AKP key covers `alg`, `kty` and `pub` ([RFC 9964 Section 6](https://www.rfc-editor.org/rfc/rfc9964#section-6)), which makes it a fine `kid`. The example keys of RFC 9964 use it that way.
3. The bridge claims AKP keys whose `alg` is an ML-DSA algorithm and turns them into `MlDsaPublicKey`s, with the `kid` as `jwkId`.

So a `jwk` header can carry an ML-DSA key, and `JwsSigner` checks it against the signer's key like any other.
We do public keys only: `JsonWebKey` has no `priv` member, so decoding a private AKP JWK yields its public key and
leaves the private key behind, like every other member `JsonWebKey` does not model.

!!! warning "Installing the bridge changes JWK equality"
    Once the bridge is installed, `ML-DSA-65` and `ML-DSA-87` in the `alg` of a `JsonWebKey` decode to the bridge's
    algorithms instead of `JsonWebAlgorithm.UNKNOWN`. A key decoded before installation is therefore not equal to the
    same key decoded after it. Install at startup and the problem never arises.

[Dual-Signed JWS](examples.md#dual-signed-jws-es384-plus-ml-dsa-65) puts all of this to work: an ES384 and an
ML-DSA-65 signature in one general JWS, both keys in one JWKS.

## JWE Scope

_Indispensable Josef_ models and parses JWEs: `JweHeader` (including `epk`, `apu` and `apv`), the `JweAlgorithm` and
`JweEncryption` identifiers (including the `HPKE-*` algorithms), and the compact five-part `JweEncrypted`.
A header without `alg` or `enc` does not decode. HPKE's integrated encryption (`HPKE-0` to `HPKE-7`) has no `enc`, so those headers are
out of reach; headers of the `HPKE-*-KE` algorithms have one and decode.
That is where it stops. There is **no JWE encryption flow**: nothing encrypts or decrypts a JWE for you, and ECDH-ES is
not supported.

!!! warning "Don't build JWE encryption by hand"
    Gluing key agreement, key derivation and AEAD together yourself is how subtle, exploitable bugs are born. If your
    protocol needs JWE encryption, use a vetted implementation.

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jwe-parse"
```

1. `JweEncrypted.deserialize` only parses the five compact segments and checks where `crit` points. Nothing is decrypted or authenticated, and `serialize()` reproduces the input. The header keeps `crit` and `zip`: whoever decrypts must reject what they do not understand.

## Migration

Upgrading from Signum 3.x? [JOSE (Indispensable Josef)](migration.md#jose-indispensable-josef) in the migration guide
has you covered.

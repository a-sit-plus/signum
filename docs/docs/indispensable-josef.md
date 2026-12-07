![indispensable-josef](assets/josef-dark-large.png#only-light) ![indispensable-josef](assets/josef-light-large.png#only-dark)

[![Maven Central](https://img.shields.io/maven-central/v/at.asitplus.signum/indispensable-josef?label=maven-central)](https://mvnrepository.com/artifact/at.asitplus.signum.indispensable-josef/)

# Indispensable JOSE Data Structures

This [Kotlin Multiplatform](https://kotlinlang.org/docs/multiplatform.html) library provides platform-independent JOSE data
types, predefined algorithm identifiers, and serializers based on kotlinx.serialization.
_Indispensable Josef_ interoperates with [Indispensable](indispensable.md) data classes such as `SignatureAlgorithm`,
`Signature`, and `PublicKey`. Its JWS models preserve the bytes used for signing while providing typed
access to headers and payloads.

* JWK and JWKS: convert Signum keys from and to JSON Web Keys and compute thumbprints &rarr; [JSON Web Keys](#json-web-keys)
* JWS in all three forms (compact, flattened, general) with typed views that keep the received bytes &rarr; [JWS Representations](#jws-representations)
* Signing through `JwsSigner` &rarr; [Signing and Verification](#signing-and-verification)
* JWE data structures: modelling and parsing only &rarr; [JWE Scope](#jwe-scope)

!!! tip
    **Check out the [full API docs](dokka/indispensable-josef/index.html)** for an overview of all JOSE-specific data types!

## Using it in your Projects

This library was built for [Kotlin Multiplatform](https://kotlinlang.org/docs/multiplatform.html). Currently, it targets the JVM, Android,
Apple platforms, JS and Wasm (Node.js), Linux, and Windows (MinGW).

Simply declare the dependency `at.asitplus.signum:indispensable-josef:4.0.0` to get going.
Signing needs a signing provider such as [_Supreme_](supreme.md), which is not pulled in transitively.

!!! tip "Extensible by design"
    Signum is open for extension: third-party libraries can add signature schemes, digests, and other primitives that integrate with the rest of Signum just like the built-ins do.
    See [Extensibility](extensibility.md) for how this works, and the [cursory signature scheme](examples.md#bring-your-own-signature-scheme) for a complete walkthrough.
    JWS signature algorithms are provider-based: a third-party scheme brings its own `JwsSignatureAlgorithmProvider`, see [JOSE and COSE](extensibility.md#jose-and-cose).
    MAC and JWE algorithms are a fixed set in this release; see [current limitations](extensibility.md#current-limitations).

## Semantic Types and Representations

_Indispensable Josef_ does not introduce JOSE-specific semantic types for keys or algorithms: a JWK is one *representation* of a Signum
key, and a JWS algorithm identifier is one representation of a Signum algorithm. How Signum separates semantic data classes from their
representations is explained in [Indispensable](indispensable.md#semantic-data-classes-vs-representations) and
[Extensibility](extensibility.md#representations-and-encoding).

| Semantic type | JOSE representation(s) | Retains its source? |
|:--|:--|:--|
| `PublicKey` / `PrivateKey` | `JsonWebKey` (EC and RSA); external curves are rejected | No |
| `SymmetricKey` | `JsonWebKey` of type `oct` (`k`) | No |
| `SignatureAlgorithm`, `MessageAuthenticationCode` | `JwsAlgorithm` identifiers such as `ES256` | No |
| `Signature` | `JwsSignatureValue`, the bytes of a JWS signature (IEEE P1363 for ECDSA) | Yes: a decoded signature retains it, and `joseBytes` returns the received bytes |
| `SymmetricEncryptionAlgorithm` (key wrap) | `JweAlgorithm` identifiers such as `A128KW` | No |
| JWS payload, custom header | `JwsCompact<H, P>`, `JwsFlattened<H, P>`, `JwsGeneral<H, P>` (typed views) | No semantic source; each view retains its raw wire object |
| Received JWS | `JwsCompact.Raw`, `JwsFlattened.Raw`, `JwsGeneral.Raw`, `SignatureElement` | Keeps the received bytes in its own wire fields |
| JWE header and encrypted value | `JweHeader`, `JweEncrypted` (compact serialization) | Keeps the received protected-header bytes in its own wire fields |
| JWT claims | Application class implementing `JwtPayload`, encoded as JWS payload JSON | No |

**A JWK retains no source.** Converting a key to a `JsonWebKey` and back does not remember the JWK, and a key decoded from a JWK
retains no source. The one thing that survives is the `kid`, which is carried over as the key's `jwkId`.
The JWS and JWE wire types are different: they keep the received bytes, because signatures must verify over exactly what was received.

## Key Design Principles

A JWS signature covers serialized bytes. Even if two JSON documents contain the same header values or payload,
differences in member order, whitespace, or escaping can change those bytes. For the supported JWS forms, the signing
input is `ASCII(BASE64URL(protected-header bytes)) || '.' || ASCII(BASE64URL(payload bytes))`.

To preserve this input, _Indispensable Josef_ retains the received data and provides typed views around it.
Parsing a protected header into a typed `JwsHeader` and serializing it again could produce different bytes, so the typed
view is never used to reconstruct an incoming signing input.

| Layer | Purpose | Main Types |
|:--|:--|:--|
| Wire/data | Preserve cryptographically relevant bytes and serialization shape | `JwsRaw`, `JwsCompact.Raw`, `JwsFlattened.Raw`, `JwsGeneral.Raw`, `SignatureElement` |
| Typed/domain | Decode payloads, custom headers, and signatures while retaining the wire object | `JwsTyped<J, H, P>`, `JwsCompact<H, P>`, `JwsFlattened<H, P>`, `JwsGeneral<H, P>` |
| Effective header | Combine modelled header values and retain their protection status | `JwsHeaderWrapped<H>` with `H : JwsHeader` |

`JwsTyped<J, H, P>` retains the wire object as `raw` and decodes its payload, headers, and signatures.
Compact/flattened views expose `header` and `signature`; general views expose ordered `headers` and `signatures`.
Use `raw` for storage or forwarding. `JwsTypedSerializerTemplate` creates serializers for each concrete JWS form
that serialize the retained raw representation and rebuild decoded views on reading.
Create signed values with `JwsSigner` and decode with `.typed()`; typed constructors and copying are internal.

## JSON Web Keys

`JsonWebKey` is the serializable JWK model. Signum public keys convert to it with `toJsonWebKey()` and back with `toPublicKey()`.
A JWK supports the EC and RSA key families (`kty` `EC` and `RSA`) as well as symmetric `oct` keys; keys on external curves are rejected.

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jwk-from-key"
```

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jwk-to-key"
```

1. `jwkId` is the `kid` the JWK carried. It travels with the key object, but is not part of the key's identity: equality ignores it.

### Thumbprints

`jwkThumbprint` hashes the required members of the JWK and returns the result as an
[RFC 9278](https://www.rfc-editor.org/rfc/rfc9278.html) URI. The `kid` and any other metadata do not influence it.

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jwk-thumbprint"
```

1. The URI has the form `urn:ietf:params:oauth:jwk-thumbprint:sha256:<digest>`.
2. The part after the last colon is the bare [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html) thumbprint, the unpadded base64url encoding of the SHA-256 digest.
   This is what you want as a `kid`.

### Symmetric Keys

Symmetric keys convert to `oct` JWKs. The allowed key operations are passed as trailing arguments.

!!! warning
    **A symmetric JWK contains the secret key (`k`)!** Never put one into a JWKS you publish.

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jwk-symmetric"
```

1. The trailing arguments are written to `key_ops`. The key's JWE key-wrap algorithm (`A128KW` here) becomes the JWK's `alg`.

## Algorithm Mapping

`JwsAlgorithm` and `JweAlgorithm` identify algorithms by their JOSE names and map to and from Signum algorithms.
JWS signature algorithms (`JwsAlgorithm.Signature`) come from registered `JwsSignatureAlgorithmProvider`s: the built-in
ECDSA and RSA algorithms, ML-DSA through [`josef-mldsa`](#ml-dsa), and whatever third-party providers add (see
[JOSE and COSE](extensibility.md#jose-and-cose)). MAC and JWE algorithms are a fixed set. Algorithm values are compared by
identity, and since the types are open, `when` over them needs an `else` branch.

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-alg-mapping"
```

1. `JwsAlgorithm.Signature` entries carry the Signum `SignatureAlgorithm` they stand for.
2. `JwsAlgorithmSerializer` writes and reads the bare identifier string, such as `"ES256"`.

`toJwsAlgorithm()` throws `UnsupportedCryptoException` for algorithms without a JWS identifier, for example ECDSA with SHA-1
or RSA-PSS with non-default parameters. Decoding an unknown identifier in a JWS header throws a `SerializationException`, while
the `alg` of a `JsonWebKey` keeps it as `JsonWebAlgorithm.UNKNOWN`.

## JWS Representations

The library supports three JWS forms:

| Form | Type | Header Representation |
|:--|:--|:--|
| Compact | `JwsCompact.Raw` | One protected header; no unprotected header |
| Flattened JSON | `JwsFlattened.Raw` | One signature with optional protected and unprotected fragments |
| General JSON | `JwsGeneral.Raw` | Shared payload and one or more `SignatureElement`s, each with its own header fragments |

### Protected and Unprotected Headers

Each signature exposes three views of its header:

* **Protected:** The first compact segment or the JSON `protected` member contains the signed header.
  Its decoded JSON bytes are retained in `plainProtectedHeader`.
* **Unprotected:** The optional `unprotectedHeader: JsonObject` remains separate and is not signed.
* **Combined:** `header: H` on compact/flattened typed views, or ordered `headers: List<H>` on general views,
  combines each signature's fragments, rejecting duplicate names. `unprotectedHeaderMembers` contains the unprotected
  wire names emitted by the header serializer, with one set per signature on general views.

A typed header alone does not retain protection status. Use the typed view's placement metadata or original fragments
to check placement. Unmodelled parameters remain in the original fragments for round trips; forward the retained `raw`.

### Serialization and Conversion Rules

* Incoming signing inputs are derived from the retained `plainProtectedHeader` and `plainPayload` bytes.
  Typed headers and payloads are never reserialized to reconstruct this input.
* `plainProtectedHeader`, `plainPayload`, and `plainSignature` contain decoded bytes.
  `JwsSigner` serializes typed payloads and handles base64url encoding.
* Header parameters are protected by default. When constructing `JwsHeaderWrapped`, wire names listed in its
  `unprotectedMembers` argument are unprotected; `unprotectedHeaderMembers` exposes the represented names. Protected
  and unprotected fragments can complement each other, but duplicate names are rejected during typed decoding.
* Conversions retain protected bytes and header placement. Compact JWS has no unprotected header, so only a fully
  protected flattened JWS can be converted to compact form. General JWS signatures must share one payload.
  `toCompact()` and `toFlattened()` return typed views for typed receivers and raw representations for raw receivers.
  Use `toGeneral()` to combine a list of raw flattened values into a raw general representation.

### Parsing, Typing and Converting

Parse received data into a raw representation first. Its protected header and payload bytes are the ones that were signed.

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jws-raw-parse"
```

1. The compact string constructor splits the three segments and keeps their decoded bytes.
2. The sealed `JwsRaw` serializer decides on the form from the JSON shape; see [Encoding and Decoding](#encoding-and-decoding).

Then decode headers and payload into a typed view, which retains the raw object. `AppHeader` and `AppClaims` are declared in
[Custom Headers](#custom-headers-and-typed-access) and [JWT Payloads](#jwt-payloads).

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jws-typed"
```

1. The type arguments are inferred from the declared type. `typed.raw` is the very same `raw` instance.

Conversions keep the signature input and the protected bytes intact:

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jws-convert"
```

1. On typed views, the conversions return typed views. Converting to compact is only possible if no header member is unprotected.

## Serialization and Verification

### Encoding and Decoding

Use `joseCompliantSerializer` for JOSE JSON. This preconfigured serializer disables pretty printing and default-value
encoding, uses `type` as the class discriminator, and ignores unknown keys when decoding typed classes.

The sealed `JwsRaw` serializer preserves the concrete form:

* JSON strings become `JwsCompact.Raw`.
* Objects with `signature` become `JwsFlattened.Raw`.
* Objects with `signatures` become `JwsGeneral.Raw`.

Ambiguous or incomplete shapes are rejected. Use `JwsCompact.Raw.toString()` and `JwsCompact.Raw(...)` for standalone compact
data, and `JwsCompactRawStringSerializer` when embedding a compact string in JSON.

### Signing and Verification

`JwsSigner` maps JWS algorithms to Signum `Signer`s and returns typed views of the signed data.
Configure a signing provider such as Supreme first. The examples use the `AppHeader` from [Custom Headers](#custom-headers-and-typed-access).

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jws-sign-minimal"
```

1. `JwsSigner` takes the signers it may choose from. The header's algorithm and key ID select the signer. `signer` is any _Signum_ `Signer`.
2. `AppHeader` is the application's own `JwsHeader` implementation, and `tenant` is a custom header member.
3. `AppClaims` is the application's own `JwtPayload` implementation.
4. `toString()` is the compact serialization: header, payload and signature, separated by dots.

The supplied header's algorithm and key ID select a registered signer. Multiple keys may use the same algorithm.
An exact key ID match takes precedence over unlabelled keys. Without an exact match, a supplied key ID is allowed only
for a sole compatible signer without a configured ID. Missing IDs with multiple compatible signers, duplicate matching
IDs, and unknown IDs in a multi-key registration are rejected. Registration order never selects a key. A supplied key ID must match
the signer's key ID when available, and an embedded JWK must match its public key. Missing registrations and mismatches
fail before signing. Header members and placement are preserved without filling in optional members or mutating the
supplied model. Header serializers must preserve the supplied algorithm, key ID, and public key.

Headers are protected by default. Set `unprotectedHeaderMembers` for flattened signing or use wrapped headers for
general signing. General signing validates all headers before signing and preserves their order.
Compact and flattened signing accept explicit payload and header serializers; general signing only
needs a payload serializer, because wrapped headers carry their own.

Signing retains the supplied typed payload and headers and the signer-produced signatures.
The wire data retains the serialized bytes used for signing; mutable input objects remain shared with the returned views.

To verify a signature, use the stored input and signature pairs:

* `typedCompact.signatureInput` and `typedCompact.signature`
* `typedFlattened.signatureInput` and `typedFlattened.signature`
* `typedGeneral.signatureInputs` and `typedGeneral.signatures`, index by index

Obtain a verifier for the (trusted) public key through `JwsAlgorithm.Signature.<algorithm>.verifierFor(publicKey)`.
`verify` returns on success and throws `InvalidSignature` otherwise.
Check the header's `alg` against the algorithm you expect before verifying!

!!! warning
    **Always verify the stored signing input.** Recreating it from a typed header or payload can change the bytes.
    Parsing, typed access, and `JwsHeader.jsonWebKey` do not verify a signature or establish key trust.
    Your application must perform signature verification, trust validation, and any application-specific checks.

Wire objects retain opaque headers and algorithms. Typed decoding parses signatures through the registered
`JwsSignatureAlgorithmProvider`s (EC and RSA built in, ML-DSA with [`josef-mldsa`](#ml-dsa)) and rejects other algorithms
and malformed signatures, such as DER-encoded or wrong-length ECDSA signatures, with a `SerializationException`.
A decoded signature retains its `JwsSignatureValue`, so `signature.joseBytes` returns the received bytes. Header decoding checks that `crit` is protected, nonempty, unique, and references present protected parameters.
Signing additionally requires `processCritical = { name -> ... }` to accept every critical parameter. After decoding,
applications must process critical semantics before accepting a verified message.

For complete workflows, see [Issue and Verify a JWT](examples.md#issue-and-verify-a-jwt) and
[Multi-Signer JWS](examples.md#multi-signer-jws).

## Custom Headers and Typed Access

Implement `JwsHeader` for custom headers. Declare wire names and serializers on
implementations, since interface annotations are not inherited; mark unused properties `@Transient`.

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jws-custom-header"
```

1. Your own header members are ordinary serializable properties.
2. `JwsHeader` requires every standard member to be overridden. Those you do not use are `@Transient` and stay `null`.

Typed access to received data goes through `JwsCompact<H, P>(receivedCompactString)`, or `.typed<H, P>(serialFormat)` and
`.typed(payloadSerializer, headerSerializer, serialFormat)` on a raw representation.
`JwsHeaderWrapped(header, setOf("app_claim"))` marks members as unprotected, and also accepts an explicit header serializer.
`JwsTypedSerializerTemplate` takes header and payload serializers. Its `jwsCompactSerializer()`, `jwsFlattenedSerializer()`, and
`jwsGeneralSerializer()` methods return serializers for the corresponding concrete typed views; decoded views use `joseCompliantSerializer`.
Compact JWS values encode as JSON strings; flattened and general JWS values encode as JSON objects.

## JWT Payloads

Application payloads can implement `JwtPayload` for standard RFC 7519 claims. Its `@SerialName` annotations are not
inherited, so implementations must declare their own serialization names. As with other typed classes,
`joseCompliantSerializer` ignores unknown keys when decoding typed payloads.

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JwtExample.kt:josef-jwt-claims"
```

1. `InstantLongSerializer` reads and writes NumericDate values.
2. Add your own claims next to the standard ones.

## JSON Web Key Sets

`JsonWebKeySet` holds a list of `JsonWebKey`s in its `keys` member. It is a plain holder: choosing a key by `kid` is up to you.
Serialize it with `joseCompliantSerializer`.

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jwks-serialize"
```

!!! warning
    A JWKS you publish must only contain **public** keys. Symmetric (`oct`) JWKs carry the secret key itself.

For publishing, selecting by `kid` (using the thumbprint as `kid`), and rotating keys, see
[JWKS and Key Rotation](examples.md#jwks-and-key-rotation).

## ML-DSA

`at.asitplus.signum:josef-mldsa:<mldsaVersion>` adds the ML-DSA algorithms of [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964):
`ML-DSA-65` and `ML-DSA-87` (`JwsAlgorithm.Signature.ML_DSA_65` and `ML_DSA_87`, extension properties imported from
`at.asitplus.signum.indispensable.josef.mldsa`). It is a bridge between _Indispensable Josef_ and _Indispensable ML-DSA_, and
it has the ML-DSA version; see [Post-Quantum Signatures](features.md#post-quantum-signatures).
Signing and verifying additionally needs `supreme-mldsa`.

```kotlin
--8<-- "at/asitplus/signum/examples/josefmldsa/MlDsaJwsExample.kt:josef-mldsa-install"
```

1. ML-DSA signing and verification, as provided by `supreme-mldsa`.
2. Registers the ML-DSA JWS algorithms. **Nothing installs them implicitly, also not for applications that only verify:** until this call, `ML-DSA-65` and `ML-DSA-87` are unknown algorithms. Call both at application startup, before other threads use Signum: registration must not run concurrently with lookups (see [Threads and Late Registration](extensibility.md#threads-and-late-registration)).

```kotlin
--8<-- "at/asitplus/signum/examples/josefmldsa/MlDsaJwsExample.kt:josef-mldsa-sign"
```

1. ML-DSA signers map to their JWS algorithm, just like ECDSA and RSA signers.
2. `AlgHeader` is a minimal `JwsHeader` with only `alg`; see [Custom Headers](#custom-headers-and-typed-access). The protected header is `{"alg":"ML-DSA-65"}`.
3. Decoding checks that the signature has exactly the length of the parameter set.
4. This example is part of _Signum_'s test suite, so this assertion is enforced.
5. Throws `InvalidSignature` if the signature does not match.

ML-DSA-44 (`ML-DSA-44`) is not supported, and a JWS carrying it is rejected like any other unknown algorithm.
AKP keys ([RFC 9964 Section 3](https://www.rfc-editor.org/rfc/rfc9964#section-3)) are not supported either: an ML-DSA
public key has no `JsonWebKey` representation, so a `jwk` header cannot carry it.
Installing the bridge changes how the `alg` of a `JsonWebKey` decodes: `ML-DSA-65` and `ML-DSA-87` decode to the bridge's
algorithms instead of `JsonWebAlgorithm.UNKNOWN`, so keys decoded before and after installation are not equal.

## JWE Scope

_Indispensable Josef_ models and parses JWEs: `JweHeader` (including `epk`, `apu`, and `apv`), the `JweAlgorithm` and `JweEncryption`
identifiers (including the `HPKE-*` algorithms), and the compact five-part `JweEncrypted`.
It ships **no JWE encryption flow**: nothing encrypts or decrypts a JWE for you, and ECDH-ES is **not supported**.
For such protocols, use a vetted implementation instead of assembling key agreement, key derivation, and AEAD by hand!

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jwe-parse"
```

1. `JweEncrypted.deserialize` only parses the five compact segments. Nothing is decrypted or authenticated, and `serialize()` reproduces the input.

## Migration

Upgrading from Signum 3.x? See [JOSE (Indispensable Josef)](migration.md#jose-indispensable-josef) in the migration guide.

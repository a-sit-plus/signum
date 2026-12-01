# COSE Header Buckets

This rewrite builds on Srdjan Stjepanovic's PRs [#506](https://github.com/a-sit-plus/signum/pull/506) and [#507](https://github.com/a-sit-plus/signum/pull/507). Their 29 source commits remain individually attributed in history. The implementation uses upstream kotlinx.serialization 1.13.0, and is shaped after the reworked _Indispensable Josef_.

## Application-owned Headers and Placement

`CoseHeader` is now an interface. Implement one annotated model with the parameters your application uses; interface defaults mean absent parameters and add no fields to a generated serializer. The old convenience data class is retained in compatibility test fixtures as a migration example.

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseHeaders.kt:cose-header-buckets"
```

1. A private-use integer label.
2. Without a `@CborLabel`, the serial name is the text label.
3. The key ID travels in the unprotected bucket in the examples.

Like `JwsHeaderWrapped`, `CoseHeaderWrapped(header, unprotectedLabels)` places the parameters: those whose label is listed go into the unprotected bucket, all others into the protected one. Decoding merges both buckets into one header and reports the unprotected labels. Signers accept a header with `unprotectedLabels`, or a `CoseHeaderWrapped`.

Use `CoseContentType` for integer/text content types, `CoseHeaderLabel` for integer/text critical labels, and `CoseCertificateHash` for `x5t`. They carry their reusable serializers. `X5ChainSerializer` encodes a single certificate as a byte string and a chain as an array. Critical lists must be nonempty. Custom nested values and required fields use ordinary generated serializers.

VCK consumers should replace concrete `CoseHeader(...)` calls with their own annotated models, and replace `CoseSigned<Payload>` with `CoseSign1<Header, Payload>`. `CoseHeaderBase`, `CoseTyped` aliases, and the old prepare/sign/create sequence are removed. `CoseSigned`, `CoseMac`, `CoseBytes`, and `CoseInput` exist only as test fixtures; there is no parallel production implementation or JSON wire adapter.

## Signing, Decoding, and Serialization

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-create"
```

1. `SigningHeader` is the application's header model. Without `unprotectedLabels`, all parameters are protected.
2. `encodeToByteArray()` writes the message byte-exactly.

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-raw-typed"
```

1. The raw message needs no model: the unprotected header is a `CborRaw`.
2. `typed` decodes the header and the payload. Verify `typed.signatureInput()` against `typed.signature`.

Explicit serializers are accepted by `sign1(header, payload, payloadSerializer, headerSerializer, …)` and `.typed(payloadSerializer, headerSerializer)`, in the order `JwsSigner` and `JwsFlattened.Raw.typed` use. Typed views carry generated serializers for embedding, and `CoseTypedSerializerTemplate` creates them from header and payload serializers.

`CoseMacCreator(CoseAlgorithm.MAC.HS256, key).mac0(header, payload, unprotectedLabels)` creates a MAC using the existing Signum primitive. Validate the returned/decoded tag against the selected trusted algorithm and key before accepting its contents. A supplied key identifier is compared to the creator's identifier when configured. Signers compare `kid` to `publicKey.coseKid` when available; identifiers remain key-selection hints, not trust anchors.

Signers check the declared algorithm, digest, curve, key identifiers, bucket conflicts, critical placement, and critical references before signing. Multiple candidates require an unambiguous key selection. No signature length or certificate issuer-signature algorithm is used to infer the signing algorithm.

## Detached Payloads and Byte Preservation

Pass `detached = true` when creating a detached message. The created typed view exposes `detachedPayload`, the exact serialized bytes to transport externally, without serializing the payload again. Decoding keeps `raw.plainPayload == null`, `isDetached == true`, a null typed payload, and no cached detached bytes. Authentication requires `signatureInput(detachedPayload = originalPayloadBytes)` or `macInput(detachedPayload = originalPayloadBytes)`. Attached empty byte strings remain attached; supplying detached bytes to an attached message is rejected. External AAD must match creation exactly and is never carried in the envelope.

`Raw(bytes)` parses the whole message with our own CBOR parser and `encodeToByteArray()` writes it back unchanged: the protected header and payload bytes, and the unprotected header including parameters no model declares, tags and non-preferred encodings. New empty protected maps encode as `h''`; both received `h''` and `h'a0'` are preserved. Envelopes are emitted untagged; an outer COSE tag (18, 17 or 98) is accepted on parsing.

When a message is embedded inline in another serializable class, kotlinx-serialization handles it, and cannot read or write the bytes of the inline unprotected map. A single internal serializer rebuilds that map item by item instead: tags inside it are lost and its encoding is normalized. Protected header and payload bytes stay exact, so authentication is unaffected.

Payload creation keeps the legacy wire policy: `ByteArray` is opaque content, `CborRaw` is written verbatim, and other types are CBOR-encoded, wrapped in a byte string, then tagged with tag 24. Decoding unwraps a byte string only if it is tagged with 24, and decodes everything else directly. Typed reserialization uses the original payload bytes rather than re-encoding decoded values, including fractional NumericDates. Concrete CWT fields should use the public `InstantLongSerializer` for integer/float NumericDate compatibility. Treat published message values and their byte arrays as immutable.

## Critical Parameters and Conformance

`crit` is protected, nonempty, contains unique labels, and refers to parameters actually present in the protected bucket. Signing requires `processCritical = { label -> ... }` to process each listed parameter; returning false rejects signing. After decoding, applications must similarly process every `typed.header.criticalHeaders` entry before accepting a verified message. Structural decoding alone does not process application semantics or establish certificate/key trust.

Both buckets are checked over all of their labels, including labels the model does not declare: duplicate labels in a bucket, labels in both buckets, a `crit` outside the protected bucket or referring to a missing parameter, and `IV` together with `Partial IV` are rejected. Header labels must be integers or text strings.

The integer/text and `x5chain` union decoders, and the NumericDate decoder, probe types inside a live decoder. They depend on upstream CBOR rejecting the wrong major type before consuming the item. Regression tests cover following fields, alternative representations, truncation, and malformed input; recheck those tests when changing serialization versions.

## Multiple Signatures and CWT Claims

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign-multi"
```

1. Each signature's algorithm (and key ID, if any) selects one of the signers.
2. One `CoseHeaderWrapped` per signature, each with its own placement.
3. Decoding keeps the order of the signatures and each protected encoding.
4. Each signature is verified against its own `Sig_structure`.

`CoseSign.Raw` decodes without any model. Its `.typed<BodyHeader, SignerHeader, Payload>()` preserves signature order and each protected encoding. Body and signature parameters must have disjoint labels. Every signer is validated before any signer runs, and all signatures share one payload serialization. `signatureInput(index)` uses the five-element `Signature` context, while Sign1 uses the four-element `Signature1` context. Their wire structures remain distinct even for a single signature.

`CwtClaims` provides the common CWT properties, like `JwtPayload`. Implement it in concrete annotated models and narrow a header's `cwtClaims` property to your concrete claims type. `CborWebToken` also implements this interface for migration. Arbitrary COSE payloads do not have to implement `CwtClaims`.

## API Alignment and Conversion Migration

`SpecializedPublicKey.toPublicKey()` and `SpecializedSymmetricKey.toSymmetricKey()` now return keys directly
and throw on invalid, missing, or unsupported parameters. This changes both COSE keys and JWK implementations.
COSEF's `toCoseKey()`, `toCoseAlgorithm()`, factories, and deprecated decoding helpers also return values directly.
Remove the corresponding `.getOrThrow()` calls. Cryptographic equality returns false for an unconvertible key.
Supreme's encryption and decryption adapters propagate conversion errors as exceptions.

`CoseSigner` and `JwsSigner` retain all registered keys, including keys sharing an algorithm. Among compatible keys,
one exact `kid` match wins over unlabeled keys; multiple exact matches are ambiguous. Without an exact match, an
application-supplied ID is allowed only for a sole compatible key with no configured ID. Multiple compatible keys need
an unambiguous ID. Unknown IDs and conflicting configured IDs are rejected before signing. All multi-signature requests
are checked before the first signer runs. COSE IDs compare byte contents; JOSE IDs compare strings.

Typed Sign1 and Sign decoding interprets every signature eagerly. Missing signature algorithms and malformed signature
encodings fail during typed construction; raw messages remain available for opaque inspection and round trips.
Curve-specific ESP algorithms validate ECDSA signature length against their required curve. Generic ES algorithms retain
curve-independent decoding; verification must use the trusted key's actual curve. Read-only COSE views are covariant,
and typed views have structural equality.

Existing valid wire encodings remain compatible: opaque byte-array payloads, legacy tag-24 payload creation, received
protected/payload bytes, empty protected encodings, AAD, and attached/detached distinctions are unchanged.
No automatic Sign1/Mac0 dispatch is introduced. Header creation decodes the serialized buckets for validation and returns those decoded header views.

# Migration from Signum 3.x / Supreme 0.x

## Overview

Signum 4.0 and Supreme 1.0 open Signum to third-party extensions for algorithms, providers and platforms, with breaking changes to existing APIs. Most changes are mechanical: rename types, update imports and remove `KmmResult` handling. JOSE, certificates and PKIX, and ASN.1 have been reworked. The ASN.1 engine is now awesn1.

| 3.x / 0.x | 4 / 1 | Note |
| --- | --- | --- |
| `at.asitplus.signum:indispensable` | `at.asitplus.signum:indispensable` | Exposes awesn1 `crypto`, `oids` and `kxs-io` as API dependencies. |
| `at.asitplus.signum:indispensable-asn1` | `at.asitplus.awesn1:crypto`, `at.asitplus.awesn1:oids`, `at.asitplus.awesn1:kxs-io` | The old artefact is no longer published. _Indispensable_ brings the replacements as API dependencies. |
| `at.asitplus.signum:indispensable-oids` | `at.asitplus.awesn1:oids` | The old artefact is no longer published. |
| `at.asitplus.signum:indispensable-josef` | `at.asitplus.signum:indispensable-josef` | The old JWT and attestation payload models are removed. |
| `at.asitplus.signum:indispensable-cosef` | `at.asitplus.signum:indispensable-cosef` | The coordinates are unchanged. |
| None | `at.asitplus.signum:indispensable-pkix` | Adds typed extensions, names, attributes, trust anchors and validation interfaces. |
| `at.asitplus.signum:supreme` | `at.asitplus.signum:supreme` | `JKSProvider` is also available on Android. |

Signum 4.0 and Supreme 1.0 are built with Kotlin 2.4.21. See the [changelog](CHANGELOG.md) for the complete list of changes.

!!! tip
    Deprecated typealiases keep many old names compiling. Follow the IDE's replacement suggestions first; this guide covers everything they cannot.

<!-- migration:core:start -->

## Startup

## No More KmmResult

## Renamed Types

## Moved Packages

## Keys, Signers and Verifiers

### Ephemeral Signers

### Signing and Verifying

### Signers from Private Keys

### Exporting Private Keys

### Platform Key Stores

#### JVM

#### Android

#### iOS

### EphemeralKey

### Verifier Configuration

### DSL Imports

### Suspending Operations

## Algorithms, Curves and Entries

## Encryption, MACs, Digests and Key Derivation

### Symmetric Encryption

### Digests

### MACs

### Key Derivation

### Asymmetric Encryption

### Key Agreement

<!-- migration:core:end -->

<!-- migration:asn1pkix:start -->

## ASN.1 and awesn1

### Keys: DER, PEM and TLV

### Algorithm Identifiers

### Embedding in ASN.1 Structures

### Certificates

## Certificates, CSRs and PKIX

### Creating Certificates

### Certification Requests

### Extensions

### Names

<!-- migration:asn1pkix:end -->

<!-- migration:jc:start -->

## JOSE (Indispensable Josef)

In Signum 3.x, `JwsHeader` was a data class; in Signum 4, it is an interface that an application implements. Decoded views (`JwsCompact`, `JwsFlattened` and `JwsGeneral`) are now separate from their raw wire forms (`JwsRaw` and each form's `.Raw` type). Signing now goes through `JwsSigner`. `JwsSigned`, `JsonWebToken` and the JWT and attestation models were removed.

| 3.x | 4 |
|---|---|
| `JwsSigned<P>(header, payload, signature, plainSignatureInput)`; `JwsSigned.deserialize(…)` returned `KmmResult`; `serialize()` emitted compact form | `JwsCompact<H, P>` holds a typed header, payload, `Signature`, input and raw form; use `toString()` for compact form |
| `JWS` (`plainPayload`, `getPayload`, `SerialNames`, `JwsSerializer`) | `JwsRaw` keeps the wire-level members; source file renamed from `Jws.kt` to `JwsRaw.kt` |
| `JwsCompact` combined wire fields and typed values (`plainProtectedHeader`, `plainPayload`, `plainSignature`, `jwsHeader`, `signature`, `signatureInput`) | `JwsCompact.Raw` is the wire object; `JwsCompact<H, P>` is its typed view |
| `JwsFlattened` combined wire fields and typed values | `JwsFlattened.Raw` is the wire object; `JwsFlattened<H, P>` is its typed view |
| `JwsGeneral` exposed `signatureElements`, `jwsHeaders`, `signatures`, `signatureInputs` and `appendSignature(JwsFlattened)` | `JwsGeneral.Raw` and `JwsGeneral<H, P>` expose the wire form and typed view; `Raw.appendSignature` takes `JwsFlattened.Raw` |
| `SignatureElement` exposed `jwsHeader`, `unprotectedHeader: JwsHeader.Part?` and `protectedHeader` | `unprotectedHeader` is a `JsonObject?`; use `.typed` to decode a typed view |
| `JwsHeader` was the data class containing the standard header fields, including timestamps and attestation fields; `publicKey` was derived from the JWK | `JwsHeader` is an interface; implement it with a serializable data class. It retains the standard fields listed in its API, including `crit`; use `jsonWebKey?.toPublicKey()` for the key |
| `JwsHeader.Part`, `fromParts`, `toPart` and protected-header constructor parameters | `JwsHeaderWrapped<H>` combines the typed header with protected and unprotected JSON; use its constructors and `fromParts` / `fromJsonObjects` |
| `JwsTyped<J, P>` wrapped a `JWS`; the `JWS.typed()` extension was declared with generic parameters `<P, J : JWS>` and returned `JwsTyped<J, P>` | `JwsTyped<J, H, P>` is a sealed typed view; call `typed<H, P>()` on a raw concrete form |
| `JwsCompactTyped<P>`, `JwsFlattenedTyped<P>`, `JwsGeneralTyped<P>` | `JwsCompact<H, P>`, `JwsFlattened<H, P>`, `JwsGeneral<H, P>` |
| `JwsProtectedHeaderSerializer` | Removed |
| `JwsHeader.publicKey`, `keyAttestationParsed`, `verifierAttestationParsed` | Removed from the interface; use `header.jsonWebKey?.toPublicKey()` for the key |
| `JsonWebToken` and the JWT attestation models | Removed; implement `JwtPayload` with an application claims type and use `JwtClaimNames` |
| `CryptoPublicKey.jwkId` | `PublicKey.jwkId` and `SymmetricKey<*>.jwkId` |
| `JsonWebKey.toCryptoPublicKey()` / `CryptoPublicKey.toJsonWebKey()` | `JsonWebKey.toPublicKey()` / `PublicKey.toJsonWebKey()`; conversion returns a value or throws |
| `JsonWebKey.curve` used `ECCurveSerializer` | Use `JwkCurveSerializer`; supported curves are P-256, P-384 and P-521, and unsupported custom curves fail during encoding |
| `JwsAlgorithm.Signature.algorithm` lived on the sealed base type | The algorithm is on `.EC` and `.RSA` subclasses; ES256 is curve-bound to P-256 and compare algorithms with `equalsCryptographically` |
| JOSE algorithms implemented `Enumerable`; `entries` was `Iterable`, `List` or `Collection` | Enumeration markers were removed; `entries` is a `Set` of currently known values |
| `JwsAlgorithm.Signature.ES256.algorithm` was `SignatureAlgorithm.ECDSAwithSHA256` | It is `EcdsaAlgorithm(SHA256, SECP_256_R_1)` |
| `JweAlgorithm.Symmetric.algorithm` had three symmetric type parameters | `SymmetricEncryptionAlgorithm` has two type parameters |
| `JweEncrypted.deserialize` returned `KmmResult`; `JweEncryptedSerializer` lived in `ConfirmationClaim.kt` | Deserialization returns a value or throws; `JweEncryptedSerializer` has its own file |
| `JweEncryption.text` | Deprecated alias retained; use `JweEncryption.identifier` |
| `JwsTyped(protectedHeader, payload, signer)` or `JwsCompact(protectedHeader, payload, signer)` constructed signed output | `JwsSigner(signers).signCompact(header, payload)` returns `JwsCompact<H, P>` |
| `JwsTyped(protectedHeader, unprotectedHeader, payload, signer)` or `JwsFlattened(protectedHeader, unprotectedHeader, payload, signer)` | `JwsSigner(signers).signFlattened(header, payload, unprotectedHeaderMembers = …)` returns `JwsFlattened<H, P>` |
| `JwsGeneral(listOfFlattened)` / `List<JwsFlattened>.toJwsGeneral()` | Use `JwsSigner(signers).signGeneral(…)` or `List<JwsFlattened.Raw>.toGeneral()` |
| `JwsCompact(base64UrlString)` decoded an untyped compact value; `JwsCompact.parse<P>` and `JwsTyped<P>(string)` returned `KmmResult` | Parse as `JwsCompact.Raw(string)`, then call `raw.typed<H, P>()`, or construct `JwsCompact<H, P>(string)`; malformed input throws `SerializationException` |
| `jws.getPayload<P>(serialFormat)` returned `KmmResult<P>` | `raw.getPayload<P>(payloadFormat)` returns `P` or throws |
| `toJwsFlattened()`, `toJwsCompact()`, `toJwsGeneral()` and typed conversion variants | Use `toFlattened()`, `toCompact()` and `toGeneral()` on raw or typed values |
| None | `JwsTypedSerializerTemplate(headerSerializer, payloadSerializer)` with `jwsCompactSerializer()`, `jwsFlattenedSerializer()` and `jwsGeneralSerializer()` |
| Typed constructors and `copy()` were public | Internal |
| Wire objects exposed `jwsHeader` and `signature` | Typed views expose `header` and `signature`; decoding does not verify the signature |
| `JwsCompactStringSerializer` | Removed |
| `InstantLongSerializer` was in `josef.io` | The JOSE-specific serializer was deleted; use the shared `indispensable.io.InstantLongSerializer` where needed |

### Headers

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/josef/LegacyJoseExamples.kt:legacy-jws-header"
    ```
    1. `JwsHeader` was a concrete data class whose standard fields could be supplied to its constructor.
    2. The constructor was replaced by implementing `JwsHeader` and supplying its interface properties.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jws-custom-header"
    ```
    1. Add application-specific fields to the implementing serializable type.
    2. Supply the standard interface properties that the application does not serialize.

### Signing

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/josef/LegacyJoseExamples.kt:legacy-jws-sign"
    ```
    1. The typed payload was encoded into the signing input and passed to the signer callback.
    2. The raw signature bytes were interpreted using the header algorithm.
    3. `JwsSigned` carried the header, payload, signature and signing input.
    4. `JwsSigned.serialize()` was replaced by `JwsCompact.toString()` for compact output.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jws-sign-minimal"
    ```
    1. `JwsSigner` selects the signer and creates the JWS.
    2. The result is a typed `JwsCompact`.
    3. `toString()` returns its compact representation.
    4. The typed result exposes the selected algorithm for later verification.

### Parsing

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/josef/LegacyJoseExamples.kt:legacy-jws-parse"
    ```
    1. Deserialization returned `KmmResult`, so callers unwrapped it.
    2. The typed payload access was replaced by decoding a raw form with `typed<H, P>()`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jws-raw-parse"
    ```
    1. Parse the compact token as a raw wire form; invalid input throws.
    2. The raw form exposes protected-header and payload bytes before typed decoding.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jws-typed"
    ```
    1. Resolve the raw form to a typed view using the header and payload types.

### JWT Claims

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/josef/LegacyJoseExamples.kt:legacy-jwt"
    ```
    1. `JsonWebToken` was replaced by an application type implementing `JwtPayload`.
    2. The old claims were encoded with the JOSE serializer.
    3. This concrete model was replaced by an application `JwtPayload` implementation.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/josef/JwtExample.kt:josef-jwt-claims"
    ```
    1. Use the shared NumericDate serializer for time claims.
    2. Add application-specific claims to the type implementing `JwtPayload`.

### JSON Web Keys

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/josef/LegacyJoseExamples.kt:legacy-jwk"
    ```
    1. The public key was converted to JWK with `toJsonWebKey()`.
    2. `toCryptoPublicKey()` and its `KmmResult` were replaced by `toPublicKey()` returning a value or throwing.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jwk-from-key"
    ```
    1. `PublicKey.toJsonWebKey()` returns the JWK directly.
    2. The result can be encoded with the JOSE serializer.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jwk-to-key"
    ```
    1. `toPublicKey()` returns the key or throws; its `jwkId` carries the key identifier.


## COSE (Indispensable Cosef)

For received COSE messages, protected header bytes are retained and used to reconstruct the signature input, as required by RFC 9052 §4.4. `CoseBytes` equality now compares these bytes. `CoseSigned` changed from `val (protectedHeader, unprotectedHeader, payload, signature, wireFormat) = signed` to `val (payload, signature, wireFormat) = signed`; `CoseMac` similarly changed from `val (protectedHeader, unprotectedHeader, payload, tag, wireFormat) = mac` to `val (payload, tag, wireFormat) = mac`. The header properties remain available as getters. `CoseSigned.create` now accepts `Signature` and encodes its COSE representation. `criticalHeaders` changed from `String?` to `List<CoseHeaderLabel>?`, and `contentType` from `String?` to `CoseContentType?`. `CoseKey` conversion now uses `PublicKey` and returns plain values; `fromIosEncoded` was removed. `CoseAlgorithm` no longer implements `Enumerable`, and its `entries` is a `Set`; signature algorithms use the curve-bound Signum algorithm types. Custom curves are not supported by `ECCurve.toCoseCurve()`. COSE codecs return values directly and throw on failure. The COSE `InstantLongSerializer` is deprecated and delegates to `indispensable.io.InstantLongSerializer`.

### Creating COSE_Sign1

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/cosef/LegacyCoseExamples.kt:legacy-cose-sign1"
    ```
    1. Preparation returned `CoseInput` from the protected header and payload; the `CoseSigned.prepare()` flow was retained.
    2. The signer returned `CryptoSignature.RawByteEncodable`; the `CoseSigned.create()` parameter was replaced by `Signature`.
    3. The old signature argument was replaced by `Signature` in `CoseSigned.create()`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-prepare"
    ```
    1. Prepare the bytes to sign using the current API.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-create"
    ```
    1. `sign` returns a signature directly; `CoseSigned.create` takes `Signature`.
    2. Create the signed structure.
    3. Serialize it.

### Verifying COSE_Sign1

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/cosef/LegacyCoseExamples.kt:legacy-cose-verify"
    ```
    1. Deserialization returned `KmmResult`; this was replaced by the direct `CoseSigned.deserialize()` result.
    2. The input preparation was replaced by `verifier.verify(received.prepareCoseSignatureInput(), received.signature)`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-sign1-verify"
    ```
    1. Deserialization returns the message directly.
    2. Narrow the algorithm and select a verifier.

### Header Parameters

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/cosef/LegacyCoseExamples.kt:legacy-cose-header"
    ```
    1. These string fields were replaced by `List<CoseHeaderLabel>` and `CoseContentType`.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-header-crit"
    ```
    1. Critical headers are typed labels; RFC 9052 requires a non-empty list.
    2. Build the set of labels understood by the application.

### COSE Keys

=== "Signum 3.x / Supreme 0.x"

    ```kotlin
    --8<-- "at/asitplus/signum/legacy/cosef/LegacyCoseExamples.kt:legacy-cose-key"
    ```
    1. `toCoseKey()` returned `KmmResult`.
    2. `toCryptoPublicKey()` returned `KmmResult`; it was replaced by `toPublicKey()` returning a value or throwing.

=== "Signum 4 / Supreme 1"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-key-from-key"
    ```
    1. `PublicKey.toCoseKey()` returns the COSE key directly.
    2. Encoding the key is handled by the COSE serializer.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-key-to-key"
    ```
    1. `toPublicKey()` returns the key or throws.

!!! tip "New in Signum 4"
    COSE can now retain and authenticate the exact protected-header bytes received on the wire. The new header parameters include `x5t` (`CoseCertificateHash`), `x5u` (`certificateUrl`) and `CWT Claims` (`cwtClaims`).

    ```kotlin
    --8<-- "at/asitplus/signum/examples/cosef/CoseExamples.kt:cose-raw-protected-header"
    ```
    1. `foreignBytes` holds a `COSE_Sign1` written by a sender that encodes its protected header differently from _Signum_ (entries in a different order).
    2. The bytes exactly as they were transferred.
    3. `publicKey` is the sender's public key. The cast assumes a signature algorithm; check it as shown in [COSE_Sign1](#verifying-cose_sign1).
    4. Verification runs over the received bytes, not over a re-encoding of the parsed header.
    5. Forwarding the structure writes the received bytes unchanged.
    6. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.

<!-- migration:jc:end -->

<!-- migration:core:start -->

## Serialization Details

## Platform Notes

## Dependency Updates

<!-- migration:core:end -->

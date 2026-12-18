# Examples

!!! warning "P-256 is a default, not a recommendation"
    _Supreme_ defaults to P-256 because it is the curve that secure hardware supports
    ([Ephemeral Keys](supreme.md#ephemeral-keys-and-ephemeral-signers)). Where no hardware forces it on you, P-384 has
    the larger security margin. So where an example generates its own EC keys, it sets the curve explicitly: P-384,
    unless the example needs another.

    A large enough quantum computer breaks every elliptic curve, so **move to ML-DSA where you can**. The
    [ML-DSA add-on](mldsa.md) has the details, and [Dual-Signed JWS](#dual-signed-jws-es384-plus-ml-dsa-65) shows a
    move that does not bet everything on one algorithm.

Real tasks, solved end to end: a small PKI, JWTs and key rotation, post-quantum dual signatures, CWT claims in COSE,
password-protected data, and five providers of our own. Every example on this page compiles and runs in _Signum_'s test suite on every documented target, so if
it is printed here, it works. The modules each example needs are listed right below its heading.

That is also why some examples end in an assertion: the test suite checks that the example does what we claim. Your
production code can do without those lines.

!!! tip "Looking for ASN.1 or Attestation?"
    * Handling ASN.1 has become awesn1's job, and [Where Signum Meets awesn1](migration.md#where-signum-meets-awesn1) shows
      how the two fit together.
    * End-to-end attestation flows, such as issuing binding certificates, are what
      [_Warden Supreme_](https://a-sit-plus.github.io/warden-supreme/) is for.

## Mini PKI: Certificate Chain Creation

!!! info "Modules"
    This example requires _Supreme_ and _Indispensable PKIX_. It **creates** certificates; it does not validate chains.

Every PKI starts with a root. Here we build a small one: a self-signed root CA, an intermediate CA below it, and a
TLS leaf certificate. _Supreme_ signers issue the certificates, and the typed extension constructors of
_Indispensable PKIX_ fill them in. Validating the chain is a different job, left to the
[validation interfaces](indispensable-pkix.md#validation-interfaces) you implement yourself.

First, install _Supreme_ and the PKIX types, create three ephemeral P-384 signers, and fix the validity period, so
the example does not depend on the clock:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/CertificateChainExample.kt:pkix-chain-keys"
```

1. Registers _Supreme_ as the operation provider that creates and verifies signatures.
2. Registers the PKIX decoders, so extensions and names are read and written as typed classes.
3. A fixed validity period instead of the clock keeps the dates the same on every run. Keys and signatures are random all the same.
4. A signer for a fresh, ephemeral P-384 key, signing with ECDSA and SHA-384. The intermediate and leaf signers are created the same way.

The root vouches for itself: issuer and subject are the same name, and the root signs its own `TbsCertificate`.
`BasicConstraints` makes it a CA that allows at most one more level of CAs below it, and `KeyUsage` restricts what
its key may do. Every certificate in the chain carries a `SubjectKeyIdentifier` for its own key and an
`AuthorityKeyIdentifier` for its issuer's key, so a path builder can link each certificate to its issuer by key, not
only by name.

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/CertificateChainExample.kt:pkix-chain-root"
```

1. A distinguished name made of an organization and a common name. It is both issuer and subject of the root.
2. The key identifier is the SHA-256 hash of the DER-encoded `SubjectPublicKeyInfo`, method 4 of [RFC 7093 Section 2](https://www.rfc-editor.org/rfc/rfc7093.html#section-2). All three certificates derive their identifiers this way.
3. The root signs its own `TbsCertificate`, which yields a `Certificate`.
4. Issuer and subject are identical, which makes the certificate self-issued.
5. This certificate is a CA. At most one further CA level may follow below it.
6. The key may only be used to sign certificates and revocation lists.
7. Identifies this certificate's key, so that issued certificates can refer to it.
8. A self-signed certificate refers to its own key. [RFC 5280 Section 4.2.1.1](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.1) allows a root to omit this extension, but with it, every certificate in the chain links to its issuer the same way.

The root signs the intermediate CA. Its `AuthorityKeyIdentifier` points at the root's `SubjectKeyIdentifier`, and a
path length constraint of zero means it may issue end-entity certificates only:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/CertificateChainExample.kt:pkix-chain-intermediate"
```

1. The intermediate CA's own distinguished name.
2. The root's signer signs this certificate, so the root is the issuer.
3. The issuer name is the root's subject name, which links the two certificates.
4. The certificate carries the intermediate's public key, not the signer's, so the intermediate can later sign certificates itself.
5. A path length constraint of zero: this CA may only issue end-entity certificates.
6. The intermediate's own key identifier, which the leaf refers to.
7. Refers to the root's key identifier, so that the issuer's certificate can be found.

The intermediate signs the leaf. The leaf is no CA, may be used for `serverAuth`, and lists its host names as
`SubjectAlternativeName`:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/CertificateChainExample.kt:pkix-chain-leaf"
```

1. The leaf's key identifier, derived like the others. End-entity certificates should carry one, CA certificates must.
2. The intermediate's signer signs the leaf.
3. The issuer is the intermediate CA.
4. An end-entity certificate: it must not be used to issue certificates.
5. The key may only be used to create digital signatures, as required for a TLS server.
6. The certificate may be used to authenticate a TLS server.
7. The host names this certificate is valid for.
8. Refers to the intermediate's key identifier.

All that is left is to export the chain as PEM:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/CertificateChainExample.kt:pkix-chain-pem"
```

1. A `CertificateChain` lists the leaf first and the root last. `leaf` and `root` pick them out.
2. Encodes every certificate as a PEM block and joins them into a single string.

[_Indispensable PKIX_](indispensable-pkix.md#typed-extensions) lists all typed extensions, and [_Supreme_](supreme.md#signature-creation) covers signers.

## CSR to Certificate

!!! info "Modules"
    This example requires _Supreme_ and _Indispensable PKIX_. No attestation is involved.

The classic way into a PKI: a client asks for a certificate with a certification request, and a back-end checks
the request and issues the certificate. As before, `Signum.installSupreme()` and `Signum.installPkix()` ran at
startup, so the snippets skip them.

The client signs a `TbsCertificationRequest` with an ephemeral signer. The `SubjectAlternativeName` it asks for
travels in the CSR's extension request:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/CsrIssuanceExample.kt:pkix-csr-create"
```

1. The client's ephemeral P-384 signer. Its key pair is the one the certificate will be issued for.
2. Signs the request with the client's private key. The signature proves possession of that key.
3. The public key that the certificate is requested for.
4. The extension request: extensions the client asks the CA to include in the certificate.
5. Encodes the signed request as PEM, ready to be sent to the back-end.

The back-end parses the PEM and verifies the CSR's signature, which proves that the requester holds the private
key. Then it copies the requested name into a certificate and signs it with its own key:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/CsrIssuanceExample.kt:pkix-csr-issue"
```

1. Parses the PEM into a `CertificationRequest`.
2. Verifies the signature against the public key contained in the request. Throws if it does not match.
3. Picks the requested `SubjectAlternativeName` from the extension request.
4. The back-end's signer. A real CA would load its key instead of generating one.
5. Signs the new certificate with the CA's key.
6. The subject is taken over from the request.
7. The certificate is issued for the public key from the request.
8. Copies the requested names into the certificate.

!!! warning "A CSR asks, it does not prove"
    Copying a requested name into a certificate is a policy decision. A real back-end first checks that the requester
    is entitled to **every** name it asks for. Otherwise, anyone can get a certificate for your bank's domain.

## Working with Someone Else's PKI

!!! info "Modules"
    This example requires _Indispensable PKIX_. It uses the PKIX types without an operation provider.

Most certificates you meet were not issued by your own code. This example takes apart a chain that a third party
issued, without any operation provider involved.

Parsing is a single call. Install the PKIX types first, so extensions and names decode into their typed classes:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/ForeignPkiExample.kt:pkix-foreign-parse"
```

1. Registers the PKIX decoders, so extensions and names decode into their typed classes.
2. `foreignChainPem` is a PEM-encoded chain issued by a third party. `Certificate.fromAsn1.list` parses every certificate in it.
3. `CertificateChain.leaf` is the first certificate of the chain: the end-entity certificate.
4. `CertificateChain.root` is the last one. Here it is self-issued, but that alone does not make it a trust anchor: your trust store decides which roots you trust.

Extensions and names are read by type: `findExtension` returns the typed extension or `null`, and a `Name`'s
`commonNames` lists every `CommonName` attribute, those hiding in multi-valued RDNs included:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/ForeignPkiExample.kt:pkix-foreign-typed"
```

1. The leaf's typed `KeyUsage` extension, or `null` if it has none. The next line does the same for the authority key identifier.
2. The same lookup works on any certificate, here on the root. The next line reads its subject key identifier.
3. `commonNames` lists all `CommonName` attributes of the subject. `single()` insists on exactly one.
4. Renders the issuer name as an RFC 4514 string, most specific RDN first.

Sooner or later, a certificate carries an extension that _Signum_ has never heard of. The critical ones deserve your
attention: a relying party must reject a certificate with a critical extension it does not understand. So we first
filter the leaf's extensions by criticality. Then we peek behind the curtain with the `SignumInternals` opt-in, to
show that the unknown extension is not lost: it is kept as a `CertificateExtension.Unknown`, OID and criticality
included.

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/ForeignPkiExample.kt:pkix-foreign-unknown"
```

1. Every extension has a `critical` flag. This picks the critical ones and collects their OIDs.
2. `CertificateExtension.Unknown` is internal, hence the opt-in. Don't depend on it in production; it is here only to show that nothing gets dropped.
3. OID and criticality are all there is to know about the retained extension.

Parsed values remember their encoding, so re-encoding a parsed chain gives back exactly the bytes that came in:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/ForeignPkiExample.kt:pkix-foreign-reencode"
```

1. Extracts the original DER bytes from the PEM blocks by hand, without _Signum_'s parser.
2. Parses the chain with _Signum_.
3. Encodes every parsed certificate back to DER.
4. The test suite enforces this; production code has no use for it.

That even holds for extensions with a malformed body. They fall back to an unknown extension and still re-encode
byte for byte:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/ForeignPkiExample.kt:pkix-foreign-malformed"
```

1. The DER encoding of a critical `certificatePolicies` extension (OID 2.5.29.32) whose body is not a valid `CertificatePolicies` value.
2. Decoding does not fail. The malformed extension is kept as an unknown extension.
3. Encodes the extension again.
4. The test suite enforces this; production code has no use for it.

This is the split between semantic classes and representations at work. [_Indispensable_](indispensable.md#semantic-data-classes-vs-representations),
[Unknown vs. Malformed Values](indispensable-pkix.md#unknown-vs-malformed-values) and [Representations and Encoding](extensibility.md#representations-and-encoding)
explain the idea.

## Issue and Verify a JWT

!!! info "Modules"
    This example requires _Supreme_ and _Indispensable Josef_.

The JWT is the workhorse of web authentication, so here is a complete round trip: an issuer creates an ES384-signed
JWT in compact serialization, with a custom header member and typed claims, and a relying party verifies it.

Issuer and relying party share two classes of the application's own. `AppHeader` implements `JwsHeader` and adds a
`tenant` member:

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JoseExamples.kt:josef-jws-custom-header"
```

1. The application's own header member, an ordinary serializable property.
2. `crit` stays serialized, so that the relying party sees every parameter a sender marks as critical.
3. `JwsHeader` requires every standard member to be overridden. Kotlin does not inherit annotations from interfaces, so the wire names are declared here, and the members this application does not use are `@Transient` and stay `null`.

`AppClaims` implements `JwtPayload` with the registered claims the application uses, plus one of its own:

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JwtExample.kt:josef-jwt-claims"
```

1. RFC 7519 allows `aud` as an array of strings or, for one audience, as a plain string. `JwtAudienceSerializer` reads both into a list and writes a single audience back as a string.
2. `InstantLongSerializer` reads and writes NumericDate values.
3. The application's own claim, next to the registered ones.

[Custom Headers and Typed Access](indispensable-josef.md#custom-headers-and-typed-access) and
[JWT Payloads](indispensable-josef.md#jwt-payloads) explain the rules for both. The issuer signs with an ephemeral
P-384 signer:

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JwtExample.kt:josef-jwt-issue"
```

1. A `JwsSigner` picks the signer from the header's algorithm, and from its key ID where the signer's key has one. `signer` is an ephemeral P-384 signer.
2. `ES384` selects the signer, `typ` marks the token as a JWT, and `tenant` is `AppHeader`'s custom member. Header members are protected by default.
3. The claims, an `AppClaims` instance.
4. `issuedAt` is the issuance time as a `kotlin.time.Instant`. `iat` and `exp` are written as NumericDate values.
5. `toString()` produces the compact serialization: header, payload and signature, separated by dots.

The relying party parses the token and verifies it:

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JwtExample.kt:josef-jwt-verify"
```

1. Parsing yields the typed header and payload. It does **not** verify anything.
2. JWS lets the token choose its own algorithm, so check that it is the one you expect **before** verifying.
3. `publicKey` is the issuer's public key. Whether to trust it is the application's call.
4. Throws `InvalidSignature` if the signature does not match.
5. A valid signature says nothing about time. Checking `exp` and the remaining claims is up to you. `now` is the current time.

Deciding which keys to trust is up to your application. [_Indispensable Josef_](indispensable-josef.md#serialization-and-verification)
has the general rules for verification.

## Multi-Signer JWS

!!! info "Modules"
    This example requires _Supreme_ and _Indispensable Josef_.

Sometimes one signature is not enough: two parties co-sign, or you are migrating from one key type to another. A
JWS can carry several signatures over the same payload. Here, an ES384 and an ES512 key sign the same claims, and
the result is serialized as general JWS JSON. Both signatures share the payload, but each has
its own protected header.

```kotlin
--8<-- "at/asitplus/signum/examples/josef/MultiSignerJwsExample.kt:josef-multisig-sign"
```

1. A `JwsSigner` picks each signer from the header's algorithm, and from its key ID where the signer's key has one. Ephemeral keys have none, so here the two algorithms tell the signers apart. `es384Signer` is an ephemeral P-384 signer, `es512Signer` an ephemeral P-521 signer.
2. Each signature gets its own header. The wrapper states which of its members are unprotected.
3. `tenant` is marked as an **unprotected** header member. It travels next to the signature and is not covered by it.
4. A general JWS serializes as a JSON object with a `signatures` array.

!!! warning "Unprotected means unprotected"
    Nothing guards unprotected header members against tampering. Anyone on the way can change them, so **never base
    a security decision on them**.

The recipient parses the JSON, looks up the key of each signature by `kid`, and verifies every signature over its
own signature input:

```kotlin
--8<-- "at/asitplus/signum/examples/josef/MultiSignerJwsExample.kt:josef-multisig-verify"
```

1. `json` is the general JWS JSON as received. Parsing it and decoding headers and payload verifies nothing.
2. `verifiers` maps each `kid` to a verifier for the corresponding public key. Unknown keys are rejected.
3. Throws `InvalidSignature` for the first signature that does not match.

The signers need not sit in the same room. Each party can create a flattened JWS on its own, and the flattened
signatures are combined into a general JWS afterwards:

```kotlin
--8<-- "at/asitplus/signum/examples/josef/MultiSignerJwsExample.kt:josef-multisig-flattened"
```

1. Each party signs on its own, here over the same `claims`, an `AppClaims` instance. The result is a flattened JWS.
2. A single signature serializes as flattened JWS JSON with a `signature` member.
3. `toGeneral()` combines flattened signatures over the same payload.
4. `appendSignature` adds a signature to an existing general JWS.
5. Appending yields the same general JWS as combining. The test suite enforces this; production code has no use for it.

## JWKS and Key Rotation

!!! info "Modules"
    This example requires _Supreme_ and _Indispensable Josef_.

Keys do not live forever, and relying parties must not need a software update when one is replaced. That is what a
JSON Web Key Set is for: the issuer publishes its keys, and relying parties look them up. This example publishes a
JWKS from _Signum_ keys, uses the [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) thumbprint as `kid`, picks a key
by `kid` to verify a token, and finally rotates a key out.

Two small helpers do the plumbing:

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JwksRotationExample.kt:josef-jwks-publish-helpers"
```

1. `jwkThumbprint` returns the RFC 9278 URN. The bare digest after the last colon is the RFC 7638 thumbprint.
2. `JsonWebKeySet` is a plain holder; choosing a key is up to you. Unknown `kid`s are rejected.

The issuer publishes both its current and its previous public key:

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JwksRotationExample.kt:josef-jwks-publish"
```

1. `oldSigner` and `newSigner` are ephemeral P-384 signers, standing in for the issuer's previous and current key. Only their public keys go into the set, each labelled with its thumbprint as `kid`.
2. `joseCompliantSerializer` produces the JSON to serve. It contains public keys only.

New tokens carry the thumbprint of the signing key as `kid`:

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JwksRotationExample.kt:josef-jwks-sign"
```

1. The `kid` is the thumbprint of the signing key, so a relying party can find the key in the JWKS.
2. The `kid` travels in the protected header.

A relying party fetches the JWKS, selects the key by the token's `kid` and verifies:

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JwksRotationExample.kt:josef-jwks-verify"
```

1. `token` is the compact JWS received from the issuer. Parsing does not verify anything.
2. This is what a client does with the response of the JWKS endpoint.
3. The `kid` of the token selects the key. Unknown and missing `kid`s are rejected.
4. Throws `InvalidSignature` if the signature does not match the selected key.

Rotating a key out is as unceremonious as publishing a set without it:

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JwksRotationExample.kt:josef-jwks-rotate"
```

1. Tokens that carry the old `kid` are rejected from now on. In practice, you keep the old key in the set until the tokens signed with it have expired.

!!! warning "Publish public keys only"
    A JWKS is public by design, so it must contain **public keys only**. A private key in there is a private key
    handed to the world. [JSON Web Key Sets](indispensable-josef.md#json-web-key-sets) has the details.

## Dual-Signed JWS: ES384 plus ML-DSA-65

!!! info "Modules"
    This example requires _Supreme ML-DSA_, _Indispensable Josef_ and the `josef-mldsa` bridge.
    [Using it in your Projects](mldsa.md#using-it-in-your-projects) lists the dependencies and install calls.

A firmware update signed today may still be checked by a device in the field many years from now. Should a quantum
computer break ECDSA by then, an attacker can forge updates. Switching to ML-DSA alone means betting on an algorithm
with far less mileage than ECDSA. Signing with both hedges both bets: a forger has to break ECDSA **and** ML-DSA.

This example builds on [Multi-Signer JWS](#multi-signer-jws) and [JWKS and Key Rotation](#jwks-and-key-rotation). A
vendor signs a release manifest with an ES384 and an ML-DSA-65 key, and devices accept the release only if both
signatures verify. `thumbprintKid()` and `select()` are the helpers from the JWKS example.

The vendor publishes both public keys in one JWKS:

```kotlin
--8<-- "at/asitplus/signum/examples/josefmldsa/DualSignedJwsExample.kt:josef-mldsa-dual-publish"
```

1. Ephemeral software keys stand in for the vendor's long-term keys, which belong in secure hardware
   ([Hardware-Backed Keys](mldsa.md#hardware-backed-keys)).
2. The ES384 key becomes an EC JWK, the ML-DSA-65 key an AKP JWK ([ML-DSA in JOSE](indispensable-josef.md#ml-dsa)),
   each with its thumbprint as `kid`.
3. One JWKS from one endpoint, public keys only.

The release manifest is the payload, an ordinary serializable class:

```kotlin
--8<-- "at/asitplus/signum/examples/josefmldsa/DualSignedJwsExample.kt:josef-mldsa-dual-manifest"
```

Each key signs the manifest, and both signatures go into one general JWS. `KidHeader` is a header model with nothing
but `alg` and `kid`, written like any other ([Custom Headers](indispensable-josef.md#custom-headers-and-typed-access)):

```kotlin
--8<-- "at/asitplus/signum/examples/josefmldsa/DualSignedJwsExample.kt:josef-mldsa-dual-sign"
```

1. One header per signer. The signers' keys carry no key ID, so `JwsSigner` picks each one by the header's algorithm. The `kid` is for the device, which looks the key up in the JWKS.
2. General JWS JSON, carrying an ES384 and an ML-DSA-65 signature over the same payload.

The verifier is where the hedge holds or falls apart. A device that accepts a release if **either** signature
verifies gains nothing from ML-DSA: once ECDSA is broken, an attacker drops the ML-DSA signature and forges the ES384
one. So the device demands both:

```kotlin
--8<-- "at/asitplus/signum/examples/josefmldsa/DualSignedJwsExample.kt:josef-mldsa-dual-verify"
```

1. The policy: these two algorithms, fixed in the code and never taken from the message.
2. Signatures of any other algorithm are rejected rather than skipped.
3. The key comes from the vendor's JWKS, selected by `kid`. Unknown `kid`s are rejected.
4. The verifier is built for the algorithm the policy expects. Throws `InvalidSignature` if the signature does not
   match.
5. Every signature present has verified; this line checks that both algorithms are present, once each. **Without it,
   the hedge is worthless.**

Here is the attack that last check stops. The attacker keeps the ES384 signature and drops the ML-DSA one:

```kotlin
--8<-- "at/asitplus/signum/examples/josefmldsa/DualSignedJwsExample.kt:josef-mldsa-dual-strip"
```

1. What remains is a well-formed general JWS with a single, genuine ES384 signature. On its own, it verifies.
2. `verifyRelease` rejects it all the same, because the ML-DSA signature is missing.

!!! warning "ML-DSA signatures are big"
    An ML-DSA-65 signature takes 3,309 bytes, an ES384 signature 96. In base64url, the ML-DSA signature alone takes
    4,412 characters, so the dual-signed release is larger than 4 KB.

    That is fine for a download. It is not fine for a cookie, for many HTTP header size limits, or for a QR code, which
    holds 2,953 bytes at most. Measure before you ship.

Retiring ECDSA later is two changes: drop the EC key from the JWKS, as in the rotation example, and drop ES384 from
the policy on the devices. Mind the order, because the policy rejects both a missing and an unexpected algorithm:
give the devices an interim policy that accepts ES384 without requiring it, and only then stop signing with it.
[ML-DSA](mldsa.md) covers the add-on itself: keys, encodings and platform support.

## COSE_Sign1 with CWT Claims

!!! info "Modules"
    This example requires _Supreme_ and _Indispensable Cosef_.

Where JSON is too chatty, CBOR steps in. A CWT ([RFC 8392](https://www.rfc-editor.org/rfc/rfc8392.html)) carries its
claims as the payload of a COSE structure. When the payload is something else, the claims go into the CWT Claims
header parameter instead ([RFC 9597](https://www.rfc-editor.org/rfc/rfc9597.html)). The result is not a CWT, but it
carries the same claims, and that is what we do here: a sensor signs a reading as `COSE_Sign1`. The claims and an `x5chain` holding the sensor's certificate go into the protected header, so the
signature covers them. The reading itself is the payload:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CwtSign1Example.kt:cose-cwt-payload"
```

The claims and the header are the application's own models (see [Header Models](indispensable-cosef.md#header-models)).
The header holds the algorithm, the type, the claims and the chain, all of them in the protected bucket:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseHeaders.kt:cose-cwt-header"
```

1. `SensorClaims` is the sensor's CWT claim set. It implements `CwtClaims`, which defines the registered claims, and declares the ones the sensor uses.
2. Kotlin does not inherit annotations from interfaces, so every claim needs its key. `CwtClaimKeys` has the keys of the IANA-registered claims, grouped by specification, here RFC 8392.
3. `CoseHeader.Labels` does the same for the header parameters that `CoseHeader` defines.
4. `cwtClaims` is the CWT Claims header parameter of RFC 9597, narrowed to `SensorClaims`.
5. `certificateChain` is the `x5chain` header: a list of DER-encoded certificates, written as RFC 9360 requires.

The sensor signs and serializes:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CwtSign1Example.kt:cose-cwt-sign"
```

1. `SensorClaims` carries the issuer, subject and validity of the reading. `issuedAt` is the issuance time as a `kotlin.time.Instant`.
2. The algorithm is derived from `signer`, an ephemeral P-384 signer. Its algorithm is bound to its curve, so the header names `ESP384`.
3. `cwtClaims` places the claims in the protected header.
4. `certificate` holds the signer's DER-encoded certificate.
5. `sign1` encodes the protected header and the payload, builds the `Sig_structure` and signs it. The created structure keeps the encoded bytes.
6. The result is the CBOR encoding of the `COSE_Sign1`.

The recipient parses the bytes, verifies the signature and inspects claims and certificate chain:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CwtSign1Example.kt:cose-cwt-verify"
```

1. `bytes` is the serialized `COSE_Sign1`. Decoding keeps the received protected-header bytes and verifies nothing.
2. As with JWT, the expected algorithm is fixed in the code and never taken from the message: `ESP384`, ECDSA with SHA-384 on P-384 ([RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html)).
3. `publicKey` is the sensor's public key. Whether to trust it is the application's call.
4. The signature input is built from the **received** protected-header bytes. Throws `InvalidSignature` if the signature does not match.
5. As with JWT, a valid signature says nothing about time. Check `exp` yourself. `now` is the current time.
6. _Signum_ hands you the certificates as DER bytes, and `CertificateChain(it)` parses them; whether to trust them is up to you. See the [validation interfaces](indispensable-pkix.md#validation-interfaces).

Protected headers are signed as bytes, and another implementation may well encode the same header differently
than _Signum_ would. CBOR leaves room for that. This is why _Signum_ keeps the received bytes:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CwtSign1Example.kt:cose-cwt-foreign"
```

1. `foreignBytes` holds a `COSE_Sign1` from another implementation, which put the claims and the chain into the header in a different order.
2. The algorithm check is the same as above. `signer.publicKey` is the sender's public key.
3. It verifies, because the signature input is built from the received bytes.
4. Serializing writes the received bytes unchanged.
5. The test suite enforces this; production code has no use for it.

[Protected-Header Retention](indispensable-cosef.md#protected-header-retention) has the details.

## COSE_Mac0

!!! info "Modules"
    This example requires _Supreme_ and _Indispensable Cosef_.

When sender and recipient share a key, a MAC is cheaper than a signature. A `COSE_Mac0` authenticates the same kind
of claims and payload with an HMAC tag instead. The example reuses the sensor reading and the header model from the
previous one.

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseMac0Example.kt:cose-mac0-create"
```

1. `HS256` is HMAC with SHA-256.
2. The `SensorClaims` travel in the protected header, and the tag covers them. `issuedAt` is the issuance time as a `kotlin.time.Instant`.
3. `CoseMacCreator` builds the MAC input from the protected header and the payload and computes the tag. `key` is a fixed 32-byte test key; a real one comes from a key store or a KDF.
4. The result is the CBOR encoding of the `COSE_Mac0`.

The recipient recomputes the tag over the received protected header and payload, and compares the two:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseMac0Example.kt:cose-mac0-verify"
```

1. `bytes` is the serialized `COSE_Mac0`. Decoding verifies nothing.
2. The expected algorithm is fixed in the code. Taken from the message, it would let a forger name `HS256_64`, whose tag has 64 bits instead of 256.
3. Again, the MAC input is built from the received protected-header bytes.
4. Compares the recomputed tag with the received one. See the warning below.

!!! warning "`contentEquals` leaks timing"
    `contentEquals` stops at the first differing byte, so how long it takes tells an attacker how much of a forged
    tag was right. Where timing attacks matter, **compare tags in constant time**, using your platform's function
    for it.

## Password-Protected Data at Rest (NIST Recommendations)

!!! info "Modules"
    This example requires _Supreme_. It runs on all _Supreme_ targets.

Users remember passwords, not keys. This example turns a password into a key and protects data with it, using
constructions straight from NIST publications: PBKDF2-HMAC-SHA256 ([NIST SP 800-132](https://csrc.nist.gov/pubs/sp/800/132/final))
derives the key, and AES-256-GCM ([NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final)) encrypts the
data. Salt and iteration count are bound to the ciphertext as associated data, so tampering with them makes
decryption fail. Every message gets a fresh random salt, and with it a fresh key.

!!! warning "A sketch, not a format"
    The container below illustrates the building blocks. It is **not a standard format**. If other software needs to
    read your data, use a vetted format instead of rolling your own.

The container consists of a header (version, iteration count, salt) and a sealed box (nonce, ciphertext, tag):

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/PasswordProtectedDataExample.kt:supreme-e9-container"
```

1. AES-256 in Galois/Counter Mode is an authenticated cipher: decryption fails if ciphertext, tag or associated data were modified, so tampering is detected rather than silently decrypted into garbage.
2. The container format version. A future layout gets a new number, and decryption rejects versions it does not know.
3. The salt is random and unique per message. It is not secret and travels in the header.
4. The header spans the version byte, the four bytes of the iteration count and the salt.
5. Encryption generates the nonce and stores it in the sealed box.
6. The authentication tag is the last component of the container.
7. The lower bound of the accepted iteration count.
8. The upper bound of the accepted iteration count. Both bounds are checked when protecting and, more importantly, before unprotecting does any expensive work.
9. **A test value to keep the example fast!** In production, use 600,000 iterations for PBKDF2-HMAC-SHA256, as recommended by the [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).
   The minimum of 1,000 iterations that SP 800-132 recommends dates from 2010 and is outdated; NIST decided in 2023 to revise the publication. Both ends of the accepted range appear in SP 800-132 Section 5.2, but NIST sets no upper bound: using them as limits is this example's own choice, which keeps implausible values from the container from causing a denial of service.

The numbers in the comments come straight from NIST: SP 800-132 (Section 5.1) requires at least 128 random bits of
salt, and SP 800-38D recommends a 96-bit nonce (Section 5.2.1.1). We use a 128-bit tag.
The password-derived key serves directly as the data key (option 1a in Section 5.4 of SP 800-132), so no key
wrapping is involved.

Protecting generates the salt, derives the key and encrypts, with the header as associated data:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/PasswordProtectedDataExample.kt:supreme-e9-protect"
```

1. Key derivation and encryption are `suspend` functions in _Supreme_, because they may run on asynchronous backends.
2. Parameters outside the accepted range are refused, so everything this function writes can be read back.
3. `CryptoRand.Default` is a cryptographically secure random number generator.
4. The header consists of the version, the iteration count (big endian, four bytes) and the salt. It is authenticated, but not encrypted.
5. `keyFrom` wraps raw key bytes as an AES-256-GCM key.
6. PBKDF2-HMAC-SHA256 stretches the password into as many bytes as the cipher's key needs (32 for AES-256).
7. The message gets a fresh random nonce. Passing the header as associated data binds it to the ciphertext: authenticated, but not encrypted.
8. The container is assembled from the header and the sealed box's components, in the documented order.

Unprotecting validates the header **before** doing any expensive work, derives the same key and decrypts:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/PasswordProtectedDataExample.kt:supreme-e9-unprotect"
```

1. Structural checks come first, so malformed input is rejected before anything expensive happens.
2. Containers of unknown versions are rejected rather than misread.
3. The header is taken verbatim from the container: exactly the bytes that were bound to the ciphertext as associated data.
4. The iteration count is the big-endian number in the four bytes after the version.
5. The iteration count comes from untrusted input. Bounding it **before** deriving the key keeps an attacker from ordering a billion PBKDF2 rounds on your CPU.
6. This and the next three lines slice the salt, the nonce, the ciphertext and the tag from the container, following the layout.
7. The same derivation as when protecting, with the stored salt and iteration count.
8. The sealed box is reassembled from its components.
9. Decryption verifies the tag over ciphertext and header, and throws if anything was modified or the password is wrong.

Using it is a round trip:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/PasswordProtectedDataExample.kt:supreme-e9-usage"
```

1. `secret` holds the plaintext to protect. The container is self-contained, ready to be stored or sent.
2. Unprotecting needs nothing but the password and the container.
3. The test suite enforces this; production code has no use for it.

[Key Derivation / Key Stretching](supreme.md#key-derivation-key-stretching) and [Symmetric Encryption](supreme.md#symmetric-encryption)
cover the APIs underneath.

## Signature Format Interop

!!! info "Modules"
    This example requires _Indispensable_. Verification uses _Supreme_.

An ECDSA signature is two numbers, r and s, and the world cannot agree on how to write them down. X.509 and the JCA
use a DER `SEQUENCE` of two integers, while JOSE and COSE concatenate r and s at a fixed width. Moving signatures
between these worlds is a classic source of bugs. In _Signum_, a signature is a semantic value, and its encodings are
just representations, so converting one is a non-event:

```kotlin
--8<-- "at/asitplus/signum/examples/core/SignatureFormatInteropExample.kt:core-e10-signature-interop"
```

1. `derFromX509OrJca` holds a DER-encoded ECDSA signature, as found in X.509 certificates or produced by the JCA. DER integers are minimal, so the encoding does not state the signature's width, and the result is an indefinite-length signature.
2. Supplying the curve fixes the width of r and s. `p1363Bytes` is the raw r‖s concatenation used by JOSE and COSE.
3. The raw bytes parse back into a semantic signature.
4. The DER form is produced from the semantic signature.
5. The DER bytes are identical to the original ones. The test suite enforces this; production code has no use for it.
6. Both semantic signatures are equal, no matter which representation they were parsed from.
7. `publicKey` is the signer's public key, and `message` holds the signed bytes. The verifier is bound to ECDSA with SHA-384 and this key.
8. The signature that went through the round trip verifies. `verify` throws `InvalidSignature` if it does not.

[_Indispensable_](indispensable.md#semantic-data-classes-vs-representations) explains the idea behind this.

## Bring Your Own Signature Scheme

!!! info "Modules"
    This example requires _Indispensable_, and _Indispensable Josef_ and _Indispensable Cosef_ for its JOSE and COSE
    part.

How far does extensibility go? All the way. To prove it, we built the cursory scheme: a deliberately silly
signature scheme that exists only to show every moving part. As the name suggests, it is not secure in the
slightest: one bit of key, one bit of signature, and an attacker who needs nothing more than a coin toss. Please do
not protect anything you care about with it, not even a single bit.

Registered through its own providers, it behaves like any other algorithm: signing, verification, ASN.1 and X.509
all work. Give it a JWS and a COSE identifier and a key format, and it works in JOSE and COSE, keys included.

The scheme's types come first: an algorithm, a signature, a public key and a private key. Each semantic class
carries its own source storage.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-types"
```

1. The scheme implements `SignatureAlgorithm`, which gives it an identity in _Signum_. There is nothing to configure, so an `object` suffices.
2. Semantic classes carry source storage. As an `object`, the scheme is a singleton that must not retain a source, so this getter hands out a fresh, empty storage on every read and opts out of source retention.
3. A fresh OID from the UUID arc (2.25), which needs no registration. Use one you own for a real scheme.
4. The scheme's X.509 algorithm identifier, without parameters. There is nothing to parameterize here, which is about the only thing this scheme has in common with a one-time pad.
5. Signatures are semantic classes, too. This one carries a single bit: an attacker who guesses it is right half of the time, without any effort. That is not a bug, it is the security level.
6. Signatures are semantic classes, so they carry source storage, too.
7. One bit of public key. The private key is the same bit, which makes this a rather symmetric flavour of asymmetric cryptography.
8. The multicodec prefix identifies this key type in `did:key` encodings. The value is made up.
9. The raw key material for `did:key`: one byte to carry one bit. The other seven bits are, informationally speaking, pure padding.
10. Keys get an identifier of their own, which is distinct from the algorithm's.
11. A private key that knows its public key. Here, they are the same bit, so _private_ is a generous term.

The operations are a signer and a verifier. Both are small: the factories only wire things up, and the work happens in `suspend` functions.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-operations"
```

1. The entire "hash function": the top bit of the first byte of the data (a negative `Byte` has its top bit set). Its digest is one bit wide, so about half of all messages collide with each other. The remaining bits of the message are, cryptographically speaking, decoration.
2. A signer that can export its key. The signer's key is also its public key, so exporting is not much of a leak.
3. `sign` is a `suspend` function, so asynchronous work can go here. `SignatureResult.make` turns a user-initiated cancellation into a failure result, instead of throwing it.
4. This scheme refuses pre-hashed input: it needs the data's first bit, and a one-bit digest would have been of little help anyway.
5. **The entire signing algorithm**: XOR the message bit with the key bit. Anyone who sees one message and its signature learns the key: one bit in, one bit out, zero bits of secrecy left.
6. Exporting key material requires the `SecretExposure` opt-in, which makes such call sites easy to find. It is rather a formality here, since the secret is a single bit.
7. The verifier needs nothing but the public key, which, as discussed, is also the private key.
8. Signatures of any other scheme are rejected.
9. The verifier recomputes the expected bit and compares. It reports failure with `InvalidSignature`, not a generic exception. A forger who guesses succeeds half of the time, so the scheme offers one bit of security (well, actually zero security, because the public key is the private key).

Key generation takes options, and those go into the DSL:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-config"
```

1. The options of your block. `AlgorithmSpecific` is the public hook for algorithm-specific blocks of `Signer.Ephemeral { }`.
2. The one thing to configure is the key. With a key space of two, there is not a lot of room for choice. `null` leaves it to a coin toss.
3. `option` makes your block mutually exclusive with other algorithm-specific blocks, so `Signer.Ephemeral { cursory { } }` selects your scheme.

Representation providers map the scheme to and from ASN.1:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-formats"
```

1. One object can implement all four representation providers: signature algorithm identifiers, public keys, private keys and signatures.
2. Return `null` for everything that is not yours, so other providers get their turn.
3. Decoding works the same way: only your own identifier decodes to your scheme.
4. A public key is a `SubjectPublicKeyInfo` that wraps a `BIT STRING` of exactly one bit. The surrounding ASN.1 takes dozens of bytes to carry it, which is not great in terms of information-theoretic efficiency.
5. Anything but exactly one bit is rejected. A two-bit key would be an unreasonable luxury.
6. Decoding from `did:key` is not supported for this scheme. Returning `null` declines.
7. A private key is a PKCS#8 structure, whose key material is an `OCTET STRING`: a whole byte for the one bit.
8. Any byte other than zero reads as a set bit.
9. A signature becomes a `BIT STRING`, which is the shape X.509 expects for signature values, and suits a one-bit signature remarkably well.
10. A signature does not know its algorithm. The caller supplies it, and anything that is not your scheme is declined. Again, exactly one bit is accepted.
11. The overload that receives the algorithm identifier from a certificate delegates to the one above.

The operation provider creates signers and verifiers:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-provider"
```

1. The operation provider is the factory for signers and verifiers.
2. No `cursory { }` block configured means another provider was selected, so decline.
3. Key generation: flip a coin. A fair coin toss yields one bit of entropy, which is all this scheme can ever hold. `kotlin.random.Random` is **not** a cryptographically secure random number generator. That is fine for a scheme without any security, and never for a real one.
4. Signers for existing keys are only created for the cursory scheme. For every other algorithm, the provider declines.
5. The right algorithm with the wrong kind of key is a programming error, so this throws instead of declining.
6. The verifier factory declines everything that is not the cursory scheme.

Registration is a plain extension function on `Signum`, called once at startup:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-register"
```

1. Every provider interface is registered separately, even though one object implements all four representation providers.
2. Providers registered later are tried first.
3. An extension function on `Signum`, named `installXxx`: the pattern to follow for any extension library, just like `Signum.installSupreme()`. The `lazy` above registers the providers on the first call only, so further calls do nothing.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-register-call"
```

1. Call it once, at startup, before any business logic. From here on, _Signum_ decodes, signs and verifies the scheme.

From now on, the scheme is a full citizen of the ASN.1 world:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-asn1"
```

1. Algorithm identifiers decode to your scheme. `asn1` encodes a value, and `toDer()` yields the bytes.
2. The round trip yields the scheme itself. The test suite enforces this; production code has no use for it.
3. Public keys round trip through `SubjectPublicKeyInfo`, and equal their original.
4. A signature does not know its algorithm. The verifier supplies it.

Signing and verifying look like they do for any other algorithm:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-sign"
```

1. Your option block selects your provider. `bit = true` fixes the key, i.e. all of it.
2. A single byte with its top bit set: the one bit that the scheme looks at.
3. Signing returns a `SignatureResult`, and `.signature` unwraps it.
4. Verifiers are looked up through `SignatureVerifierProvider`, so the call is the same as for built-in algorithms.
5. Verification returns `SignatureVerifier.Success` or throws `InvalidSignature`.
6. Flipping the top bit changes the verdict, as it should. Flipping any of the other 7 bits does not, which is rather the problem. The test suite enforces this; production code has no use for it.

And since it implements `SignatureAlgorithm`, `PublicKey` and `Signature`, it even signs X.509 certificates. No CA
will ever accept them, but that's hardly the scheme's fault. (Or is it?!)

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-certificate"
```

1. A throwaway key for the scheme. Of the two keys that exist, this is the other one. Both are equally secure.
2. The same name is used as issuer and as subject, so the certificate is self-issued. Signed with its own key, it is self-signed, too.
3. A fixed instant keeps the example deterministic.
4. The to-be-signed part of the certificate. Its named arguments are self-explanatory.
5. The certificate names the scheme as its signature algorithm. This works because the scheme is registered as an `Asn1SignatureAlgorithmProvider`.
6. The certificate is signed with the new scheme. A DER `SEQUENCE` always starts with the byte `0x30`, so the one bit that is signed is always zero. Every certificate signed with the same key therefore carries the same signature.
7. A DER round trip, which parses the certificate through the scheme's representation providers.
8. The parsed certificate equals the original. The test suite enforces this; production code has no use for it.
9. The parsed certificate verifies against its own key.

JWS and COSE ask providers for their signature algorithm identifiers and signature values. One more object gives
the scheme both, next to its ASN.1 representations ([JOSE and COSE](extensibility.md#jose-and-cose) has the rules):

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursoryJoseCoseExample.kt:ext-cursory-jose-cose-formats"
```

1. One object implements the JWS and the COSE provider. The member names do not clash, so it can implement the core ASN.1 providers as well (delegated to the `CursoryFormats` from above).
2. A JWS `alg` value of your own. Use a collision-resistant name, or one registered with IANA, for a real scheme.
3. A COSE algorithm identifier from the private-use range (below -65536).
4. Your identifiers decode to your values, and every other identifier is declined with `null`. Return the same instances every time.
5. Claiming the scheme makes its signers emit these identifiers: `toJwsAlgorithm()` and `toCoseAlgorithm()` ask the newest provider first. Any other algorithm is declined with `null`.
6. Parsing is keyed on the `SignatureAlgorithm`, so the JWS and COSE parsers can share the code.
7. Encoding a signature value returns `null` for signatures of other schemes, so that other providers get their turn.
8. Anything that is not the cursory scheme is declined.
9. A cursory signature value is exactly one byte. Anything else is malformed, and throwing reports it.

Public keys go into JWKs and COSE_Keys through providers of their own. JOSE and COSE have no cursory key type, of
course, but they have AKP, a generic key type that carries the raw key and names its algorithm
([Keys as JWK and COSE_Key](extensibility.md#keys-as-jwk-and-cose_key) has the rules):

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursoryJoseCoseExample.kt:ext-cursory-key-formats"
```

1. One object serves both formats. The two interfaces are registered separately, as shown next.
2. AKP requires an `alg`, and the keys name the scheme's own identifiers from above.
3. Decoding claims AKP keys whose `alg` stands for the cursory scheme and declines everything else with `null`.
4. A cursory public key is one byte. Anything else is a malformed cursory key, and throwing reports it.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursoryJoseCoseExample.kt:ext-cursory-jose-cose-register"
```

1. Install the built-in JWS and COSE providers first, so yours are registered after them and take precedence.
2. Each provider interface is registered separately, the key formats included.
3. The install function is lazy and idempotent, following the `Signum.installXxx()` convention.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursoryJoseCoseExample.kt:ext-cursory-jose-cose-register-call"
```

1. Call it once at startup, after `Signum.installCursory()` and before other threads use Signum.

From now on, `JwsSigner` and `CoseSigner` sign with the scheme, and decoding yields its signatures:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursoryJoseCoseExample.kt:ext-cursory-jws"
```

1. The signer's algorithm maps to the registered JWS identifier, `X-CURSORY`.
2. `CursoryJwsHeader` is a minimal `JwsHeader` with only `alg`; see [Custom Headers](indispensable-josef.md#custom-headers-and-typed-access).
3. Decoding parses the signature through `parseJwsSignature`.
4. The header decodes to the registered instance, which the test suite enforces.
5. Verification is the same as for any other algorithm.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursoryJoseCoseExample.kt:ext-cursory-cose"
```

1. `toCoseAlgorithm()` yields the registered COSE identifier, -65600. `CursoryCoseHeader` is a minimal `CoseHeader` with only `alg`.
2. Decoding parses the signature through `parseCoseSignature`.
3. Verification is the same as for any other algorithm.

And the keys travel, too:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursoryJoseCoseExample.kt:ext-cursory-akp"
```

1. `{"alg":"X-CURSORY","kty":"AKP","pub":"AQ"}`: the smallest JWK you will ever see.
2. `{1: 7, 3: -65600, -1: h'01'}`: AKP, the scheme's COSE identifier, and the key byte.
3. Both convert back through `CursoryKeyFormats`, and both have thumbprints without any extra work.

Want a new encoding for an existing semantic class instead? [Writing Your Own Representation](extensibility.md#writing-your-own-representation)
shows how. [What Can Be Extended](extensibility.md#what-can-be-extended) lists everything that plugs in, and what
does not yet.

## Verify Ed448 JWTs with Bouncy Castle

!!! info "Modules"
    This example requires _Indispensable_, _Indispensable Josef_ and Bouncy Castle (`org.bouncycastle:bcprov-jdk18on`).
    It runs on the JVM only.

A partner's identity provider signs its ID tokens with Ed448, the EdDSA scheme on the Goldilocks curve, and publishes
its keys as a JWKS. _Signum_ has no EdDSA built in, but four provider interfaces and Bouncy Castle are enough to
verify those tokens like any other JWT.

### Types and Verifier

Ed448 needs no curve object. EdDSA is not ECDSA on another curve: the scheme fixes its curve and its hash, so the
scheme, its public key and its signature are semantic classes of their own, as for the cursory scheme.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/Ed448JwtExample.kt:ext-ed448-types"
```

1. The scheme. Ed448 fixes its curve and its hash (SHAKE256), so there is nothing to configure, and an `object` suffices.
2. `id-Ed448` from RFC 8410 names the key type and the signature algorithm alike. Its parameters are absent.
3. The public key is the encoded curve point: 57 bytes (RFC 8032 Section 5.2.2).
4. The key copies its bytes, so that the caller cannot change them afterwards, and rejects any other length.
5. The multicodec value of `ed448-pub`, for `did:key`.
6. Keys compare by content. A `ByteArray` compares by identity, which is why this is no data class.
7. The signature has 114 bytes, and JWS, COSE and X.509 all carry them unchanged.

Bouncy Castle does the arithmetic. The verifier hands it the key, the data and the signature, and an operation
provider creates the verifier:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/Ed448JwtExample.kt:ext-ed448-verifier"
```

1. A `SignatureVerifier` for one public key, backed by Bouncy Castle's `Ed448Signer`.
2. Ed448 hashes the message as part of the signature, so a digest computed elsewhere is of no use. The verifier refuses pre-hashed input.
3. JOSE defines no context for Ed448 (RFC 8037 has none), so the context is empty. The input may arrive in chunks, and each goes to Bouncy Castle.
4. A mismatch throws `InvalidSignature`, as with every other verifier.
5. The operation provider creates verifiers for Ed448 and declines every other algorithm with `null`.
6. The right algorithm with the wrong kind of key is a programming error, so this throws instead of declining.

### Keys and JOSE

Partners send keys as PEM files and DIDs as often as in a JWKS. A representation provider for public keys covers the
first two:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/Ed448JwtExample.kt:ext-ed448-asn1"
```

1. One representation provider for `SubjectPublicKeyInfo` and `did:key`.
2. RFC 8410 Section 4 wraps the 57 bytes in a `BIT STRING`, under `id-Ed448` without parameters.
3. `did:key` carries the raw bytes after the multicodec prefix. Any other codec is declined.

JOSE needs the `alg` value, the signature value and the JWK:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/Ed448JwtExample.kt:ext-ed448-jose"
```

1. One object implements the JWS signature provider and the JWK key provider.
2. RFC 9864 registers the fully-specified `Ed448` for JWS. RFC 8037's polymorphic `EdDSA` names no curve and is deprecated. A provider that must accept it decodes it as well.
3. A JWS signature value is the signature itself, so parsing it is a constructor call. Other algorithms are declined.
4. OKP is a built-in key type, but its curves have no constants, because none of them is an `ECCurve`. Ed448 is a `JwkCurve.UNKNOWN`, which keeps its text, encodes to it and compares by it.
5. An OKP JWK carries the key in `x` (RFC 8037 Section 2).
6. An OKP key on Ed448 without `x` is malformed, and throwing reports it.

All four provider interfaces are registered in one install function:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/Ed448JwtExample.kt:ext-ed448-register"
```

1. Install the built-in JOSE providers first, so that yours are registered after them.
2. Each provider interface is registered separately, even where one object implements two.
3. The install function is lazy and idempotent, following the `Signum.installXxx()` convention.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/Ed448JwtExample.kt:ext-ed448-register-call"
```

1. Call it once at startup, before the first token arrives.

### Verifying a Token

In the test suite, the partner is played by Bouncy Castle alone: it writes its JWKS and its ID tokens by hand. The
relying party fetches the JWKS and verifies a token:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/Ed448JwtExample.kt:ext-ed448-jwt"
```

1. `jwks` is the partner's JWKS as fetched. Its one key reads `{"kty":"OKP","crv":"Ed448","kid":"partner-2026-1","x":"…"}`, plus `use` and `alg`.
2. `idToken` is the compact JWS as received. `IdTokenHeader` and `IdTokenClaims` are the application's own types, written as in [Issue and Verify a JWT](#issue-and-verify-a-jwt). Parsing verifies nothing.
3. Check the algorithm **before** verifying. The header's `Ed448` decodes to the registered instance.
4. The `kid` selects the key. `single` throws for an unknown `kid`, which rejects the token.
5. `Ed448VerifierProvider` supplies the verifier, which throws `InvalidSignature` if the signature does not match.
6. A valid signature says nothing about whom the token is for or how long it is valid. `now` is the current time.

The key works outside JOSE, too:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/Ed448JwtExample.kt:ext-ed448-keys"
```

1. SPKI, as in a PEM file. The test suite checks that the encoding matches Bouncy Castle's.
2. `did:key`, through the same provider.
3. A decoded key re-encodes to the JWK it came from. A key built from its bytes encodes to `{"crv":"Ed448","kty":"OKP","x":"…"}`.
4. The RFC 7638 thumbprint covers `crv`, `kty` and `x` (RFC 8037 Section 2). OKP is a built-in key type, so it needs nothing from the provider.

Signing is one more operation provider away: an `InMemoryKeysProvider` that creates signers, as in
[Bring Your Own Signature Scheme](#bring-your-own-signature-scheme). X.509 certificates signed with Ed448 also need a
`SignatureFormatProvider`, and COSE gets the same treatment through its own providers: `CoseKey` reads and writes
OKP keys, too.

## Verify brainpoolP512r1 Certificates with Bouncy Castle

!!! info "Modules"
    This example requires _Indispensable_, _Indispensable PKIX_, _Supreme_ and Bouncy Castle
    (`org.bouncycastle:bcprov-jdk18on`). It runs on the JVM only.

Brainpool curves are common in European eID and smart-card PKIs. _Signum_'s built-in arithmetic stops at P-521, but ECDSA on
brainpoolP512r1 is still ECDSA: the algorithm, the keys and the signatures are _Signum_'s own classes. What is missing
is the curve, a key format that knows it, and an operation provider that verifies on it.

### A Curve from Bouncy Castle

Bouncy Castle knows the named curves, so one class wraps the parameters of any prime-field curve into a
`PrimeFieldWeierstrassCurve`:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/BrainpoolCertificateExample.kt:ext-bc-curve"
```

1. A `PrimeFieldWeierstrassCurve` whose parameters come from Bouncy Castle. One class serves any named prime curve Bouncy Castle knows.
2. The curve keeps Bouncy Castle's parameters, so that the verifier can hand them back to it.
3. Bouncy Castle also has curves over binary fields, which are not short Weierstrass curves. _Signum_'s ECDSA keys need a prime field, so the class refuses the others.
4. Every point must lie in the curve's prime-order subgroup. _Signum_ has already checked that the point lies on the curve; Bouncy Castle's `isValid` covers the rest, and for curves with a cofactor it multiplies the point by the subgroup order.
5. The generator is lazy: constructing a point checks it against the curve, which must be fully constructed first.

The verifier works for every such curve. _Signum_ hashes the input, Bouncy Castle checks the signature:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/BrainpoolCertificateExample.kt:ext-bc-ecdsa-verifier"
```

1. A `SignatureVerifier` for ECDSA on any `BouncyCastleCurve`.
2. The input is hashed with the algorithm's digest, by whichever digest operation provider supports it. Input that arrives hashed with that digest passes through.
3. Bouncy Castle takes the key as a point on its own curve object, decoded from the uncompressed encoding.
4. `ECDSASigner` checks the hash against `r` and `s`. A mismatch throws `InvalidSignature`, as with every other verifier.
5. The operation provider claims ECDSA keys on Bouncy Castle curves and declines everything else with `null`, built-in curves included.
6. An algorithm bound to another curve is a programming error, so this throws instead of declining.

### brainpoolP512r1 and its Keys

Now the curve itself, and the key format that brings it into _Signum_:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/BrainpoolCertificateExample.kt:ext-brainpool-curve"
```

1. brainpoolP512r1 from RFC 5639, as a `BouncyCastleCurve`.
2. Its object identifier from RFC 5639.
3. There is no curve registry. A representation provider that decodes keys on the curve is how it reaches _Signum_ (see [Curves](extensibility.md#curves)).
4. `id-ecPublicKey` with the curve's OID as its parameters (RFC 5480 Section 2.1.1).
5. Decoding claims this identifier only and hands out the `BrainpoolP512r1` instance. Every other key is declined with `null`.

The ECDSA verifier gets an install function of its own, because the [next example](#verify-ethereum-signatures-with-keccak-256)
uses it on another curve:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/BrainpoolCertificateExample.kt:ext-brainpool-register"
```

1. _Supreme_ computes SHA-512 for the verifier. Installing it first also registers your verifier after its own.
2. _Indispensable PKIX_ decodes the certificate's extensions and names into typed classes. Then come the verifier and the key format.
3. Both install functions are lazy and idempotent, following the `Signum.installXxx()` convention.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/BrainpoolCertificateExample.kt:ext-brainpool-register-call"
```

1. Call it once at startup, before the first certificate arrives.

### Verifying the Chain

In the test suite, Bouncy Castle issues a root and a leaf certificate, both on brainpoolP512r1 and signed with
`ecdsa-with-SHA512`. _Signum_ verifies them:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/BrainpoolCertificateExample.kt:ext-brainpool-verify"
```

1. `rootDer` and `leafDer` are the certificates as received, in DER. Their keys decode through `BrainpoolKeyFormats`.
2. Building the chain is the application's job. Here, the issuer name has to match.
3. The root is self-signed, so `verifier()` takes algorithm and key from the certificate itself. Whether you trust the root is decided by your trust store, not by its signature.
4. The leaf's signature, checked with the root's key. Both calls throw `InvalidSignature` if a signature does not match.

This checks signatures and nothing else. Validity periods, key usage, basic constraints and revocation are up to the
application, as for certificates on built-in curves.

## Verify Ethereum Signatures with Keccak-256

!!! info "Modules"
    This example requires _Indispensable_, _Supreme_ and Bouncy Castle (`org.bouncycastle:bcprov-jdk18on`). It runs
    on the JVM only, and it builds on the curve class and the verifier of the
    [brainpoolP512r1 example](#verify-brainpoolp512r1-certificates-with-bouncy-castle).

Ethereum wallets sign with ECDSA on secp256k1, over Keccak-256 hashes. A web application that lets users sign in with
their wallet sends a challenge, the wallet signs it with `personal_sign` (EIP-191), and the application checks the
signature against the account's address.

### Keccak-256

Keccak-256 is not SHA3-256: Ethereum uses the original Keccak, and FIPS 202 changed its padding for SHA-3. _Supreme_
has no Keccak, so it becomes a digest of its own, with a digest operation provider that computes it:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/EthereumSignatureExample.kt:ext-keccak-digest"
```

1. Keccak-256 is a `Digest`, a semantic class. It needs no ASN.1 identifier here, so no representation provider either.
2. Keccak-256 ingests 1088-bit blocks, as SHA3-256 does.
3. The digest operation provider computes Keccak-256 with Bouncy Castle and declines every other digest with `null`.
4. The input may arrive in chunks, and each goes to Bouncy Castle. Once it has started reading, a provider may no longer decline.

### secp256k1

The curve is a `BouncyCastleCurve` from the [brainpoolP512r1 example](#a-curve-from-bouncy-castle), and the
signature algorithm is plain `EcdsaAlgorithm` with another digest:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/EthereumSignatureExample.kt:ext-eth-curve"
```

1. secp256k1, with its parameters from Bouncy Castle.
2. Its object identifier from SEC 2.
3. ECDSA over Keccak-256, bound to secp256k1. `EcdsaAlgorithm` takes any `Digest`, and the required curve makes the verifier refuse keys on any other curve.

The install function reuses the ECDSA verifier and adds Keccak-256:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/EthereumSignatureExample.kt:ext-eth-register"
```

1. The verifier and _Supreme_ come from the [brainpoolP512r1 example](#verify-brainpoolp512r1-certificates-with-bouncy-castle). The verifier does not change: it asks for the algorithm's digest, and now Keccak-256 has a provider.
2. Lazy and idempotent, like every `Signum.installXxx()`.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/EthereumSignatureExample.kt:ext-eth-register-call"
```

1. Call it once at startup.

### Verifying a Login

An Ethereum address is derived from the public key, with Keccak-256 once more:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/EthereumSignatureExample.kt:ext-eth-address"
```

1. The address is the last 20 bytes of the Keccak-256 hash of the public key.
2. The key's coordinates, x followed by y: the uncompressed encoding without its `0x04` prefix.
3. `Keccak256.digest` goes through `BouncyCastleKeccak`. The result is in lower case, without EIP-55's checksum casing.

`personal_sign` returns the 65-byte signature and nothing else. This example leaves out recovering the public key
from it (see below), so the application has the key already, for example from the account's registration, along with
the address the user claims:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/EthereumSignatureExample.kt:ext-eth-login"
```

1. `publicKey` is the wallet's uncompressed key, `address` the account the user signs in with.
2. Decoding checks that the point lies on secp256k1.
3. The key must belong to the address, or any key would do. The comparison ignores case, so EIP-55 addresses match, but their checksum is not checked.
4. A wallet signature is `r`, `s` and `v`. `v` only serves to recover the public key from the signature, and the key is already here.
5. EIP-2's low-`s` rule covers transactions, and `ecrecover` accepts either `s`. A login gains nothing from accepting both a valid signature and its twin `(r, n − s)`, so this one refuses the high `s`.
6. EIP-191 prefixes the message with `0x19`, a fixed text and the message length in decimal.
7. The verifier hashes with Keccak-256 and verifies with Bouncy Castle. A mismatch throws `InvalidSignature`.

Ethereum libraries recover the key from `r`, `s` and `v`, which makes the registration step unnecessary. That is
curve arithmetic on top of Bouncy Castle, not an extension of _Signum_, so we leave it out.

## Signum on the Web with cryptography-kotlin

!!! info "Modules"
    This example requires _Indispensable_ and [cryptography-kotlin](https://whyoleg.github.io/cryptography-kotlin/) 0.6.0 with its WebCrypto provider. It runs on JS (Node.js).

_Supreme_ runs on the JVM, Android and iOS. The browser is not on that list, but another operation provider can
take over there. This example builds one in about 90 lines: a `SignatureVerifierProvider` and an
`InMemoryKeysProvider` on top of cryptography-kotlin's WebCrypto backend. Once it is registered, ordinary _Signum_
calls (`Signer.Ephemeral`, `makeVerifier`, `signerFor`, `Certificate.verifier`) run on the web.

**Not a single line of _Signum_ had to change for this**: the public provider API has everything it takes.
[Extensibility](extensibility.md#signum-on-the-web-with-cryptography-kotlin) has the rules for provider authors, and
[Signum vs. cryptography-kotlin](features.md#signum-vs-cryptography-kotlin) compares the two libraries.

The provider brings its own `ec { }` block for key generation:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-config-dsl"
```

1. `AlgorithmSpecific` is the public hook for algorithm-specific blocks of `Signer.Ephemeral { }`.
2. The curve to generate the key on. P-384 is the default.
3. `defaultOption` applies the defaults when nothing is configured. It yields `null` when another provider's option was chosen, so this provider can decline.

The signer wraps a cryptography-kotlin key:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-signer"
```

1. The signer wraps a cryptography-kotlin key. `Signer.WithExportableKey` signals that its private key can be exported.
2. The key is loaded lazily. Importing a key is a `suspend` operation in cryptography-kotlin, so it happens on the first `sign`.
3. A software key never needs the user to unlock anything.
4. The loaded key is cached here.
5. The key is loaded on first use, and remembered afterwards.
6. `SignatureResult.make` turns a user-initiated cancellation into a failure result, instead of throwing it.
7. WebCrypto produces raw r‖s signatures. The digest comes from the signature algorithm, and the input is flattened into one array.
8. The raw signature is converted to a semantic `EcdsaSignature`.
9. Exporting the key needs the `SecretExposure` opt-in.
10. The key is exported as PKCS#8, which is parsed into a _Signum_ `PrivateKey`.

A few helpers map curves and digests to cryptography-kotlin's, and flatten the signature input:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-helpers"
```

1. Maps _Signum_'s curves to cryptography-kotlin's.
2. Curves that WebCrypto does not support yield `null`, so the provider declines.
3. Maps digests in the same way.
4. Unsupported digests yield `null`, too.
5. _Signum_'s signature input consists of chunks. This flattens it into one array.
6. WebCrypto cannot sign pre-hashed input either, so the helper rejects it.
7. The chunks are concatenated.

The provider itself implements both interfaces:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-provider"
```

1. One object implements both provider interfaces: verification and in-memory key handling.
2. The ECDSA algorithm of cryptography-kotlin's default provider, which is WebCrypto on JS.
3. Anything that is not ECDSA is declined with `null`.
4. ECDSA together with a key of another type is a programming error.
5. Curves and digests that WebCrypto lacks make the provider decline, so another provider can step in.
6. The verifier is a small anonymous object.
7. WebCrypto expects raw r‖s. Fixed-length signatures already have this form, and indefinite-length ones (as parsed from DER) need the curve to fix their width.
8. The _Signum_ public key is handed over as an uncompressed point. Verification itself is a `suspend` call.
9. `tryVerifySignature` reports a mismatch by returning `false`, instead of throwing.
10. A failed verification is reported as _Indispensable_'s `InvalidSignature`, so no _Supreme_ is required.
11. If another provider's option was chosen, there is no `ec` block for this provider, so it declines.
12. Key generation is a `suspend` call, which is fine, because `makeEphemeralSigner` is a `suspend` function, too.
13. The public key is converted by round-tripping it through its DER encoding.
14. The signer uses the curve's native digest (SHA-384 for P-384, SHA-512 for P-521, …). The key pair exists already, so the loader returns it as is.
15. This factory only validates and wires things up, although it could suspend. The `SecretExposure` opt-in is needed, because encoding the private key exposes it.
16. Checking the digest here makes the factory decline right away, instead of failing on the first `sign`.
17. The key is encoded to PKCS#8 DER right away.
18. The asynchronous key import is deferred to the signer's first `sign`…
19. …where the DER encoding becomes a cryptography-kotlin key.
20. Install _Indispensable_'s built-ins first. Providers registered later are tried first, so this one wins for what it handles.
21. Both provider interfaces are registered.
22. By convention, an extension library exposes `Signum.installXxx()`, just like _Signum_'s own `Signum.installSupreme()`. The `lazy` above registers the providers on the first call only, so further calls do nothing.

Registration is one call to the provider's `Signum.installCK()` extension:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-register"
```

1. One call, and the web has a provider.

From here on, ephemeral signing and verification run on cryptography-kotlin. Tampering is rejected with `InvalidSignature`:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-ephemeral"
```

1. Signing works on bytes.
2. Without configuration, the provider's defaults (P-384, SHA-384) apply.
3. The signature is produced by the provider's signer, on WebCrypto.
4. The verifier is found through `SignatureVerifierProvider`.
5. A valid signature verifies; anything else throws `InvalidSignature`.
6. Modified data does not verify. The test suite enforces this; production code has no use for it.

The provider's own block selects another curve, and the matching digest follows:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-curve-block"
```

1. This `ec` is the provider's block from above, not _Supreme_'s. It selects P-521, and the matching SHA-512 follows.

The private key can be exported to a _Signum_ `PrivateKey`:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-export"
```

1. `original` is an ephemeral signer created by the provider. The result is a plain _Signum_ key, usable with any other provider.

Creating a signer for an existing key does not import the key yet. The import happens on the first `sign`:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-existing-key"
```

1. `privateKey` is the key exported above. The typed `EcdsaAlgorithm.signerFor` casts to a signer that also supports ECDH, which this one does not, so the generic `SignatureAlgorithm.signerFor` it is.
2. Signing works on bytes.
3. The key is imported on the first `sign`.

Finally, X.509 certificates verify on the web, too:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-x509-verify"
```

1. `certPem` holds a PEM-encoded, self-signed P-384 certificate.
2. `verifier()` selects the verifier for the certificate's signature algorithm, which is the provider's. The signature covers the certificate's to-be-signed part.

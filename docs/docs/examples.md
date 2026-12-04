# Signum Examples

This page demonstrates how to accomplish common tasks using _Signum_.
Every example is compiled and executed as part of _Signum_'s test suite.
Each example states the modules it needs right below its heading.

Looking for ASN.1 examples? ASN.1 is handled by awesn1, and the [ASN.1 (awesn1)](indispensable-asn1.md) page shows how it fits together with _Signum_.
End-to-end attestation flows, such as issuing binding certificates, are the job of [_Warden Supreme_](https://a-sit-plus.github.io/warden-supreme/).

## Mini PKI: Certificate Chain Creation

!!! info "Modules"
    This example requires _Supreme_ and _Indispensable PKIX_. It **creates** certificates; it does not validate chains.

In this example, we set up a small PKI: a self-signed root CA, an intermediate CA below it, and a TLS leaf certificate.
All certificates are issued with _Supreme_ signers, using the typed extension constructors from _Indispensable PKIX_.
Chain validation is deliberately out of scope here. It is covered by the [validation interfaces](indispensable-pkix.md#validation-interfaces), which you implement yourself.

Both _Supreme_ and the PKIX types need to be installed once at startup. Then we create three ephemeral P-256 signers and fix the validity period,
so that the example is deterministic:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/CertificateChainExample.kt:pkix-chain-keys"
```

1. Registers _Supreme_ as the provider that creates and verifies signatures.
2. Registers the PKIX decoders, so that extensions and names are read and written as typed classes.
3. The validity period is fixed instead of derived from the clock, so that the example is deterministic.
4. Creates a signer with a freshly generated, ephemeral P-256 key that signs using ECDSA with SHA-256. The intermediate and leaf signers are created the same way.

The root certificate is self-issued: issuer and subject are the same name, and the root signs its own `TbsCertificate`.
`BasicConstraints` marks it as a CA that may sign at most one more level of CAs, and `KeyUsage` restricts what its key may be used for.

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/CertificateChainExample.kt:pkix-chain-root"
```

1. A distinguished name consisting of an organization and a common name. It serves as both issuer and subject of the root.
2. The key identifier is the SHA-256 hash of the encoded public key. Identifiers need not be SHA-1 hashes; any unique value is valid.
3. The root signs its own `TbsCertificate`, which yields a `Certificate`.
4. Issuer and subject are identical, which makes the certificate self-issued.
5. This certificate is a CA. At most one further CA level may follow below it.
6. The key may only be used to sign certificates and revocation lists.
7. Identifies this certificate's key, so that issued certificates can refer to it.

The intermediate CA is signed by the root. Its `AuthorityKeyIdentifier` points at the root's `SubjectKeyIdentifier`,
and its path length constraint of zero means that it may only issue end-entity certificates:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/CertificateChainExample.kt:pkix-chain-intermediate"
```

1. The intermediate CA's own distinguished name.
2. The root's signer signs this certificate, so the root is the issuer.
3. The issuer name is the root's subject name, which links the two certificates.
4. The certificate carries the intermediate's public key, not the signer's, so the intermediate can later sign certificates itself.
5. A path length constraint of zero: this CA may only issue end-entity certificates.
6. Refers to the root's key identifier, so that the issuer's certificate can be found.

The leaf is signed by the intermediate CA. It is not a CA itself, may be used for `serverAuth`, and lists its host names as `SubjectAlternativeName`:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/CertificateChainExample.kt:pkix-chain-leaf"
```

1. The key identifier is again the SHA-256 hash of the encoded public key.
2. The intermediate's signer signs the leaf.
3. The issuer is the intermediate CA.
4. An end-entity certificate: it must not be used to issue certificates.
5. The key may only be used to create digital signatures, as required for a TLS server.
6. The certificate may be used to authenticate a TLS server.
7. The host names this certificate is valid for.
8. Refers to the intermediate's key identifier.

Finally, we export the chain as PEM:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/CertificateChainExample.kt:pkix-chain-pem"
```

1. A `CertificateChain` is a list of certificates with the leaf first and the root last. The properties `leaf` and `root` select them.
2. Encodes every certificate as a PEM block and joins them into a single string.

See [_Indispensable PKIX_](indispensable-pkix.md#typed-extensions) for all typed extensions and [_Supreme_](supreme.md#signature-creation) for signers.

## CSR to Certificate

!!! info "Modules"
    This example requires _Supreme_ and _Indispensable PKIX_. No attestation is involved.

A client creates a certification request that asks for a subject alternative name. A back-end checks the request and issues a certificate from it.
As in the previous example, `Signum.installSupreme()` and `Signum.installPkix()` have been called at startup; this is not repeated in the snippets below.

The client creates an ephemeral signer and signs a `TbsCertificationRequest`. The requested `SubjectAlternativeName` travels in the CSR's extension request:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/CsrIssuanceExample.kt:pkix-csr-create"
```

1. The client's ephemeral P-256 signer. Its key pair is the one the certificate will be issued for.
2. Signs the request with the client's private key. The signature proves possession of that key.
3. The public key that the certificate is requested for.
4. The extension request: extensions the client asks the CA to include in the certificate.
5. Encodes the signed request as PEM, ready to be sent to the back-end.

The back-end parses the PEM and verifies the CSR's signature, which proves that the requester holds the private key.
It then copies the requested name into the certificate that it signs with its own key:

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

!!! warning
    Copying a requested name is a policy decision. A real back-end checks that the requester is entitled to every name it asks for!

## Working with Someone Else's PKI

!!! info "Modules"
    This example requires _Indispensable PKIX_. It uses the PKIX types without a crypto provider.

Not every certificate comes from your own code. This example reads a chain that a third party issued.

Parsing is a single call. Remember to install the PKIX types first, so that extensions and names are decoded into their typed classes:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/ForeignPkiExample.kt:pkix-foreign-parse"
```

1. Registers the PKIX decoders, so that extensions and names are decoded into their typed classes.
2. `foreignChainPem` holds a PEM-encoded certificate chain issued by a third party. `Certificate.fromAsn1.list` parses every certificate in it.
3. `CertificateChain.leaf` is the first certificate of the chain: the end-entity certificate.
4. `CertificateChain.root` is the last certificate of the chain. In this chain, it is self-issued and hence the trust anchor.

Extensions and names are read by type. `findExtension` returns the typed extension, or `null`.
The common names of a `Name` are available through the `commonNames` property, which lists every `CommonName` attribute, including those in multi-valued RDNs:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/ForeignPkiExample.kt:pkix-foreign-typed"
```

1. Returns the typed `KeyUsage` extension of the leaf, or `null` if the leaf has none. The next line does the same for the authority key identifier.
2. The same lookup works on any certificate, here on the root. The next line reads the root's subject key identifier.
3. `commonNames` lists all `CommonName` attributes of the subject. `single()` asserts that there is exactly one.
4. Renders the issuer name as an RFC 2253 string, with the most specific RDN first.

A certificate may carry extensions that _Signum_ does not know. Critical extensions deserve attention, because a relying party must reject a certificate whose critical extension it does not understand.
We therefore first filter the leaf's extensions by criticality. Then, for demonstration purposes, we use the `SignumInternals` opt-in to show that an unknown extension does not get lost; it is retained as a `CertificateExtension.Unknown`, including its OID and criticality:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/ForeignPkiExample.kt:pkix-foreign-unknown"
```

1. Every extension has a `critical` flag. This selects the critical ones and collects their OIDs.
2. `CertificateExtension.Unknown` is an internal representation, hence the opt-in. Production code should not depend on it; this is only shown to demonstrate that nothing is dropped.
3. The retained extension exposes its OID and criticality, which are all that is known about it.

Parsed values retain their encoding. Re-encoding a parsed chain therefore yields exactly the bytes that came in:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/ForeignPkiExample.kt:pkix-foreign-reencode"
```

1. Extracts the original DER bytes from the PEM blocks by hand, independently of _Signum_'s parser.
2. Parses the chain with _Signum_.
3. Encodes every parsed certificate back to DER.
4. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.

The same holds for extensions whose body is malformed. They fall back to an unknown extension, and re-encoding is byte-exact:

```kotlin
--8<-- "at/asitplus/signum/examples/pkix/ForeignPkiExample.kt:pkix-foreign-malformed"
```

1. The DER encoding of a `certificatePolicies` extension (OID 2.5.29.32), marked critical, whose body is not a valid `CertificatePolicies` value.
2. Decoding does not fail. The malformed extension is retained as an unknown extension.
3. Encodes the extension again.
4. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.

This is the semantic class versus representation split in action; see [_Indispensable_](indispensable.md#semantic-data-classes-vs-representations),
[Unknown vs. Malformed Values](indispensable-pkix.md#unknown-vs-malformed-values) and [Representations and Encoding](extensibility.md#representations-and-encoding).

## Issue and Verify a JWT

!!! info "Modules"
    This example requires _Supreme_ and _Indispensable Josef_.

This example issues an ES256-signed JWT in compact serialization, with a custom header member and typed claims, and then verifies it.
`AppHeader` and `AppClaims` are the application's own `JwsHeader` and `JwtPayload` implementations. See [Custom Headers and Typed Access](indispensable-josef.md#custom-headers-and-typed-access)
and [JWT Payloads](indispensable-josef.md#jwt-payloads) for their declarations.

The issuer signs with an ephemeral P-256 signer:

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JwtExample.kt:josef-jwt-issue"
```

1. A `JwsSigner` picks the signer that matches the `alg` of the header it is asked to sign. `signer` is an ephemeral P-256 signer.
2. `ES256` selects the signer. `typ` marks the token as a JWT, and `tenant` is the custom member of `AppHeader`. Header members are protected by default.
3. `AppClaims` is the application's own `JwtPayload` implementation.
4. `issuedAt` is the issuance time as a `kotlin.time.Instant`. `iat` and `exp` are written as NumericDate values.
5. `toString()` is the compact serialization: header, payload and signature, separated by dots.

The relying party parses the token and verifies it:

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JwtExample.kt:josef-jwt-verify"
```

1. Parsing yields the typed header and payload. It does **not** verify anything.
2. JWS is very permissive, so check that the algorithm is the one you expect **before** verifying!
3. `publicKey` is the issuer's public key. Deciding to trust it is up to the application.
4. Throws `InvalidSignature` if the signature does not match.
5. A valid signature says nothing about time. Checking `exp` (and the remaining claims) is up to you. `now` is the current time.

Establishing trust in the key is up to the application. See [_Indispensable Josef_](indispensable-josef.md#serialization-and-verification) for the general verification rules.

## Multi-Signer JWS

!!! info "Modules"
    This example requires _Supreme_ and _Indispensable Josef_.

A JWS can carry several signatures over the same payload. This example signs the claims of the previous example with an ES256 and an ES384 key and serializes the result as general JWS JSON.
Both signatures share a payload, but each has its own protected header.

```kotlin
--8<-- "at/asitplus/signum/examples/josef/MultiSignerJwsExample.kt:josef-multisig-sign"
```

1. A `JwsSigner` selects the signer by algorithm, so each signature of a multi-signer JWS needs a different one. `es256Signer` is an ephemeral P-256 signer, `es384Signer` an ephemeral P-384 signer.
2. Each signature gets its own header. Wrapping it states which of its members are unprotected.
3. `tenant` is marked as an **unprotected** header member. It travels next to the signature and is not covered by it.
4. A general JWS serializes as a JSON object with a `signatures` array.

!!! warning
    Unprotected header members are not integrity-protected. Never base security decisions on them!

The recipient parses the JSON, looks up the key of each signature by `kid`, and verifies every signature over its own signature input:

```kotlin
--8<-- "at/asitplus/signum/examples/josef/MultiSignerJwsExample.kt:josef-multisig-verify"
```

1. `json` is the general JWS JSON as received. Parsing it and decoding its headers and payload does not verify anything.
2. `verifiers` maps each `kid` to a verifier for the corresponding public key. Unknown keys are rejected.
3. Throws `InvalidSignature` for the first signature that does not match.

Signers do not have to sit in the same place. Each party can create a flattened JWS on its own, and the flattened signatures are combined into a general JWS afterwards:

```kotlin
--8<-- "at/asitplus/signum/examples/josef/MultiSignerJwsExample.kt:josef-multisig-flattened"
```

1. Each party signs on its own, here over the same `claims`, an `AppClaims` instance. The result is a flattened JWS.
2. A single signature serializes as flattened JWS JSON with a `signature` member.
3. `toGeneral()` combines flattened signatures over the same payload.
4. `appendSignature` adds a signature to an existing general JWS.
5. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code. Appending yields the same general JWS as combining.

## JWKS and Key Rotation

!!! info "Modules"
    This example requires _Supreme_ and _Indispensable Josef_.

A relying party usually learns about signing keys from a JSON Web Key Set that the issuer publishes. This example publishes a JWKS from _Signum_ keys, uses the
[RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) thumbprint as `kid`, selects a key by `kid` to verify a token, and rotates a key out.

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

1. `oldSigner` and `newSigner` are ephemeral P-256 signers, standing for the issuer's previous and current key. Only their public keys go into the set, each labelled with its thumbprint as `kid`.
2. `joseCompliantSerializer` produces the JSON to serve. It contains public keys only.

New tokens carry the thumbprint of the signing key as `kid`:

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JwksRotationExample.kt:josef-jwks-sign"
```

1. The `kid` is the thumbprint of the signing key, so that a relying party can find the key in the JWKS.
2. The `kid` travels in the protected header.

A relying party fetches the JWKS, selects the key by the token's `kid` and verifies:

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JwksRotationExample.kt:josef-jwks-verify"
```

1. `token` is the compact JWS received from the issuer. Parsing does not verify anything.
2. This is what a client would do with the response of the JWKS endpoint.
3. The `kid` of the token selects the key. Unknown and missing `kid`s are rejected.
4. Throws `InvalidSignature` if the signature does not match the selected key.

Rotation is publishing a set without the old key:

```kotlin
--8<-- "at/asitplus/signum/examples/josef/JwksRotationExample.kt:josef-jwks-rotate"
```

1. Tokens that carry the old `kid` are rejected from now on. In practice, you keep the old key in the set until the tokens signed with it have expired.

!!! warning
    A JWKS you publish must only contain **public** keys. See [JSON Web Key Sets](indispensable-josef.md#json-web-key-sets).

## COSE_Sign1 as a CWT

!!! info "Modules"
    This example requires _Supreme_ and _Indispensable Cosef_.

A CWT is a COSE structure whose protected header carries CBOR Web Token claims. In this example, a sensor signs a reading as `COSE_Sign1`. The claims and an `x5chain` (the sensor's certificate)
are placed in the protected header, so that the signature covers them. The reading itself is the payload:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CwtSign1Example.kt:cose-cwt-payload"
```

The header is a model of the application's own (see [Header Models](indispensable-cosef.md#header-models)), holding the algorithm, the content type, the claims and the chain. All of them stay in the protected bucket:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseHeaders.kt:cose-cwt-header"
```

1. `CborWebToken` is _Signum_'s CWT claim set. Your own claims class works too, if it implements `CwtClaims`.
2. `certificateChain` is the `x5chain` header: a list of DER-encoded certificates, written as RFC 9360 requires.

The sender signs and serializes the result:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CwtSign1Example.kt:cose-cwt-sign"
```

1. `issuedAt` is the issuance time as a `kotlin.time.Instant`. The CWT claim set carries the issuer, subject and validity of the reading.
2. The algorithm is derived from `signer`, an ephemeral P-256 signer.
3. `cwtClaims` places the CWT claim set in the protected header.
4. `certificate` holds the signer's DER-encoded certificate.
5. `sign1` encodes the protected header and the payload, builds the `Sig_structure` and signs it. The created structure keeps the encoded bytes.
6. The result is the CBOR encoding of the `COSE_Sign1`.

The recipient parses the bytes, verifies the signature and inspects claims and certificate chain:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CwtSign1Example.kt:cose-cwt-verify"
```

1. `bytes` is the serialized `COSE_Sign1`. Decoding retains the received protected-header bytes and verifies nothing.
2. Check the algorithm before mapping it to a _Signum_ signature algorithm and creating a verifier.
3. `publicKey` is the sensor's public key. Deciding to trust it is up to the application.
4. The signature input is built from the **received** protected-header bytes. Throws `InvalidSignature` if the signature does not match.
5. As with JWT, a valid signature says nothing about time. Check `exp` yourself. `now` is the current time.
6. _Signum_ hands you the certificates, but deciding whether to trust them is up to you. See the [validation interfaces](indispensable-pkix.md#validation-interfaces).

Protected headers are signed as bytes, and another implementation may encode the very same header differently than _Signum_ would. This is why the received bytes are retained:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CwtSign1Example.kt:cose-cwt-foreign"
```

1. `foreignBytes` holds a `COSE_Sign1` written by a foreign sender, which put the claims and the chain into the header in a different order.
2. `signer.publicKey` is the sender's public key.
3. It verifies, because the signature input is built from the received bytes.
4. Serializing writes the received bytes unchanged.
5. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.

See [Protected-Header Retention](indispensable-cosef.md#protected-header-retention) for the details.

## COSE_Mac0

!!! info "Modules"
    This example requires _Supreme_ and _Indispensable Cosef_.

The same flow works with a symmetric key. A `COSE_Mac0` authenticates the same kind of claims and payload with an HMAC tag instead of a signature.
The example reuses the sensor reading and the header model from the previous one.

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseMac0Example.kt:cose-mac0-create"
```

1. `HS256` is HMAC with SHA-256.
2. The CWT claims travel in the protected header, and the tag covers them. `issuedAt` is the issuance time as a `kotlin.time.Instant`.
3. `CoseMacCreator` builds the MAC input from the protected header and the payload and computes the tag. `key` is a fixed 32-byte test key; a real key comes from a key store or a KDF.
4. The result is the CBOR encoding of the `COSE_Mac0`.

The recipient recomputes the tag over the received protected header and payload, and compares:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseMac0Example.kt:cose-mac0-verify"
```

1. `bytes` is the serialized `COSE_Mac0`. Decoding verifies nothing.
2. Check that the algorithm is a MAC algorithm.
3. Again, the MAC input is built from the received protected-header bytes.
4. Compares the recomputed tag with the received one. See the warning below.

!!! warning
    `contentEquals` is not a constant-time comparison. Use a constant-time comparison from your platform where timing attacks matter!

## Password-Protected Data at Rest (NIST)

!!! info "Modules"
    This example requires _Supreme_. It runs on all _Supreme_ targets.

This example protects data with a password, using constructions from NIST publications. The key is derived from the password with PBKDF2-HMAC-SHA256
([NIST SP 800-132](https://csrc.nist.gov/pubs/sp/800/132/final)), and the data is encrypted with AES-256-GCM ([NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final)).
Salt and iteration count are bound to the ciphertext as associated data, so that tampering with the parameters makes decryption fail.
Every message gets a fresh random salt, and hence a fresh key.

!!! warning
    The container below is a minimal sketch to illustrate the building blocks, **not a standard format**.
    If you need to interoperate with other software, use a vetted format instead of rolling your own.

The container consists of a header (version, iteration count, salt) and a sealed box (nonce, ciphertext, tag):

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/PasswordProtectedDataExample.kt:supreme-e9-container"
```

1. AES-256 in Galois/Counter Mode is an authenticated cipher: decryption fails when the ciphertext, the tag or the associated data were modified, so tampering is detected instead of merely hidden.
2. The container format version. A future layout would use a different number, and unknown versions are rejected on decryption.
3. The salt is random and unique per message. It is not secret and travels in the header.
4. The header spans the version byte, the four bytes of the iteration count and the salt.
5. The nonce is generated by the encryption operation, and stored in the sealed box.
6. The authentication tag is the last component of the container.
7. The lower bound of the accepted iteration count.
8. The upper bound of the accepted iteration count. Both bounds are checked on protecting and, more importantly, before unprotecting does any expensive work.
9. **A test value to keep the example fast!** In production, use 600,000 iterations for PBKDF2-HMAC-SHA256, as recommended by the [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).
   The minimum of 1,000 iterations that SP 800-132 recommends dates from 2010 and is outdated; NIST decided in 2023 to revise the publication. The accepted range of 1,000 to 10,000,000 is this example's own choice, which keeps implausible values from the container from causing a denial of service. It is not a NIST figure.

The numbers in the comments come from the NIST publications: SP 800-132 (section 5.1) requires at least 128 random bits of salt,
and SP 800-38D recommends a 96-bit nonce (section 5.2.1.1) and a 128-bit tag (section 5.2.1.2).
The password-derived key is used directly as the data key (option 1a in section 5.4 of SP 800-132), so there is no key wrapping.

Protecting generates the salt, derives the key, and encrypts with the header as associated data:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/PasswordProtectedDataExample.kt:supreme-e9-protect"
```

1. Key derivation and encryption are `suspend` functions in _Supreme_, because they may run on asynchronous backends.
2. Parameters outside the accepted range are refused, so that everything this function writes can be read back again.
3. `CryptoRand.Default` is a cryptographically secure random number generator.
4. The header consists of the version, the iteration count (big endian, four bytes) and the salt. It is authenticated, but not encrypted.
5. `keyFrom` wraps raw key bytes as an AES-256-GCM key.
6. PBKDF2-HMAC-SHA256 stretches the password into as many bytes as the cipher's key needs (32 for AES-256).
7. A fresh random nonce is generated for the message. Passing the header as associated data binds it to the ciphertext: it is authenticated, but not encrypted.
8. The container is assembled from the header and the sealed box's components, in the documented order.

Unprotecting validates the header **before** doing any expensive work, derives the same key, and decrypts:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/PasswordProtectedDataExample.kt:supreme-e9-unprotect"
```

1. Structural checks come first, so that malformed input is rejected before anything expensive happens.
2. Containers of unknown versions are rejected, instead of being misinterpreted.
3. The header is taken verbatim from the container. These are exactly the bytes that were bound to the ciphertext as associated data.
4. The iteration count is the big-endian number in the four bytes after the version.
5. The iteration count comes from untrusted input. Bounding it **before** deriving the key keeps an attacker from forcing arbitrary amounts of work.
6. This and the next three lines slice the salt, the nonce, the ciphertext and the tag from the container, following the layout.
7. The same derivation as when protecting, with the stored salt and iteration count.
8. The sealed box is reassembled from its components.
9. Decryption verifies the tag over the ciphertext and the header, and throws if anything was modified or if the password is wrong.

Usage is then a round trip:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/PasswordProtectedDataExample.kt:supreme-e9-usage"
```

1. `secret` holds the plaintext bytes to protect. The container is the self-contained result and can be stored or transmitted.
2. Unprotecting needs nothing but the password and the container.
3. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.

See [Key Derivation / Key Stretching](supreme.md#key-derivation-key-stretching) and [Symmetric Encryption](supreme.md#symmetric-encryption) for the underlying APIs.

## Signature Format Interop

!!! info "Modules"
    This example requires _Indispensable_. Verification uses _Supreme_.

Different worlds write ECDSA signatures differently. X.509 and JCA use a DER `SEQUENCE` of two integers, while JOSE and COSE use the fixed-width concatenation of r and s.
This example converts one signature between both and shows that it stays the same signature:

```kotlin
--8<-- "at/asitplus/signum/examples/core/SignatureFormatInteropExample.kt:core-e10-signature-interop"
```

1. `derFromX509OrJca` holds a DER-encoded ECDSA signature, as found in X.509 certificates or produced by JCA. DER does not state the width of the signature, since the integers are minimal. This yields an indefinite-length signature.
2. Supplying the curve fixes the width of r and s. `p1363Bytes` is the raw r‖s concatenation used by JOSE and COSE.
3. The raw bytes parse back into a semantic signature.
4. The DER form is produced from the semantic signature.
5. The DER bytes are identical to the original ones. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.
6. Both semantic signatures are equal, no matter which representation they were parsed from.
7. `publicKey` is the public key of the signer, and `message` holds the signed bytes. The verifier is bound to the ECDSA algorithm with SHA-256 and this key.
8. The signature that went through the round trip verifies. `verify` throws `InvalidSignature` if it does not.

See [_Indispensable_](indispensable.md#semantic-data-classes-vs-representations) for the idea behind this.

## Bring Your Own Signature Scheme

!!! info "Modules"
    This example requires _Indispensable_ and _Supreme_.

The cursory scheme is a deliberately silly signature scheme, built only to show every moving part.
It is, as the name suggests, not secure in the slightest: one bit of key, one bit of signature, and an attacker who needs nothing more than a coin toss.
It is registered as a custom provider and then behaves like any other algorithm: signing, verification, ASN.1 and X.509 all work.
Please do not protect anything you care about with it, not even a single bit.
With a JWS and a COSE identifier, it works in JOSE and COSE as well.

The scheme's types come first: an algorithm, a signature, a public key and a private key. Each semantic class carries its own source storage.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-types"
```

1. The scheme implements `SignatureAlgorithm`, so that it has an identity in Signum. There is nothing to configure, so an `object` suffices.
2. Each semantic class carries its own source storage, which remembers the representation an instance was parsed from.
3. A fresh OID from the UUID arc (2.25), which needs no registration. Use one you own for a real scheme.
4. The scheme's X.509 algorithm identifier, without parameters. There is nothing to parameterize here, which is about the only thing this scheme has in common with a one-time pad.
5. Signatures are semantic classes, too. This one carries a single bit: an attacker who guesses it is right half of the time, without any effort. That is not a bug, it is the security level.
6. Signatures are semantic classes, so they carry source storage, too.
7. One bit of public key. The private key is the very same bit, which makes this a rather symmetric flavour of asymmetric cryptography.
8. The multicodec prefix identifies this key type in `did:key` encodings. The value is made up.
9. The raw key material for `did:key`: one byte to carry one bit. The other seven bits are, informationally speaking, pure padding.
10. Keys get an identifier of their own, which is distinct from the algorithm's.
11. A private key that knows its public key. Here, they are the same bit, so _private_ is a generous term.

The operations are a signer and a verifier. Both are small, because the factories only wire things up and the work happens in `suspend` functions.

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
9. The verifier recomputes the expected bit and compares. It reports failure with `InvalidSignature`, and not a generic exception. A forger succeeds with a probability of one half, so the scheme offers precisely one bit of security: two attempts suffice on average.

Key generation takes options, which you add to the DSL.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-config"
```

1. The options of your block. `AlgorithmSpecific` is the public hook for algorithm-specific blocks of `Signer.Ephemeral { }`.
2. The one thing to configure is the key. With a key space of two, there is not a lot of room for choice. `null` leaves it to a coin toss.
3. `option` makes your block mutually exclusive with other algorithm-specific blocks, so `Signer.Ephemeral { cursory { } }` selects your scheme.

The format providers map the scheme to and from ASN.1.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-formats"
```

1. One object can implement all four format providers: signature algorithm identifiers, public keys, private keys and signatures.
2. This makes the scheme show up in `SignatureAlgorithm.entries`.
3. Return `null` for everything that is not yours, so that other providers get their turn.
4. Decoding works the same way: only your own identifier decodes to your scheme.
5. A public key is a `SubjectPublicKeyInfo` that wraps a `BIT STRING` of exactly one bit. The surrounding ASN.1 takes dozens of bytes to carry it, which is not great in terms of information-theoretic efficiency.
6. Anything but exactly one bit is rejected. A two-bit key would be an unreasonable luxury.
7. Decoding from `did:key` is not supported for this scheme. Returning `null` declines.
8. A private key is a PKCS#8 structure, whose key material is an `OCTET STRING`: a whole byte for the one bit.
9. Any byte other than zero reads as a set bit.
10. A signature becomes a `BIT STRING`, which is the shape X.509 expects for signature values, and suits a one-bit signature remarkably well.
11. A signature does not know its algorithm. The caller supplies it, and anything that is not your scheme is declined. Again, exactly one bit is accepted.
12. The overload that receives the algorithm identifier from a certificate delegates to the one above.

The operation provider creates signers and verifiers.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-provider"
```

1. The operation provider is the factory for signers and verifiers.
2. No `cursory { }` block configured means another provider was selected, so decline.
3. Key generation: flip a coin. A fair coin toss yields one bit of entropy, which is the most that this scheme can ever hold. Note that `kotlin.random.Random` is **not** a cryptographically secure random number generator. That is fine for a scheme without any security, and never for a real one!
4. Signers for existing keys are only created for the cursory scheme. For every other algorithm, the provider declines.
5. The right algorithm with the wrong kind of key is a programming error, so this throws instead of declining.
6. The verifier factory declines everything that is not the cursory scheme.

Registration is a plain extension function on `Signum`. Call it once at startup.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-register"
```

1. An extension function on `Signum`, named `installXxx`: the pattern to follow for any extension library, just like `Signum.installSupreme()`.
2. Every provider interface is registered separately, even though one object implements the four format providers.
3. Providers registered later are tried first.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-register-call"
```

1. Call it once, at startup, before any business logic. From here on, `SignatureAlgorithm.entries` includes the scheme.

From here on, the scheme is a citizen of the ASN.1 world:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-asn1"
```

1. Algorithm identifiers decode to your scheme. `asn1` encodes a value, and `toDer()` yields the bytes.
2. The round trip yields the scheme itself. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.
3. Public keys round trip through `SubjectPublicKeyInfo`, and equal their original.
4. A signature does not know its algorithm. The verifier supplies it.

Sign and verify with it, as with any other algorithm:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-sign"
```

1. Your option block selects your provider. `bit = true` fixes the key, i.e. all of it.
2. A single byte with its top bit set: the one bit that the scheme looks at.
3. Signing returns a `SignatureResult`, and `.signature` unwraps it.
4. Verifiers are looked up through `SignatureVerifierProvider`, so the call is the same as for built-in algorithms.
5. Verification returns `SignatureVerifier.Success` or throws `InvalidSignature`.
6. Flipping the top bit changes the verdict, as it should. Flipping any of the other 7 bits does not, which is rather the problem. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.

And since it implements `SignatureAlgorithm`, `PublicKey` and `Signature`, it works in X.509 certificates:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-certificate"
```

1. A throwaway key for the scheme. Of the two keys that exist, this is the other one. Both are equally secure.
2. The same name is used as issuer and as subject, so the certificate is self-signed.
3. A fixed instant keeps the example deterministic.
4. The to-be-signed part of the certificate. Its named arguments are self-explanatory.
5. The certificate names the scheme as its signature algorithm. This works, because the scheme is registered as an `Asn1SignatureAlgorithmProvider`.
6. The certificate is signed with the new scheme. A DER `SEQUENCE` always starts with the byte `0x30`, so the one bit that is signed is always zero. Every certificate signed with the same key therefore carries the very same signature.
7. A DER round trip, which parses the certificate through the scheme's format providers.
8. The parsed certificate equals the original. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.
9. The parsed certificate verifies against its own key.

JWS and COSE ask providers for their signature algorithm identifiers and signature values. One more object gives the scheme both,
next to its ASN.1 formats (see [JOSE and COSE](extensibility.md#jose-and-cose) for the rules):

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursoryJoseCoseExample.kt:ext-cursory-jose-cose-formats"
```

1. One object implements the JWS and the COSE provider. The member names do not clash, so it can implement the core ASN.1 format providers as well (delegated to the `CursoryFormats` from above).
2. A JWS `alg` value of your own. Use a collision-resistant name, or one registered with IANA, for a real scheme.
3. A COSE algorithm identifier from the private-use range (below -65536).
4. The identifiers become known through these lists, so that they decode. Return the same instances on every access.
5. Claiming the scheme makes its signers emit these identifiers: `toJwsAlgorithm()` and `toCoseAlgorithm()` ask the newest provider first. Any other algorithm is declined with `null`.
6. Parsing is keyed on the `SignatureAlgorithm`, so the JWS and COSE parsers can share the code.
7. Encoding a signature value returns `null` for signatures of other schemes, so that other providers get their turn.
8. Anything that is not the cursory scheme is declined.
9. A cursory signature value is exactly one byte. Anything else is malformed, and throwing reports it.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursoryJoseCoseExample.kt:ext-cursory-jose-cose-register"
```

1. Install the built-in JWS and COSE providers first, so that yours are registered after them and take precedence.
2. Each provider interface is registered separately.
3. The install function is lazy and idempotent, following the `Signum.installXxx()` convention.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursoryJoseCoseExample.kt:ext-cursory-jose-cose-register-call"
```

1. Call it once at startup, after `Signum.installCursory()` and before other threads use Signum.

From here on, `JwsSigner` and `CoseSigner` sign with the scheme, and decoding yields its signatures:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursoryJoseCoseExample.kt:ext-cursory-jws"
```

1. The signer's algorithm maps to the registered JWS identifier, `X-CURSORY`.
2. `CursoryJwsHeader` is a minimal `JwsHeader` with only `alg`; see [Custom Headers](indispensable-josef.md#custom-headers-and-typed-access).
3. Decoding parses the signature through `parseJwsSignature`.
4. The header decodes to the registered instance. This example is part of _Signum_'s test suite, so this assertion is enforced.
5. Verification is the same as for any other algorithm.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursoryJoseCoseExample.kt:ext-cursory-cose"
```

1. `toCoseAlgorithm()` yields the registered COSE identifier, -65600. `CursoryCoseHeader` is a minimal `CoseHeader` with only `alg`.
2. Decoding parses the signature through `parseCoseSignature`.
3. Verification is the same as for any other algorithm.

For a custom representation of an existing semantic class, see [Writing Your Own Representation](extensibility.md#writing-your-own-representation).
For what can and cannot be extended, see [What Can Be Extended](extensibility.md#what-can-be-extended).

## Signum on the Web with cryptography-kotlin

!!! info "Modules"
    This example requires _Indispensable_ and [cryptography-kotlin](https://whyoleg.github.io/cryptography-kotlin/) 0.6.0 with its WebCrypto provider. It runs on JS (Node.js).

_Supreme_ runs on the JVM, Android and iOS. On the web, a different provider can take over. This example implements one in about 90 lines of provider code:
a `SignatureVerifierProvider` and an `InMemoryKeysProvider` on top of cryptography-kotlin's WebCrypto backend. After registering it, ordinary _Signum_ calls
(`Signer.Ephemeral`, `makeVerifier`, `signerFor`, `Certificate.verifier`) run on the web.
**No Signum source changes are needed**: the public provider API provides everything that is needed to accomplish this. See [Extensibility](extensibility.md#signum-on-the-web-with-cryptography-kotlin) for the rules for provider authors,
and [Signum vs. cryptography-kotlin](features.md#signum-vs-cryptography-kotlin) for how the two libraries compare.

The provider brings its own `ec { }` block for key generation:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-config-dsl"
```

1. `AlgorithmSpecific` is the public hook for algorithm-specific blocks of `Signer.Ephemeral { }`.
2. The curve to generate the key on. P-256 is the default.
3. `defaultOption` applies the defaults when nothing is configured. It yields `null` when another provider's option was chosen, so that this provider can decline.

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
7. WebCrypto produces raw r‖s signatures. The digest is looked up in the signature algorithm, and the input is flattened into one array.
8. The raw signature is converted to a semantic `EcdsaSignature`.
9. Exporting the key needs the `SecretExposure` opt-in.
10. The key is exported as PKCS#8, which is parsed into a _Signum_ `PrivateKey`.

A few helpers map curves and digests to cryptography-kotlin's, and flatten the signature input:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-helpers"
```

1. Maps _Signum_'s curves to cryptography-kotlin's.
2. Curves that WebCrypto does not support yield `null`, so that the provider declines.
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
5. Curves and digests that WebCrypto lacks make the provider decline, so that another provider can step in.
6. The verifier is a small anonymous object.
7. WebCrypto expects raw r‖s. Fixed-length signatures already have this form, and indefinite-length ones (as parsed from DER) need the curve to fix their width.
8. The _Signum_ public key is handed over as an uncompressed point. Verification itself is a `suspend` call.
9. `tryVerifySignature` reports a mismatch by returning `false`, instead of throwing.
10. A failed verification is reported as _Indispensable_'s `InvalidSignature`, so no _Supreme_ is required.
11. If another provider's option was chosen, there is no `ec` block for this provider, so it declines.
12. Key generation is a `suspend` call, which is fine, because `makeEphemeralSigner` is a `suspend` function, too.
13. The public key is converted by round-tripping it through its DER encoding.
14. The signer uses the curve's native digest (SHA-256 for P-256, SHA-384 for P-384, ...). The key pair exists already, so the loader simply returns it.
15. This factory only validates and wires things up, although it could suspend. The `SecretExposure` opt-in is needed, because encoding the private key exposes it.
16. The digest is only checked here, so that the factory declines right away instead of failing on the first `sign`.
17. The key is encoded to PKCS#8 DER right away.
18. The asynchronous key import is deferred to the signer's first `sign`...
19. ...where the DER encoding is decoded into a cryptography-kotlin key.
20. By convention, an extension library exposes `Signum.installXxx()`, just like _Signum_'s own `Signum.installSupreme()`.
21. Install _Indispensable_'s built-ins first. Providers registered later are tried first, so this one wins for what it handles.
22. Both provider interfaces are registered.

Registration is one call to the provider's `Signum.installCK()` extension:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-register"
```

1. Registration is a single call to the extension function.

From here on, ephemeral signing and verification run on cryptography-kotlin. Tampering is rejected with `InvalidSignature`:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-ephemeral"
```

1. Signing works on bytes.
2. Without configuration, the provider's defaults (P-256, SHA-256) apply.
3. The signature is produced by the provider's signer, on WebCrypto.
4. The verifier is found through `SignatureVerifierProvider`.
5. A valid signature verifies. Otherwise, `InvalidSignature` is thrown.
6. Modified data does not verify. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.

The provider's own block selects another curve, and the matching digest follows:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-curve-block"
```

1. This `ec` is the provider's block from above, not _Supreme_'s. It selects P-384, and the matching SHA-384 follows.

The private key can be exported to a _Signum_ `PrivateKey`:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-export"
```

1. `original` is an ephemeral signer created by the provider. The result is a plain _Signum_ key, usable with any other provider.

A signer for an existing key is created synchronously. The import happens on the first `sign`:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-existing-key"
```

1. `privateKey` is the key exported above. The typed `EcdsaAlgorithm.signerFor` casts to a signer that also supports ECDH, which this one does not. Hence, the generic `SignatureAlgorithm.signerFor` is used.
2. Signing works on bytes.
3. The key is imported on the first `sign`.

Finally, X.509 signature verification works on the web, too:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-x509-verify"
```

1. `certPem` holds a PEM-encoded, self-signed P-256 certificate.
2. `verifier()` selects the verifier for the certificate's signature algorithm, which is the provider's. The signature covers the certificate's to-be-signed part.

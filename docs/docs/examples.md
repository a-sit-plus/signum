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

The sender prepares the signature input, signs it, and serializes the result:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CwtSign1Example.kt:cose-cwt-sign"
```

1. `issuedAt` is the issuance time as a `kotlin.time.Instant`. The CWT claim set carries the issuer, subject and validity of the reading.
2. The algorithm is derived from `signer`, an ephemeral P-256 signer.
3. `cwtClaims` places the CWT claim set in the protected header.
4. `certificateChain` is the `x5chain` header: a list of DER-encoded certificates. `certificate` holds the signer's DER-encoded certificate.
5. `prepare` builds the `Sig_structure`, which is what gets signed.
6. The signature is computed over the CBOR encoding of the `Sig_structure`.
7. `create` encodes the protected header and keeps those bytes.
8. The result is the CBOR encoding of the `COSE_Sign1`.

The recipient parses the bytes, verifies the signature and inspects claims and certificate chain:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CwtSign1Example.kt:cose-cwt-verify"
```

1. `bytes` is the serialized `COSE_Sign1`. Deserializing retains the received protected-header bytes and verifies nothing.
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
4. Forwarding re-serializes the received bytes unchanged.
5. This example is part of _Signum_'s test suite, so this assertion is enforced. It only demonstrates the property; it has no place in production code.

See [Protected-Header Retention](indispensable-cosef.md#protected-header-retention) for the details.

## COSE_Mac0

!!! info "Modules"
    This example requires _Supreme_ and _Indispensable Cosef_.

The same flow works with a symmetric key. A `COSE_Mac0` authenticates the same kind of claims and payload with an HMAC tag instead of a signature.
The example reuses the sensor reading from the previous one.

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseMac0Example.kt:cose-mac0-create"
```

1. `HS256` is HMAC with SHA-256.
2. The CWT claims travel in the protected header, and the tag covers them. `issuedAt` is the issuance time as a `kotlin.time.Instant`.
3. `CoseMac.prepare` builds the MAC input from the protected header and the payload.
4. `mac` computes HMAC-SHA-256 over it. The result is the tag. `key` is a fixed 32-byte test key; a real key comes from a key store or a KDF.
5. `create` assembles the structure from the protected header, the payload and the tag.
6. The result is the CBOR encoding of the `COSE_Mac0`.

The recipient recomputes the tag over the received protected header and payload, and compares:

```kotlin
--8<-- "at/asitplus/signum/examples/cosef/CoseMac0Example.kt:cose-mac0-verify"
```

1. `bytes` is the serialized `COSE_Mac0`. Deserializing verifies nothing.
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

1. **A test value to keep the example fast!** In production, use 600,000 iterations for PBKDF2-HMAC-SHA256, as recommended by the [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).
   The minimum of 1,000 iterations that SP 800-132 recommends dates from 2010 and is outdated; NIST decided in 2023 to revise the publication. The accepted range of 1,000 to 10,000,000 is this example's own choice, which keeps implausible values from the container from causing a denial of service. It is not a NIST figure.

The numbers in the comments come from the NIST publications: SP 800-132 (section 5.1) requires at least 128 random bits of salt,
and SP 800-38D recommends a 96-bit nonce (section 5.2.1.1) and a 128-bit tag (section 5.2.1.2).
The password-derived key is used directly as the data key (option 1a in section 5.4 of SP 800-132), so there is no key wrapping.

Protecting generates the salt, derives the key, and encrypts with the header as associated data:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/PasswordProtectedDataExample.kt:supreme-e9-protect"
```

Unprotecting validates the header **before** doing any expensive work, derives the same key, and decrypts:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/PasswordProtectedDataExample.kt:supreme-e9-unprotect"
```

Usage is then a round trip:

```kotlin
--8<-- "at/asitplus/signum/examples/supreme/PasswordProtectedDataExample.kt:supreme-e9-usage"
```

**What was asserted:** the round trip recovers the plaintext, the container has the documented layout, and two messages protected with the same password differ in salt and ciphertext.
A wrong password, a tampered salt, a tampered iteration count and a tampered ciphertext or tag all fail. Container versions, lengths and iteration counts that are implausible are rejected before any key derivation.

See [Key Derivation / Key Stretching](supreme.md#key-derivation-key-stretching) and [Symmetric Encryption](supreme.md#symmetric-encryption) for the underlying APIs.

## Signature Format Interop

!!! info "Modules"
    This example requires _Indispensable_. Verification uses _Supreme_.

Different worlds write ECDSA signatures differently. X.509 and JCA use a DER `SEQUENCE` of two integers, while JOSE and COSE use the fixed-width concatenation of r and s.
This example converts one signature between both and shows that it stays the same signature:

```kotlin
--8<-- "at/asitplus/signum/examples/core/SignatureFormatInteropExample.kt:core-e10-signature-interop"
```

1. A DER signature does not state its width, since the integers are minimal. This yields an indefinite-length signature.
2. Supplying the curve fixes the width of r and s. `p1363Bytes` is the raw r‖s concatenation used by JOSE and COSE.
3. The raw bytes parse back into a semantic signature.
4. The DER form is produced from the semantic signature.

**What was asserted:** the raw form is 64 bytes long and starts with r, converting back to DER reproduces the original bytes exactly,
both signatures are equal, and both verify with the same public key.

See [_Indispensable_](indispensable.md#semantic-data-classes-vs-representations) for the idea behind this.

## Bring Your Own Signature Scheme

!!! info "Modules"
    This example requires _Indispensable_ and _Supreme_.

The cursory scheme is a deliberately silly signature scheme, built only to show every moving part.
(It is, as the name suggests, not secure in the slightest: one bit of key, one bit of signature.)
It is registered as a custom provider and then behaves like any other algorithm: signing, verification, ASN.1 and X.509 all work.
JOSE and COSE have closed algorithm sets, so a custom scheme cannot be used there; see [Current Limitations](extensibility.md#current-limitations).

The scheme's types come first: an algorithm, a signature, a public key and a private key. Each semantic class carries its own source storage.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-types"
```

1. The scheme implements `SignatureAlgorithm`, so that it has an identity in Signum.
2. Its X.509 algorithm identifier is a fresh OID. Use one you own.
3. Signatures are semantic classes, too.

The operations are a signer and a verifier. Both are small, because the factories only wire things up and the work happens in `suspend` functions.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-operations"
```

1. `sign` runs in a `suspend` function, so asynchronous work can go here. This scheme refuses pre-hashed input.
2. A verifier reports failure with `InvalidSignature`, and not a generic exception.

Key generation takes options, which you add to the DSL.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-config"
```

1. `option` makes your block mutually exclusive with other algorithm-specific blocks, so `Signer.Ephemeral { cursory { } }` selects your scheme.

The format providers map the scheme to and from ASN.1.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-formats"
```

1. One object can implement all four format providers.
2. This makes the scheme show up in `SignatureAlgorithm.entries`.
3. Return `null` for everything that is not yours.

The operation provider creates signers and verifiers.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-provider"
```

1. No `cursory { }` block configured means another provider was selected, so decline.

Registration is a plain function; call it once at startup.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-register"
```

1. Registering your own `install()` function is the pattern to follow for any extension library.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-register-call"
```

From here on, the scheme is a citizen of the ASN.1 world:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-asn1"
```

1. Algorithm identifiers decode to your scheme.
2. A signature does not know its algorithm. The verifier supplies it.

Sign and verify with it, as with any other algorithm:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-sign"
```

1. Your option block selects your provider.
2. Verifiers are looked up through `SignatureVerifierProvider`, so the call is the same as for built-in algorithms.

And since it implements `SignatureAlgorithm`, `PublicKey` and `Signature`, it works in X.509 certificates:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-certificate"
```

1. The certificate is signed with the new scheme.
2. It survives a DER round trip.
3. The parsed certificate verifies against its own key.

**What was asserted:** after registration, the scheme is part of `SignatureAlgorithm.entries`, and its algorithm identifier, keys and signatures round-trip through ASN.1.
The ephemeral signer and its verifier are the scheme's own, signing and verifying work, and the exported private key is the scheme's. The certificate survives a DER round trip, verifies, and one with a forged signature is rejected with `InvalidSignature`.

For a custom representation of an existing semantic class, see [Writing Your Own Representation](extensibility.md#writing-your-own-representation).
For what can and cannot be extended, see [What Can Be Extended](extensibility.md#what-can-be-extended).

## Signum on the Web with cryptography-kotlin

!!! info "Modules"
    This example requires _Indispensable_ and [cryptography-kotlin](https://whyoleg.github.io/cryptography-kotlin/) 0.6.0 with its WebCrypto provider. It runs on JS (Node.js).

_Supreme_ runs on the JVM, Android and iOS. On the web, a different provider can take over. This example implements one in about 90 lines of provider code:
a `SignatureVerifierProvider` and an `InMemoryKeysProvider` on top of cryptography-kotlin's WebCrypto backend. After registering it, ordinary _Signum_ calls
(`Signer.Ephemeral`, `makeVerifier`, `signerFor`, `Certificate.verifier`) run on the web.
**No Signum source changes were needed**: the public provider API was enough. See [Extensibility](extensibility.md#signum-on-the-web-with-cryptography-kotlin) for the rules for provider authors,
and [Signum vs. cryptography-kotlin](features.md#signum-vs-cryptography-kotlin) for how the two libraries compare.

The provider brings its own `ec { }` block for key generation:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-config-dsl"
```

1. `AlgorithmSpecific` is the public hook for algorithm-specific blocks of `Signer.Ephemeral { }`.
2. `defaultOption` applies the defaults when nothing is configured. It yields `null` when another provider's option was chosen, so that this provider can decline.

The signer wraps a cryptography-kotlin key:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-signer"
```

1. The key is loaded lazily. Importing a key is a `suspend` operation in cryptography-kotlin, so it happens on the first `sign`.
2. WebCrypto returns raw r‖s, which is converted to an `EcdsaSignature`.
3. The key is exported as a _Signum_ `PrivateKey`. This needs the `SecretExposure` opt-in.

A few helpers map curves and digests to cryptography-kotlin's, and flatten the signature input:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-helpers"
```

1. Unsupported digests yield `null`, so that the provider declines. WebCrypto cannot sign pre-hashed input either, so the helper rejects it.

The provider itself implements both interfaces:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-provider"
```

1. One object implements both provider interfaces.
2. Install _Indispensable_'s built-ins first. Providers registered later are tried first, so this one wins for what it handles.
3. Anything that is not ECDSA is declined with `null`.
4. The _Signum_ public key is handed over as an uncompressed point. Verification itself is a `suspend` call.
5. A failed verification is reported as _Indispensable_'s `InvalidSignature`, so no _Supreme_ is required.
6. If another provider's option was chosen, there is no `ec` block for this provider, so it declines.
7. Factories are synchronous. They validate and wire things up.
8. The asynchronous key import is deferred to the signer's first `sign`.

Registration is one call:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-register"
```

From here on, ephemeral signing and verification run on cryptography-kotlin. Tampering is rejected with `InvalidSignature`:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-ephemeral"
```

1. Without configuration, the provider's defaults (P-256, SHA-256) apply.
2. The verifier is found through `SignatureVerifierProvider`.
3. Modified data does not verify.

The provider's own block selects another curve, and the matching digest follows:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-curve-block"
```

1. This `ec` is the provider's block from above, not _Supreme_'s.

The private key can be exported to a _Signum_ `PrivateKey`:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-export"
```

1. The result is a plain _Signum_ key, usable with any other provider.

A signer for an existing key is created synchronously. The import happens on the first `sign`:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-existing-key"
```

1. The typed `EcdsaAlgorithm.signerFor` casts to a signer that also supports ECDH, which this one does not. Hence, the generic `SignatureAlgorithm.signerFor` is used.
2. The key is imported on the first `sign`.

Finally, X.509 signature verification works on the web, too:

```kotlin
--8<-- "at/asitplus/signum/examples/ck/CryptographyKotlinProviderExample.kt:ck-x509-verify"
```

1. `verifier()` selects the verifier for the certificate's signature algorithm, which is the provider's.

**What was asserted:** after `install()`, an unconfigured `Signer.Ephemeral()` is served by the provider's signer. Signing and verification work, and modified data throws `InvalidSignature`.
With the provider's `ec` block, a P-384 key is generated and paired with SHA-384. The exported private key has the same public key as the original signer, and a signer created for it produces signatures that the original verifier accepts (and rejects when the data changes).
A self-signed X.509 certificate verifies, and verification of other data fails. This example runs on JS (Node.js) only.

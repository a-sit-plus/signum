# Changelog

## NEXT
** This is a major refactor, opening up Signum for third-party extensions
(any algorithm goes! any provider goes!, any platform goes!)
at the cost of introducing breaking changes** 

See the [migration guide](https://a-sit-plus.github.io/signum/migration/) for how to upgrade from Signum 3.x / Supreme 0.x.

* Add ML-DSA-65 and ML-DSA-87 formats on all Indispensable targets via `indispensable-mldsa` and
  signature operations for JVM, Android and iOS via `supreme-mldsa`, which brings `indispensable-mldsa`
  and `supreme` with it.
    * Compare ML-DSA signature algorithms by parameter set. Preserve explicit ASN.1 `NULL` parameters
      when round-tripping parsed signature identifiers and omit parameters for newly constructed algorithms.
    * Add ML-DSA verification and ephemeral signing on the JVM, Android and iOS. The JVM and Android
      share one in-memory implementation backed by Bouncy Castle, which `supreme-mldsa` now also depends on
      for Android. Use the same strict ML-DSA public-key decoding for JCA keys and ASN.1 inputs.
    * Add `MlDsaPrivateKey` with RFC 9881 PKCS#8 support for the seed, expanded-key and combined forms.
      Decoded keys are `MlDsaPrivateKey.WithoutPublicKey`; attach a known public key with `withPublicKey(publicKey)`,
      or derive it with `withPublicKey()` through an `MlDsaPublicKeyDerivationProvider` (`supreme-mldsa` registers
      one on the JVM, Android and iOS). Ephemeral signers on the JVM and Android export `MlDsaPrivateKey.WithPublicKey`,
      `signerFor` accepts it there, and JCA private keys convert to and from it.
    * Contribute ML-DSA-65 and ML-DSA-87 to `SignatureAlgorithm.entries`.
    * Reject ML-DSA signatures of the wrong length, and signature algorithm identifiers with parameters other than
      `NULL`, when parsing.
    * Use Signum names for the ML-DSA signing configuration and CryptoKit bridge, and `kind` for the iOS
      key metadata discriminator.
    * Publish `indispensable-mldsa` and `supreme-mldsa` with their own version (`mldsaVersion`, starting at 0.1.0),
      depending on the matching `indispensable` and `supreme` versions.
    * Express `MlDsaParameterSet` sizes as `BitLength`: `publicKeyLength`, `signatureLength` and
      `expandedPrivateKeyLength`.
    * Encode and decode ML-DSA public keys as `did:key` (multicodecs `mldsa-65-pub` 0x1211 and `mldsa-87-pub` 0x1212,
      with the raw FIPS 204 public key); add `MlDsaParameterSet.didCodec` and `MlDsaParameterSet.byDidCodec`.
    * Accept ASN.1 `NULL` algorithm parameters like absent ones in ML-DSA SubjectPublicKeyInfo and PKCS#8, as for
      signature algorithm identifiers, also for JCA keys. Decoded keys re-encode to the received bytes; other
      parameter values are rejected.
    * Verify ML-DSA signatures with the platform's ML-DSA where available (Android 17 and later, JDK 24 and later),
      and with Bouncy Castle otherwise. In-memory signing and key generation stay on Bouncy Castle.
    * Do not support ML-DSA-44 (NIST security category 2): its keys and signatures decode as unknown.
    * Import and export ML-DSA private keys on iOS (CryptoKit, iOS 26 and later): `signerFor` accepts an
      `MlDsaPrivateKey.WithPublicKey` with a seed (RFC 9881 `seed` or `both` form; CryptoKit checks that the seed
      generates the public key, and the expanded key of the `both` form is not used), ephemeral signers export
      `MlDsaPrivateKey.WithPublicKey` with the seed, and `MlDsaPrivateKey.WithoutPublicKey.withPublicKey()` derives the
      public key from the seed. Keys with only the expanded key throw `UnsupportedCryptoException` on iOS, as CryptoKit
      cannot restore a key without its seed.

* Reject RSA key generation with a public exponent of 3 or less with `IllegalArgumentException` on all targets and
  providers (**breaking**): use `SigningKeyConfiguration.RSAConfiguration.F4` (the default). Deprecate
  `SigningKeyConfiguration.RSAConfiguration.F0`. Keys with such exponents still decode and verify.

* Align COSEF/JOSEF authentication APIs (**breaking**):
    * Shared specialized-key conversion contracts and COSEF conversions return values directly and throw on failure; remove conversion-specific `getOrThrow()` calls
    * Select same-algorithm signers by unambiguous key ID, preferring exact matches over unlabeled keys; reject registration ambiguity before signing
    * Validate JOSE critical-header placement/references and serialized authentication parameters; signing requires explicit processing of critical extensions
    * Use the validated wire `crit` labels for `CoseSigner` and `CoseMacCreator` callbacks, including labels omitted by the custom header model
    * Decode typed COSE signatures eagerly, validate required ESP curve lengths, and add covariance and structural COSE_Sign equality
    * Preserve existing valid wire encodings, authenticated bytes, and the tag-24 payload policy

* awesn1 instead of indispensable-asn1
* Remove the unused `kotlinx-datetime` exports from Signum XCFrameworks (**breaking**)
* Move `InvalidSignature` from Supreme (`at.asitplus.signum.supreme.sign`) to Indispensable (`at.asitplus.signum.indispensable.sign`), so that all signature verifiers, including third-party providers, share one failure type; a deprecated typealias remains in Supreme
* publish javadoc redirect to save space
* Make all provider functions `suspend`, so that providers can be backed by asynchronous or remote services (**breaking**):
    * `InMemoryKeysProvider.createSignerForKey` and `SignatureVerifierProvider.verifierFor` are `suspend`; third-party implementations must add the `suspend` modifier to their overrides
    * `SignatureAlgorithm.signerFor`, `EcdsaAlgorithm.signerFor` and `RsaAlgorithm.signerFor` are `suspend`
    * `SignatureAlgorithm.verifierFor`, `SpecializedSignatureAlgorithm.verifierFor`, `Signer.makeVerifier`, `Certificate.verifier`, `TbsCertificate.verifier`, `CertificationRequest.verifier` and the deprecated `platformVerifierFor` are `suspend`
    * Supreme: `Encryptor.encrypt` (asymmetric) is `suspend`, like `Decryptor.decrypt`
* Support coroutine cancellation when signing (from [#474](https://github.com/a-sit-plus/signum/pull/474) by AlonsoFloo):
    * Indispensable exposes `kotlinx-coroutines-core` as an API dependency on all targets
    * Android Keystore: cancelling `sign`, `keyAgreement` or `trySetupUninterruptedSigning` dismisses an open biometric prompt
    * iOS Keychain: cancelling `sign`, `keyAgreement` or `trySetupUninterruptedSigning` dismisses an open unlock prompt and throws `CancellationException`, not `UnlockFailed`; the cancelled authentication context is not reused
* iOS Keychain:
    * Continue looking up, detecting duplicates of, and deleting legacy bundle-id-tagged keys created before Supreme 0.14.0. New keys use bundle-id-free tags for sharing across app extensions.
    * External providers can supply keys the Keychain cannot hold as a `SecKey` (e.g. CryptoKit Secure Enclave ML-DSA) through `IosKeychainOperationsProvider.generateOpaqueKey`, reusing Supreme's alias lifecycle, access control, unlock prompts and reuse, and App Attest binding
    * Opaque signers bypass the `SecKey` path and can use `preAuthenticateOpaque` for fallback authentication
    * Roll back persisted Keychain items when key creation fails. Apps and extensions sharing a Keychain access group must coordinate concurrent creation of the same alias.
* Rework `indispensable-josef` (**breaking**):
    * Remove monolithic `JwsHeader` implementation; replaced by `JwsHeader` interface
    * Remove deprecated `JwsSigned` (use `JwsCompact`), `JsonWebToken`, and related JWT/attestation models
    * Separate decoded `JwsCompact<H, P>`, `JwsFlattened<H, P>`, and `JwsGeneral<H, P>` views from `JwsRaw` and nested `.Raw` wire representations, allowing raw parsing of custom headers and unsupported algorithms
    * Replace `JwsHeader.Part` and `protectedHeader` constructor parameters with `JwsHeaderWrapped<H>` for combined headers and protected/unprotected member placement
    * Typed access now uses `.typed<H, P>()`; `JwsTypedSerializerTemplate` takes header and payload serializers and creates concrete serializers through `jwsCompactSerializer()`, `jwsFlattenedSerializer()`, and `jwsGeneralSerializer()`
    * Rename JWS conversions to `toCompact()`, `toFlattened()`, and `toGeneral()`
    * Replace typed and callback signing factories with `JwsSigner`; make typed constructors and copying internal
    * Remove `JwsCompactStringSerializer` and `JwsProtectedHeaderSerializer`; add `JwsCompactRawStringSerializer`
    * Rename the `serialFormat` parameter of `getPayload` to `payloadFormat`
    * Remove `JwsHeader.publicKey`, `keyAttestationParsed` and `verifierAttestationParsed`
    * Deprecate `JweEncryption.text` in favour of `identifier`
    * JWK `crv` serialization supports P-256, P-384 and P-521; encoding a custom curve throws
* Fix `SymmetricEncryptionAlgorithm.AES_128`/`AES_192`/`AES_256` GCM instances reporting no `authenticationTagSize` (and AES instances no `blockSize`) when an `AESDefinition` or `SymmetricEncryptionAlgorithm.AES` was the first symmetric type used in a process; encryption then failed with "Authenticated algorithms must provide their tag size"
* COSE: `ECCurve.toCoseCurve()` throws `UnsupportedCryptoException` for curves without a COSE identifier
* COSE: Add `CborRaw`, a read-only, byte-exact view of a single CBOR data item that retains all tags, for data of unknown structure
    * `CborRaw.deserialize()` validates the input strictly (definite lengths only, valid UTF-8, bounded nesting); `type`, `tags`, typed accessors, `items()`, `entries()` (order and duplicates preserved), `get()` and `unwrapEmbedded()` navigate it, and `decodeAs()` hands any part to a typed serializer
    * `CborRaw.ByteStringSerializer` (de)serializes CBOR embedded in a byte string; use it as the payload serializer of typed views such as `CoseSign1`/`CoseMac0`; raw messages also hold their unprotected headers as `CborRaw`
    * Preserve unsigned integers through `ULong.MAX_VALUE` in inline unprotected headers
* COSE payload decoding is deterministic (**breaking**):
    * Typed payloads are unwrapped only from a byte string tagged with 24, and are otherwise decoded as they are, instead of trying both. Payloads with trailing bytes are rejected
    * An empty byte string payload no longer decodes to `null`: `null` now means `nil` (a detached payload) only, a `ByteArray` payload is empty, and typed payloads fail to decode
* COSE: Reject integers outside the `Int` range in header labels, content types, algorithms, key types, key operations and curves, instead of silently wrapping values above `Int.MAX_VALUE` to negative numbers or misreading the following item; unknown algorithm identifiers throw a `SerializationException` instead of a `NoSuchElementException`
* COSE: Decoding a `COSE_Key` whose `-1` parameter is `null` and precedes `kty` no longer misreads the following entry
* COSE header parameters:
    * Add `x5t` (RFC 9360) as `CoseHeader.certificateHash`, with `CoseCertificateHash`, using the new `CoseAlgorithm.Hash` (with `Digest.toCoseAlgorithm()`)
    * Add `x5u` (RFC 9360) as `CoseHeader.certificateUrl`
    * Add `CWT Claims` (RFC 9597) as `CoseHeader.cwtClaims`
    * Change `CoseHeader.criticalHeaders` to a non-empty `List<CoseHeaderLabel>`, as defined in RFC 9052 (**breaking**)
    * Change `CoseHeader.contentType` to `CoseContentType`, a media type or a CoAP content format, as defined in RFC 9052 (**breaking**)
* `InstantLongSerializer`: Decode every NumericDate representation allowed by RFC 7519 and RFC 8392
    * JSON: any JSON number, including fractions and exponents (e.g. `1700000000.5`, `1.7e9`); previously only integers (and integer mantissas with exponents) were accepted
    * CBOR: half-, single- and double-precision floats in addition to integers
    * Fractional seconds are retained when decoding; encoding still produces whole seconds
    * Non-finite and out-of-range values are rejected with a `SerializationException`
    * The deprecated `at.asitplus.signum.indispensable.cosef.InstantLongSerializer` now delegates to `at.asitplus.signum.indispensable.io.InstantLongSerializer`
* `EphemeralKey` has been retired. Use `Signer.Ephemeral` instead.
* Remove `KmmResult` wrappers from key and algorithm conversions, JOSE and COSE codecs, and encryption and decryption. These APIs return values directly and throw on failure. Remove the corresponding `getOrThrow()` calls.
* Compile with Kotlin's return value checker (`-Xreturn-value-checker=full`) instead of relying on `KmmResult`: Signum's API is marked must-use, and functions whose result may be ignored, such as `SignatureVerifier.verify`, carry `@IgnorableReturnValue`. Enable `-Xreturn-value-checker=check` in your build to get warnings for ignored results
* Change `Base64Strict` and `Base64UrlStrict` to no longer be lenient during de-/encoding.
* Extend provider contracts for custom curves, ECDH and signature verification. Allow external symmetric and asymmetric encryption algorithm types with their own operations.
* Add ordered provider dispatch for PKIX `OtherName` values and retain unrecognized ASN.1 values as generic DER data
* Expose the iOS authentication timeout in the signing configuration
* Android Keystore: StrongBox `PREFERRED` keeps keys out of StrongBox (TEE, or software if `backing` allows) unless every StrongBox supports them (EC on P-256 or
  RSA 2048 with public exponent 65537, with SHA-256 or no digest). StrongBox may create other keys and then refuse to
  use them, as Titan M2 does for SHA-512 RSA signing. Use `REQUIRED` to put such keys into StrongBox anyway
* Rename public signing and verification types to remove redundant `Crypto` prefixes
* Reshape the core data types (**breaking**; deprecated typealiases remain where noted):
    * `CryptoPublicKey`, `CryptoPrivateKey` and `CryptoSignature` become the interfaces `PublicKey`, `PrivateKey` and `Signature`, with `EcdsaPublicKey`/`RsaPublicKey`, `EcdsaPrivateKey`/`RsaPrivateKey` and `EcdsaSignature`/`RsaSignature` in `at.asitplus.signum.indispensable.sign` (deprecated typealiases remain). Keys and signatures are no longer kotlinx-serializable
    * `SignatureAlgorithm.ECDSA`/`.RSA` become `EcdsaAlgorithm`/`RsaAlgorithm` in `at.asitplus.signum.indispensable.sign` (deprecated typealiases and `ECDSAwithSHA*`/`RSAwithSHA*` constants remain); `RSAPadding` (signatures) becomes `RsaAlgorithm.Padding`
    * Remove `X509SignatureAlgorithm`, `X509SignatureAlgorithmDescription` and `DataIntegrityAlgorithm`. Use `SignatureAlgorithm` directly, with `.asn1` and `SignatureAlgorithm.fromAsn1(…)`
    * `Digest`, `HMAC`, `HKDF` and `PBKDF2` are no longer enums; `Digest` is an interface with `WellKnownDigest` for the built-ins, and `MessageAuthenticationCode` and `KDF` are open interfaces. Constants such as `Digest.SHA256`, `HMAC.SHA256` and `HKDF.SHA256` still compile, but `values()`, `ordinal` and exhaustive `when` are gone
    * `ECCurve` is an interface (built-ins via `ECCurve.SECP_256_R_1` etc.), and `ECPoint` becomes `ShortWeierstrassCurve.Point`
    * `SymmetricEncryptionAlgorithm<A, I, K>` becomes `SymmetricEncryptionAlgorithm<A, I>`, and `SymmetricKey` and `SealedBox` take the algorithm type as their only type parameter; `KeyType` has been removed
    * Remove `CryptoException`; `UnsupportedCryptoException` now extends `UnsupportedOperationException` and `CryptoOperationFailed` extends `RuntimeException`
* Certificates and CSRs (**breaking**):
    * New module `indispensable-pkix` with typed certificate extensions, general names, X.500 attributes, trust anchors, trust stores and certificate validation interfaces. Call `Signum.installPkix()` to decode these into their typed classes; otherwise, they are retained as generic values
    * `X509Certificate` becomes `Certificate`, `Pkcs10CertificationRequest` becomes `CertificationRequest`, `Pkcs10CertificationRequestAttribute` becomes `CsrAttribute` and `X509CertificateExtension` becomes `CertificateExtension`
    * `TbsCertificate` takes a `BigInteger` serial number, a `SignatureAlgorithm`, `Name`s instead of lists of `RelativeDistinguishedName`s, `Instant` validity and a `PublicKey`; `TbsCertificationRequest` takes a `Name` and a `PublicKey`, and has a convenience constructor for requested extensions
    * Add `Name.commonNames` to read the common names of a distinguished name
    * Add `Certificate.findExtension<T>()` to look up a typed extension
    * `Certificate.toJcaCertificate()` returns the JCA certificate directly, and `toKmpCertificate()` is defined on `java.security.cert.Certificate`
    * Remove `SubjectAltNameImplicitTags`, `Asn1BitStringSerializer` and `ListSerializerTemplate`
* Signing and verification (**breaking**):
    * Signing and verification types (`Signer`, `SignatureVerifier`, `SignatureResult`, `SignatureInput`, `verifierFor`, `signerFor`, `makeVerifier`, signing of `TbsCertificate`s and `TbsCertificationRequest`s) move from Supreme to `at.asitplus.signum.indispensable.sign`; deprecated typealiases remain in Supreme for `Signer`, `SignatureResult`, `UserInitiatedCancellation` and `UnlockFailed`
    * Remove `SignatureResult.Error`: unexpected signing failures are thrown. `UserInitiatedCancellationReason` becomes `UserInitiatedCancellation`
    * `exportPrivateKey()` is only available on `Signer.WithExportableKey`
    * Remove `PlatformVerifier`, `KotlinVerifier`, their configuration and `Signer.makePlatformVerifier`; verifiers are selected through providers and configured with `VerifierConfiguration`, and `platformVerifierFor` is a deprecated alias of `verifierFor`
    * Digest, MAC, KDF and key-agreement operations move from Supreme to `at.asitplus.signum.indispensable.digest`, `.mac`, `.kdf` and `.agree`
    * `Signer.Ephemeral`, `Signer.WithExportableKey.exportPrivateKey`, `SignatureVerifier.verify`, `SignatureInput.convertTo`, `digest`, `mac`, `ECDH.Ephemeral` and the HPKE operations are now `suspend` (signing of `TbsCertificate`s and `TbsCertificationRequest`s, `deriveKey` and `keyAgreement` already were)
    * DSL types move to `at.asitplus.signum.dsl`, and the DSL accessors (`ec`, `rsa`, `hardware`, `purposes`, …) are extension properties that need to be imported from there
    * `Signum.installSupreme()` must be called before using any Supreme operation
    * `JKSProvider` is now also available on Android
* Add the `@SignumInternals` opt-in for declarations that are only public for technical reasons
* Remove `JsonWebKey.fromIosEncoded`, `CoseKey.fromIosEncoded` and the deprecated `at.asitplus.signum.indispensable.josef.io.InstantLongSerializer`
* Provider selection and algorithm extensibility:
    * Route typed SPKI conversion for non-built-in EC curves through registered public-key codecs
    * Select ECDH-capable provider results for ephemeral ECDH and private-key agreement. Fall back to the built-in NIST JCA mapping when registered providers decline.
    * Let each `AESDefinition` enumerate its own instances and aggregate presets at the root. Skip providers that fail non-fatally while contributing `entries`.
    * Compare ECDSA required curves by identity in equality, matching curve selection
    * Add `SignatureAlgorithm.equalsCryptographically` and `cryptographicHashCode`, which ignore format-specific metadata such as an ECDSA required curve. Certificates and CSRs compare and hash their signature algorithms this way, so values signed with a curve-bound signer equal their decoded X.509 form, and decoded `TbsCertificate`s can be signed and verified with curve-bound signers and verifiers
    * Try the next provider after a null result or a non-fatal failure. Collect failures in lookup order on exhaustion, identify requests by type, and render opaque values using type metadata only. `UnsupportedCryptoException` opts out of coroutine stack-trace recovery, so the collected failures stay attached when it crosses coroutine boundaries.
    * Stop digest and MAC lookup on a failure after the input iterator has been obtained.
    * Preserve unsupported PKCS#8 as byte-exact `PrivateKey.Unknown` values.
    * Roll back Android Key Store entries left by failed key creation.
    * Make `JavaKeyStoreOperationsProvider.createKeyPair` and `getJKSSigner` suspending (**breaking**). Add `suspend` to overrides. JKS publishes an alias after key creation and signer resolution succeed, and concurrent creates for the alias preserve the first successful entry.
    * Provider registration must not race with provider lookups
* Provider-backed `entries` (**breaking**):
    * Remove the `Enumerable` marker interface. `Enumeration<out T>` now means "currently known values" (built-ins plus registered providers' contributions, not exhaustive), returns `Set<T>`, and may be provider-backed
    * Add `SignatureAlgorithm.entries`, collected from the new defaulted `Asn1SignatureAlgorithmProvider.knownAlgorithms`. `EcdsaAlgorithm.entries` and `RsaAlgorithm.entries` are views of it
    * Add `ECCurveProvider`. `ECCurve.entries` is provider-backed and returns `Set<ECCurve>`; `ECCurve.withOid` and `ECCurve.valueOf` search it and return `ECCurve`
    * Remove `ECCurve.of(bits)`
    * Remove `ECCurve.jwkName`, `ECCurveSerializer` and `ECPointSerializer`; curves and points are no longer kotlinx-serializable. `indispensable-josef` serializes the JWK `crv` member itself
    * `BlockCipher.ModeOfOperation` no longer exposes enum-like API (`values()`, `valueOf()`, `ordinal`, `name`). Its `entries` are derived from `SymmetricEncryptionAlgorithm.entries`
* Dependency Updates:
    * Kotlin 2.4.21
    * Bouncy Castle 1.87
    * multibase 1.4.1
    * kotlinx.serialization 1.13.0
    * kotlinx.io 0.9.3
    * bignum 0.4.0
* COSE messages modeled after _Indispensable Josef_ (**breaking**), building on Srdjan Stjepanovic's contributions in PRs [#506](https://github.com/a-sit-plus/signum/pull/506) and [#507](https://github.com/a-sit-plus/signum/pull/507)
    * `CoseHeader` is an interface. Applications define one annotated model per header, covering both buckets; reusable `X5ChainSerializer` and `CriticalHeadersSerializer` handle special properties. `EmptyCoseHeader` is the header without parameters
    * Add `CoseHeaderWrapped<H>`, mirroring `JwsHeaderWrapped`: a header with the labels placed in the unprotected bucket (`unprotectedLabels`); `fromParts` decodes the union of received buckets
    * Add raw messages `CoseSign1.Raw`, `CoseMac0.Raw` and `CoseSign.Raw` (with `CoseSign.SignatureRaw`), which hold unprotected headers as `CborRaw`. `Raw(bytes)` (accepting an outer COSE tag) and `encodeToByteArray()` are byte-exact, including unprotected parameters no model declares; `getPayload()` decodes the payload
    * Add typed views `CoseSign1<H, P>`, `CoseMac0<H, P>` and `CoseSign<H, S, P>` with the sealed base `CoseTyped`, created with `Raw.typed()` or `CoseSign1<H, P>(bytes)` etc., and `CoseTypedSerializerTemplate` for their serializers. Typed views serialize through their raw message
    * Embedded inline in another serializable class, a COSE message's unprotected headers are rebuilt item by item, as kotlinx-serialization cannot access their bytes: CBOR tags inside them are lost and their encoding is normalized. Protected headers and payloads stay byte-exact
    * Add `CoseSigner` (`sign1`, `sign`) and `CoseMacCreator` (`mac0`), taking a header with `unprotectedLabels` or a `CoseHeaderWrapped`; `COSE_Sign` keeps ordered signatures, separate body and signature headers, and one serialized payload
    * Retain received protected/payload bytes for authentication and typed reserialization, including detached versus attached-empty payloads. Typed payload creation keeps the legacy tag-24 policy
    * Check both buckets over all labels, including undeclared ones: reject duplicate labels, bucket overlaps, non-protected or dangling `crit` references, `IV` with `Partial IV`, algorithm/curve/key-ID mismatches, and unprocessed critical parameters before signing
    * Add `CwtClaims` for application-owned CWT implementations; `CborWebToken` implements it
    * Remove the legacy signed/MAC factories, `CoseSigned`, `CoseMac`, `CoseBytes`, `CoseInput` and `CoseHeaderSerializer`. See the [migration guide](https://a-sit-plus.github.io/signum/migration/#cose-indispensable-cosef)

## 3.26.0 / 0.16.0
* Fix StrongBox `PREFERRED` actually preferring strongbox, which is now the default for HW-backed keys on Android
* Fix AndroidKeyStore not verifying security level
* Dependency Updates:
    * Kotlin 2.4.10
    * AGP 9.1.1
    * Gradle 9.6.1
    * ASP Gradle Conventions 20260722
    * Multibase 1.3.0
    * Bouncy Castle 1.85
    * kotlinx-datetime 0.8.0
    * Ktor 3.5.1
    * TestBalloon 1.0.1-K2.4.0
    * TestBalloon Addons 0.16.0

## 3.25.0 (Supreme unaffected)
 * Add `challenge` to `JsonWebToken`, used in [OAuth 2.0 Attestation-Based Client Authentication](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-10)

## 3.24.0 / Supreme 0.15.0
* HPKE support
* Defence-in-depth


## Supreme 0.14.0 (Indispensable Unaffected)
* iOS: enable sharing keychain keys between an app and its extensions ([#436](https://github.com/a-sit-plus/signum/issues/436))
    * New keys use a bundle-id-free keychain tag, so app and extensions resolve the same key
    * Existing (legacy, bundle-id-tagged) keys keep working via a backwards-compatible fallback lookup; recreate a key to share it across extensions
    * `deleteSigningKey(alias)` is unchanged and now removes both new- and legacy-tagged items

## 3.23.0 / (Supreme unaffected)
* Rework JWS support around explicit compact, flattened, and general representations
    * Add sealed `JWS` support with dedicated `JwsCompact`, `JwsFlattened`, `JwsGeneral`
    * Add conversions between compact, flattened, and general JWS representations
    * Represent protected and unprotected header fragments explicitly via `JwsHeader.Part`, merging them into a `JwsHeaderMonolith` only when the combined header is valid
    * Parse `JwsHeader.attestationJwt` and `JwsHeader.keyAttestation` as `JwsCompact` instead of raw strings
    * Deprecate `JwsSigned` in favor of `JwsCompact`
    * Typed payloads remain supported via `JwsTyped`
* Dependency Updates:
    * Bouncy Castle 1.84
    * kotlinx.serialization 1.11.0
* Matrix testing

## 3.22.0 / (Supreme unaffected)
* Update `KeyAttestationJwt` to [EUDI Wallet TS3](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/main/docs/technical-specifications/ts3-wallet-unit-attestation.md) from 2026-03-15

## 3.21.0 / Supreme 0.13.0
* Drop Apple X64 targets
* Move `InstantLongSerializer` from indispensable-josef/indispensable-cosef to indispensable
* More lenient boolean decoding
* Preserve cursed CSR and PKCS1 encodings

## 3.20.1 / Supreme 0.12.1
* Kotlinx serialization 1.11.0 [fixing CBOR number decoding](https://github.com/Kotlin/kotlinx.serialization/pull/3167)

## 3.20.0 / Supreme 0.12.0
* Fix ASN.1 SET ordering and Tag comparator
* Add AES.ECB_NOPADDING
* Fatal crash if decline FaceID permission and cancel Passcode input
* Fix ASN.1 REAL parsing causing a crash on WASM
* fix build setup on non-macOS hosts
* Dependency Updates:
    * Kotlin 2.3.20
    * Kotlinx serialization 1.10.0
    * Kotlinx IO 0.9.0

## 3.19.3 / Supreme 0.11.3
* Support CURSED X.509 Certificate extensions that encode critical=false instead of omitting it

## 3.19.2 / Supreme 0.11.2
* Introduce CURSED RSA X.509 signature algorithm profiles to support CURSED certificates produced by some devices in the field produced by OEMs with impressive market shares
    * **THIS IS A BINARY-BREAKING CHANGE.**
    * This is also a source-breaking change for some rare code paths
    * Signum now s every RSA PKCS1 X.509 Signature algorithm twice
        * Once with correct encoding (a single ASN.1 NULL)
        * Once with cursed encoding (no content)
        * Both share the same OID
        * Both do the same
        * There is only one canonical encoding
        * There is only one correct encoding
        * But reality is ugly and not everyone observes specs the world has agreed upon, so here we are
* Gradle 9.2.0
* Kotlin 2.3.0
* Dokka 2.10.0
* Return value checker set to `full`
* Dependency Updates:
    * AGP 8.12.3
    * Ktor 3.3.3
    * Bouncy Castle 1.83 (no more forcing exact version)
    * TestBalloon 0.8.2-K2.3.0
    * TestBalloon Addons 0.7.1

### 3.19.1 / Supreme 0.11.1
* Bouncy Castle 1.83

### 3.19.0 / Supreme 0.11.0
* Fix a glaring JWS bug that caused an error whenever trying to get the digest of a JWS signature algorithm
* Add `Enumerable` and `Enumeration` interfaces to support the pattern in sealed types where the companion object provides `entries` containing all possible instances
    * Classes and interfaces refactored to use `Set` as `entries` to follow  the standardized pattern:
        * `Asn1Element.Tag`
        * `CoseAlgorithm` and its nested implementations
        * `JsonWebAlgorithm`
        * `JwsAlgorithm` and its nested implementations
        * `DataIntegrityAlgorithm`
        * `MessageAuthenticationCode`
        * `SignatureAlgorithm`
        * `RSAPadding`
        * `SymmetricEncryptionAlgorithm` and its nested implementations
* Fix project setup on non-macOS build hosts
* COSE: Add identifiers `-9`, `-51`, `-53` for fully-specified algorithms for ECDSA, see [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html#name-elliptic-curve-digital-sign)
* Fix Android project setup
* Limit Keystore operations with `limitedParallelism` from `kotlinx.coroutines`

### 3.18.2 / Supreme 0.10.2
* Fixes
    * Fix memory management on iOS
* Dependency Updates:
    * Kotlin 2.2.21
    * Kotlinx.io 0.8.0
    * crypto-rand 0.6.0
* Build Setup:
    * Remove Swift-Klib and massively cleanup Swift Interop


### 3.18.1 / Supreme 0.10.1
Fix Android target pulling in JDK-21-specifics ([KT-71375](https://youtrack.jetbrains.com/issue/KT-71375/Prevent-Kotlins-removeFirst-and-removeLast-from-causing-crashes-on-Android-14-and-below-after-upgrading-to-Android-API-Level-35))

### 3.18.0 / Supreme 0.10.0
* **Fixes:**
    * Fix memleak on iOS targets
    * Add stricter length checks to be more resilient towards adversarial inputs
    * Fix RSA signing on Android
    * Correct serialization logic for symmetric `CoseKey` in `CoseKeySerializer`
    * Fix `prettyPrint` for structures
* `Asn1String` revamp
    * Deprecated `Asn1Primitive.asAsn1String()`, moved decoding logic into `Asn1String.doDecode()`
    * Added specific decodeTo functions in `Asn1Primitive` for every string type that follow usual pattern for decoding primitive, when dealing with implicit tags caller should call function for decoding specific string type. If we do something like 'Asn1String.decodeFromTlv()` we expect explicit tag.
    * Added `Asn1String.rawValue` property for storing raw ByteArray of the string, used in checks for several charsets and good for reencoding Asn1String, it will be encoded as it was before decoding
* Add COSE_Mac0 support with `CoseMac` class
* Introduce `ProtectedCoseHeaderSerializer` for serialization/deserialization protected header
* Replace raw-byte protected header and its ByteArray extension serialization with `CoseHeader` using the new serializer
* Allow overriding randomness source for symmetric key generation
    * requires HazMat opt in
    * provides only secure random (insecure/test/faux RNGs need to be implemented by consumers)
* Extend properties in `JweHeader`
* Strictly enforce RFC3394 key wrapping on Android
* Build Setup:
    * Kotlin 2.2.20
    * TestBalloon-powered tests
    * New KMP-AGP Plugin
    * Raise Android minSDK to 26 (Android 8.0 Oreo)
    * Make it possible to disable all apple targets by setting Gradle property `disableAppleTargets=true` (either through `gradle.properties`/`local.properties` or as env variable)
    * Auto-setup unsupported JVM toolchains

### 3.17.0 (Supreme 0.9.0)
* **KDF Support**
    * PBKDF2
    * HKDF
    * scrypt
* X.509 Revamp
    * Introduce `X509SignatureAlgorithmDescription`, which is the OID + params pair that identifies a `X509SignatureAlgorithm`
        * Instances of `X509SignatureAlgorithm` represent algorithms that are known to Signum
        * Test `.isSupported()` or `.requireSupported()` (with contract smart-cast support)
    * `X509Certificate` and `Pkcs10CertificationRequest` now use `X509SignatureAlgorithmDescription` to represent a non-validated signature algorithm
    * Refactor `X509Certificate` and `TbsCertificate` to store the raw signature as `Asn1Primitive` and the raw public key as `Asn1Sequence` enabling support for certificates with unsupported signature algorithms
        * Use the new KmmResult-returning `decodedSignature` and `decodedPublicKey` members to replace `publicKey` and `signature`, respectively.
        * The old `publicKey` and `signature` are being deprecated.
    * Refactor `Pkcs10CertificationRequest` to store the raw signature as `Asn1Primitive` enabling unsupported signature algorithms
        * Use the new KmmResult-returning `decodedSignature` and `decodedPublicKey`, respectively.
* **RSA encryption** using in-memory keys (no hardware-backed key management yet)
* Add structured iterator-based decoding of `Asn1Structure`. `Asn1Structure` now implements `Iterable<Asn1Element>`:
    * Deprecate child accessors in `Asn1Structure` with deprecation level ERROR:
        * `nextChild()`
        * `nextChildOrNull()`
        * `hasMoreChildren()`
        * `peek()`
    * Add inner `Iterator` for child accesses
        * Add `Iterator.reversed()` method for getting a new iterator from an existing one, but with reversed direction, **keeping the current index**
        * Add `Asn1Structure.reverseIterator()` to get a reversed iterator right away, to iterate over all child elements in reverse.
    * Add `decodeAs()` for decoding ASN.1 structures via iterator-based lambda, moved trailing data check from `decodeFromTlv()` to `decodeAs()`
    * Refactor `doDecode()` implementations in `Asn1Structure` subclasses to use the new `decodeAs()` iterator-based API instead of deprecated child access methods.
* Add `SpecializedSymmetricEncryptionAlgorithm`
    * This allows `randomKey()` etc to operate on COSE/JWE algorithms
* Move constants of `KnownOIDs` into a discrete module `indispensable-oids` as extensions on the `KnownOIDs` object
    * **→ update your imports!**
* ASN.1 polishing:
    * rename `Asn1Element.length` property to `Asn1Element.contentLength` (and add a delegate with the old name and deprecation annotation to the new property)
    * Add missing `Asn1.Real` shorthand to the ASN.1 builder
    * Add `Asn1Null` constant
    * Add human-readable ASN.1 element `prettyPrint()` method
    * Make `Asn1OctetString` interface sealed
* Strippable `KnownOIDs`
    * Move `KnownOIDs` into a discrete module `indispensable-oids`
* OID descriptions:
    * `KnownOIDs` now implements `MutableMap<ObjectIdentifier, String>` to store and look up descriptions of Object Identifiers
    * OIDs can hence be described using `KnownOIDs[theExpressionistsOid] = "Edvard Munch"`
    * OID descriptions are exposed in accordance with the map interface: `KnownOIDs[theExpressionistsOid]` will yield `"Edvard Munch"` if this description was added prior.
    * All OIDs present in `KnownOIDs` shipped with the `indispensable-oids` module come with a description. To actually add them to all known descriptions, call `KnownOIDs.describeAll()` once.
* Deprecate `serialize()` and `deserialize()` methods in COSE+ JOSE data classes
* Clean up some function signatures:
    * `SymmetricKey.toJsonWebKey` now returns `KmmResult`
    * `SymmetricEncryptionAlgorithm.toJweKwAlgorithm` now returns `KmmResult`
    * `SymmetricEncryptionAlgorithm.toJweEncryptionAlgorithm` removed
* In `JwsHeaderMonolith` add property `vcTypeMetadata` with key `vctm`, see [SD-JWT VC](https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-10.html#name-sd-jwt-vc-type-metadata)
* Dependency Updates:
    * Kotlin 2.2.0
    * AGP 8.10.0
    * `kotlincrypto:secure-random:0.3.2` -> `kotlincrypto.random:crypto-rand:0.5.0`
        * This fixes key generation in WASM/JS
    * kotlinx.io 0.7.0
    * Update to kotlinx.datetime 0.7.1.
        * This moves Instant and Clock to stdlib
        * (but introduces typealiases for easier migration)
        * Also forces serialization 1.9.0
    * Update to latest conventions plugin:
        * Bouncy Castle 1.81!!
        * Serialization 1.9.0
        * Coroutines 1.10.2
        * Ktor 3.2.2
        * Kotest 6.0.0.M5

### 3.16.3 / 0.8.3 indispensable-only Hotfix
* Fix erroneous Base64URL encoding in JOSE data classes
    * `toString()` of `X509Certificate` and `TbsCertificate` have also been adapted to use Base64 Strict
* Add missing serializers in addition to Base64Url encoding:
    * `X509CertificateBase64Serializer`
    * `CertificateChainBase64Serializer`
* More targets:
    * watchosSimulatorArm64
    * watchosX64
    * watchosArm32
    * watchosArm64
    * androidNativeX64
    * androidNativeX86
    * androidNativeArm32
    * androidNativeArm64
* Drop OKIO dependency from `indispensable-josef` which was only ever used for to compute a SHA-256 thumbprint and replace it by a pure kotlin SHA-256 implementation


### 3.16.2 / 0.8.3 Supreme-Only Hotfix
* Set minimum iOS version to 15
* Fix Swift compat linker errors

### 3.16.2
* Lower Android `minSDK` to 21 (5.0 Lollipop) for all modules Except _Supreme_
* Update AGP to 8.6.1
* Dependency Updates:
    * KmmResult 1.9.2 (for Android SDK 21 compat)

### 3.16.1 (Supreme 0.8.1) Hotfix
* Generalized, proper COSE to MAC mapping, preventing unexpected behaviour for `HS265_24`

### 3.16.0 (Supreme 0.8.0) Symmetric Encryption and Major Cleanups
* **Note: All debug-only kotlinx.serialization for cryptographic datatypes like certificates, public keys, etc. was removed!**
    * We support robust ASN.1 encoding and mapping from/to JOSE and COSE datatypes and our ASN.1 structures support pretty printing.
    * -> There is no need for this misleading serialization support for debugging anymore.
    * `@Serializable` suggests deserialization from JSON, CBOR, etc. works, which was never universally true.
    * Getting native ASN.1 serialization for kotlinx-serialization is now a no-brainer given we support every primitive required.
    * **Serializers like `X509CertificateBase64UrlSerializer` are here to stay because those are universally useful!**
    * `ObjectIdSerializer` was renamed to `ObjectIdentifierStringSerializer`
* HMAC Support
    * **This finally cleans up the `RSAorHMAC` mess, which is a breaking change**
    * Introduce umbrella `DataIntegrityAlgorithms`, which is the parent of `SignatureAlgorithm` and `MessageAuthenticationCode`
    * `JwsAlgorithm` and `CoseAlgorithm` are now abstract, having subclasses.
    * `JwsAlgorithm`s and `CoseAlgorithm`s are now available under `.Signature` and `.MAC` respectively. There are no toplevel constants of predefined algorithms anymore!
* Symmetric Encryption
    * Supported Algorithms
        * AES
            * GCM
            * CBC-HMAC
            * CBC
            * ECB
            * KW
        * ChaCha-Poly1305
    * Add algorithm mappings to indispensable-josef **This is a binary-incompatible change**
        * `ivLength` and `encryptionKeyLength` now return `BitLength` instead of `Int`
        * `text` is now properly called `identifier`
* Move `HazardousMaterials` annotation from `supreme` to `indispensable` **This is a breaking change**
* Move `SecretExposure` annotation from `supreme` to `indispensable` **This is a breaking change**
* Expose `SecureRandom` as API dependency in `indispensable`

* Rename `CoseAlgorithm.value` -> `CoseAlgorithm.coseValue`
* Fix COSE key parsing for unordered properties
* Remove code elements deprecated in 3.15.0, related to OID4VCI and HAIP

### 3.15.2

* Parse not-implemented EC curves as `null`, e.g. in Json Web Keys

### 3.15.1 (Supreme 0.7.2)

* Fix decoding `did:key:` key identifiers containing a `#`
* Fix missing android artefact publishing for Supreme (thanks to @ephemient)
* Kotlin 2.1.20

### 3.15.0 (Supreme 0.7.1)
* **Note: We are deprecating and will soon be removing the debug-only serialization for cryptographic datatypes like certificates, public keys, etc.**
    * We support robust ASN.1 encoding and mapping from/to JOSE and COSE datatypes and our ASN.1 structures support pretty printing.
    * -> There is no need for this misleading serialization support for debugging anymore
    * `@Serializable` suggests deserialization from JSON, CBOR, etc. works, which was never universally true
    * Getting native ASN.1 serialization for kotlinx-serialization is now a no-brainer given we support every primitive required.
    * This note will be prepended to the changelog entries until the `@Serialization` annotations have been removed.
        * This will happen by Indispensable 4.0.0 / Supreme 1.0.0, if not before then.
* Introduce support for ASN.1 REAL
* Add built-in ASN.1 ENUMERATED support
* Rename `ObjectIdentifier.parse` -> `ObjectIdentifier.decodeFromAsn1ContentBytes` in accordance with other similar functions
* Update data classes for Wallet Attestation from [OpenID4VC HAIP](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html) and [OpenID4VCI](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html):
    * Deprecate `authenticationLevel` (`aal`) in `JsonWebToken`, removed from standards
    * Deprecate `key_type`, `user_authentication` in `ConfirmationClaim`, removed from standards
    * Deprecate types `WalletAttestationUserAuthentication`, `WalletAttestationKeyType`, removed from standards
    * Add `wallet_name`, `wallet_link`, `status` to `JsonWebToken`, used in Key Attestation JWT
    * Add `KeyAttestationJwt` from OpenID4VCI
* Add dedicated Android targets (SDK 30 / JDK 1.8) to all modules
* Fix internal deprecations
* Raise deprecation level to ERROR for deprecated functions:
    * `Asn1Element.Companion.parseAll`
    * `Asn1Element.Companion.parse`
    * `Asn1Element.Companion.decodeFromDerHexString`
    * `Asn1Element.asPrimitiveOctetString`
    * `PublicKey.fromJcaPublicKey`
    * `PublicKey.RSA.fromJcaPublicKey`
    * `PublicKey.EC.fromJcaPublicKey`
    * `Signature.invoke`
    * `PublicKey.RSA(n: ByteArray, e: ByteArray)`
    * `PublicKey.EC(curve: ECCurve, x: ByteArray, usePositiveY: Boolean)`
    * `PublicKey.EC(curve: ECCurve, x: ByteArray, y: ByteArray)`
    * `ECCurve.keyLengthBits`
    * `ECCurve.coordinateLengthBytes`
    * `ECCurve.signatureLengthBytes`

### 3.14.0 (Supreme 0.7.0)

* Certificate Improvements:
    * Parse X.509 certificates in V1 too
    * Change UniqueIDs from BitSet to `Asn1BitString`, enabling correct encoding of borked bit strings
* Change variance of generic on `Asn1Encodable` and `Asn1Decodable`
* **Key Agreement Support**
    * ECDH

### 3.13.0 (Supreme 0.6.4)

* Fix COSE key serialization
* Refactor `Asn1Integer` to use `UByteArray` internally instead of a list
* Fix ASN.1 decoding flaw for a very specific length encoding
* Performance optimization: Instantiate fewer `KmmResult`s
* Move `PemEncodable`/`PemDecodable` from _indispensable_ to _indispensable-asn1_ module.
* More comprehensive PEM encoding/decoding support:
    * `PublicKey`
        * Note that PKCS1 encoding of RSA keys is not supported as it is discouraged (decoding is supported)
        * ANSI encoding and decoding is also unsupported, because decoding requires context and encoding this way is incomplete
    * `X509Certificate`
    * CSR (`Pkcs10CertificationRequest`)
* Change `CoseHeader.certificateChain` (CBOR element 33 `x5chain`) from a single byte array to a list of byte arrays, acc. to specification
* Remove `CoseHeader.coseKey`, which has been an unofficial addition from OID4VCI, but has been removed since

### 3.12.1 (Supreme 0.6.3)

* Add COSE object creation with detached payload, i.e. setting a `null` payload in `CoseSigned`, and clients are responsible to transport the payload separately

### 3.12.0 (Supreme 0.6.2)

* Fix COSE signature verification (this is breaking change in `indispensable-cosef`):
    * Introduce class `CoseSignedBytes` which holds the bytes as transmitted on the wire
    * Add property `wireFormat` to `CoseSigned` to hold those bytes
    * Create new `CoseSigned` objects by calling `CoseSigned.create()` instead of using a constructor
    * Prepare COSE signature input by calling `CoseSigned.prepare()`
    * In `CoseSigned`, member `protectedHeader` is now a `CoseHeader`, not a `ByteStringWrapper<CoseHeader>`
    * In `CoseSigned`, member `rawSignature` (`ByteArray`) is now `signature` (`Signature.RawByteEncodable`)

### 3.11.1 (Supreme 0.6.1)

* Fix `CoseSigned` JSON serialization

### 3.11.0 (Supreme 0.6.0)

* Kotlin 2.1.0
* Bouncy Castle 1.79!! for JVM targets
* Implement members in `JsonWebToken` and `ConfirmationClaim` for OpenID4VC High Assurance Interoperability Profile with SD-JWT VC
* Add utility methods to `Asn1Integer`
    * Additional constructor methods: `fromByteArray`, `fromUnsignedByteArray`
    * Additional instance methods: `isZero`, `magnitude`, `bitLength`
    * Additional conversion methods for Java BigInteger and iospin BigInteger
* Refactor `PublicKey.Rsa` to use `Asn1Integer`
    * Fixes JWS/COSE encoding for non-standard exponents (with MSBit 1)
* Add type parameter to `CoseSigned` for its payload (tagging with tag 24 when necessary)
    * Changes primary constructor visibility to `internal` to check for `ByteStringWrapper` as payload type, which shall be rejected
    * Fix serialization with Json
* Do not use DID key identifiers as keyId for `CoseKey`
* Fix BitSet iterator
* Add cose header `typ`
* Allow `assertTag` override also for `Asn1Integer` (was missing before)
* Sanitized `Asn1OctetString` inheritors' equality behavior
    * Two `Asn1OctetString`s are always equal if their contents are equal
* Make `Asn1Integer` an `Asn1Encodable<String>`
* **PEM Encoding**
    * Introduce `PemEncodable` interface, derived from `Asn1Encodable`
    * Introduce `PemDecodable` interface, derived from `Asn1Decodable`
* Add **Private Key**
    * Add **Private Key Representation** to `indispensable`
    * Parsing of PEM and DER-encoded private keys in  `indispensable`
    * Introduce `SignatureAlgorithm.signerFor(privateKey)` in `supreme` to create signers backed by (previously parsed, or manually constructed) private keys
    * Export of private keys from ephemeral signers (and only ephemeral signers) in combination with a new `@SecretExposure` annotation in `supreme`
* Add helpers for smoother iOS interop:
    * `ECCurve.iosEncodedPublicKeyLength`
    * `ECCurve.iosEncodedPrivateKeyLength`
    * `ECCurve.Companion.fromIosEncodedPublicKeyLength`
    * `ECCurve.Companion.fromIosEncodedPrivateKeyLength`
* Renames (old names are kept with a deprecation warning):
    * `getJcaPublicKey()` -> `toJcaPublicKey()`
* Support RSA8192

### 3.10.0 (Supreme 0.5.0) More ~~cowbell~~ targets!
A new artifact, minor breaking changes and a lot more targets ahead!

The public API remains _almost_ unchanged. Breaking API changes are:

* Some parsing methods migrating from a `ByteIterator` to kotlinx-io `Source`
* Move `ensureSize` from package `asn1` to `misc`
* Change CSR to take an actual `Signature` instead of a ByteArray
* Remove Legacy iOS Attestation
* Add type parameter to `JwsSigned` for its payload
* Add type parameter to `JweDecrypted` for its payload
* `JwsSigned.prepareSignatureInput` now returns a raw ByteArray
* Move `BitSet` from `io` to `asn1` package

The internals have changed substantially, however, and some fixes lead to behavioural changes.
Therefore, be sure to match Signum versions if multiple libraries pull it in as transitive dependency.
Better safe than sorry!  
The full list of changes is:

* Discrete ASN.1 module `indispensable-asn1` supporting the following platforms:
    * JVM
    * Android
    * iOS
    * watchOS
    * tvOS
    * JS
    * wasm/JS
    * Linux X64
    * Linux AARCH64
    * MinGw X64
* More targets for `indispensable`,  `indispensable-josef`, `indispensable-cosef`
    * JVM
    * Android
    * iOS
    * watchOS
    * tvOS
    * JS
    * wasm/JS
    * Linux X64
    * Linux AARCH64
    * MinGw X64
* KmmResult 1.9.0
* Multibase 1.2.1
* Introduce generic tag assertion to `Asn1Element`
* Change CSR to take an actual `Signature` instead of a ByteArray
* Introduce shorthand to create CSR from TbsCSR
* Introduce shorthand to create certificate from TbsCertificate
* Remove requirement from CSR to have certificate extensions
* Fix CoseSigned equals
* Base OIDs on unsigned varint instead of UInt
* Directly support UUID-based OID creation
* Implement hash-to-curve and hash-to-scalar as per RFC9380
* Rename `decodeFromDerHexString` to `parseFromDerHexString`
* Move `ensureSize` from package `asn1` to `misc`
* Move `BitSet` from `io` to `asn1` package
* Use kotlinx-io as primary source for parsing
    * Base number encoding/decoding on kotlinx-io
        * Remove parsing from iterator
    * Base ASN.1 encoding and decoding on kotlinx-io
        * Remove single element decoding from Iterator
* Introduce `prepareDigestInput()` to `IosHomebrewAttestation`
* Remove Legacy iOS Attestation
* Add type parameter to `JwsSigned` for its payload
* Add type parameter to `JweDecrypted` for its payload
* `JwsSigned.prepareSignatureInput` now returns a raw ByteArray
* Tests that do not depend on BouncyCastle/JCA are now performed for all targets
* Remove Napier dependency

### 3.9.0 (Supreme 0.4.0)

* Move `Attestation` from Supreme to Indispensable
* Rename `parse()` to `deserialize()` in `JwsSigned` and `JweEncrypted` to align with COSE
* Rename `PublicKey.Rsa` -> `PublicKey.RSA` for consistency reasons
* Add HMAC JCA names, properties used in JSON Web Encryption

### 3.8.2 (Supreme 0.3.2)
* Less destructive Hotfix for [KT-71650](https://youtrack.jetbrains.com/issue/KT-71650/Invalid-Objective-C-Header-in-XCFramework)
* Re-enables export of `Asn1Element.Tag` class to ObjC.

### 3.8.1 (Supreme 0.3.1)
* Hotfix for [KT-71650](https://youtrack.jetbrains.com/issue/KT-71650/Invalid-Objective-C-Header-in-XCFramework)
* Disables export of `Asn1Element.Tag` class to ObjC. Signum remains usable for KMP projects,
  the Tag class just cannot be directly accessed from Swift and ObjC any more.

### 3.8.0 (Supreme 0.3.0) Breaking Changes Ahead!
* Completely revamped ASN.1 Tag Handling
    * Properly handle multi-byte tags
    * Introduce a new data structure `TLV.Tag` with an accompanying `TagClass` enum and a `constructed` flag to accurately represent arbitrary tags up to `ULong.MAX_VALUE`
    * Make all `tag` parameters `ULong` to reflect support for multi-byte tags
    * Remove `DERTags`
    * Revamp implicit tagging (there is still work to be done, but at least it supports CONSTRUCTED ASN.1 elements)
* Refactor `Int.Companion.decodeFromDer` -> `Int.Companion.decodeFromDerValue()`
* Refactor `Long.Companion.decodeFromDer` -> `Long.Companion.decodeFromDerValue()`
* Introduce `ULong.Companion.decodeFromDer` which can handle overlong inputs, as long as they start with a valid ULong encoding
* Changed return type of `Verifier::verify` from `KmmResult<Unit>` to `KmmResult<Success>`. Usage is unchanged.
* Add `ConfirmationClaim` to represent [Proof-of-Possesion Key Semantics for JWTs](https://datatracker.ietf.org/doc/html/rfc7800)
* Add claims to `JsonWebToken` to implement [Demonstrating Proof of Possession](https://datatracker.ietf.org/doc/html/rfc9449)
* Replace `JsonWebToken.confirmationKey` by `JsonWebToken.confirmationClaim`, the implementation was wrong
* Introduce `ULong.toAsn1VarInt()` to encode ULongs into ASN.1 unsigned VarInts (**not to be confused with
  multi^2_base's`UVarInt`!**)
* Introduce `decodeAsn1VarULong()` and `decodeAsn1VarUInt()` which can handle overlong inputs, as long as they start with a valid unsigned number encoding.
    * Comes in three ULong flavours:
        * `Iterator<Byte>.decodeAsn1VarULong()`
        * `Iterable<Byte>.decodeAsn1VarULong()`
        * `ByteArray.decodeAsn1VarULong()`
    * and three UInt flavours:
        * `Iterator<Byte>.decodeAsn1VarUInt()`
        * `Iterable<Byte>.decodeAsn1VarUInt()`
        * `ByteArray.decodeAsn1VarUInt()`
* Revamp implicit tagging
* Revamp `Asn1Element.parse()`, introducing new variants. This yields:
    * `Asn1Element.parse()` with the same semantics as before
    * `Asn1Element.parse()` alternative introduced, which takes a `ByteIterator` instead of a `ByteArray`
    * `Asn1Element.parseAll()` introduced, which consumes all bytes and returns a list of all ASN.1 elements (if parsing works)
        * Variant 1 takes a `ByteIterator`
        * Variant 2 takes a `ByteArray`
    * `Asn1Element.parseFirst()` introduced, which tries to only parse a single ASN.1 element from the input and leaves the rest untouched.
        * Variant 1 takes a `ByteIterator` and returns the element; the `ByteIterator` is advanced accordingly
        * Variant 2 takes a `ByteArray` and returns a `Pair` of `(element, remainingBytes)`
* More consistent low-level encoding and decoding function names:
    * `encodeToAsn1Primitive` to produce an `Asn1Primitive` that can directly be DER-encoded
    * `encodeToAsn1ContentBytes` to produce the content bytes of a TLV primitive (the _V_ in TLV)
    * `decodeToXXX` to be invoked on an `Asn1Primitive` to decode a DER-encoded primitive into the target type
    * `decodeFromAsn1ContentBytes` to be invoked on the companion of the target type to decode the content bytes of a TLV primitive (the _V_ in TLV)
* Update conventions -> Coroutines 1.9.0
* replace `runCatching` with `catching` to be extra-safe

### 3.7.0 (Supreme 0.2.0)
* Remove Swift verifier logic to obtain a general speed-up
* Implement supreme signing capabilities
* Introduce Attestation Data Structure
* Dependency Updates:
    * Kotlin 2.0.20
    * kotlinx.serialization 1.7.2 stable (bye, bye unofficial snapshot dependency!)
    * kotlinx-datetime 0.6.1

### 3.6.1
* Externalise `UVarInt` to  multibase

### 3.6.0
* Rebranding to Signum
    * maven coordinates: `at.asitplus.signum:$module`
    * modules
        * datatypes -> indispensable
        * datatypes-jws -> indispensable-josef
        * datatypes-cose -> indispensable-cosef
        * provider -> supreme
    * package renames
    * `crypto` -> `signum`
    * `datatypes` -> `indispensable`
    * `jws` -> `josef`
    * `cose` -> `cosef`
    * `provider` -> `supreme`

### 3.5.1

** Fixes **

* Publish provider pre-release to maven central

** Changes **

* Depend on newer conventions, which don't pull serialization snapshots in:
    * `datatypes`, `datatypes-jws`, and `provider` depend on stable serialization **WITHOUT COSE SUPPORT**
    * `datatypes-cose` pulls in latest 1.8.0 serialization SNAPSHOT from upstream
* `ByteStringWrapper` is not part of upstream snapshot cose serialization anymore,
  but implemented as part of `datatypes-cose` in package `at.asitplus.crypto.datatypes.cose.io`


### 3.5.0

**Fixes**

* Fix calculation of JWK thumbprints according to [RFC7638](https://www.rfc-editor.org/rfc/rfc7638.html)

**Changes**

* Add `provider` module that actually implements cryptography! (Currently in preview, signature verification only)
* Add `COSE_Key` header to `CoseHeader`, defined in OpenID for Verifiable Credential Issuance draft 13
* Fix serialization of COSE signature structures
* Refactor `JsonWebKey`:
    * Remove `identifier`, please use `keyId` or `jwkThumbprint` directly
    * Add `equalsCryptographically()` to compare two keys by their cryptographic properties only
* Externalise multibase implementation

### 3.2.2
* KmmResult 1.7.0
* Bignum 0.3.10 stable
* okio 3.9.0

### 3.2.1

**Fixes**
* Correct serialization of COSE signature structures

### 3.2.0

* Kotlin 2.0
* Gradle 8.8
* Bouncy Castle 1.78.1
* Kotest 5.9.1
* Coroutines 1.8.1
* Serialization 1.7.1-SNAPSHOT
* KmmResult 1.6.2

**Fixes**

* Move `curve` from `CryptoAlgorithm` to `JwsAlgorithm`
* Don't assume curve information for the X.509 signature when, in fact, none exists
    * `Signature`s in X.509 are now indefinite length

**Changes**

* Always DID-encode keys in compressed form (but keep decoding support)
* Rename `CryptoAlgorithm` to `X509SignatureAlgorithm` to better describe what it is
    * Rename `toCryptoAlgorithm` to `toX509SignatureAlgorithm` accordingly
* Rework Signature to two-dimensional interface:
    * Signature <- {EC <- {IndefiniteLength, DefiniteLength}, RsaOrHmac}
    * Signature <- {RawByteEncodable <- {EC.DefiniteLength, RsaOrHmac}, NotRawByteEncodable <- EC.IndefiniteLength}

### 3.1.0

**Fixes**

* Standardize class names: `Ec` -> `EcdsaVerifier` everywhere
* Fix an edge case where very small `r`/`s` in `Signature.EC` would be corrupted
* Remove bogus ASN.1 encoding from JWS Algorithms
    * `Signature.EC` now requires specification of a curve or size when reading raw bytes

**Features**

* Support ASN.1 encoding/decoding for `BigInteger`
* Expose `generator`, `order` and `cofactor` of `ECCurve`
* Extend list of values in `JweAlgorithm` and `JweEncryption`
* Extend properties in `JweHeader`
* Extend properties in `JwsHeaderMonolith`
* **BREAKING CHANGE:** Completely revamp the ASN.1 builder DSL
    * explicitly require `+` to add some ASN.1 element to a builder
    * Make convenience functions like `Bool(<boolean value>)`work stand-alone
* Introduce common interface `JsonWebAlgorithm` for Jw{s,e}Algorithm
* JsonWebKey Changes:
    * do not generate kid when there is none and allow removing it
    * reference `JsonWebAlgorithm` instead of `JwsAlgorithm`
    * add `.didEncoded`, which may return null, if encoding fails
* add `.curve` to EC CryptoAlgorithms
* Change JweAlgorithm to sealed class to support unknown algorithms
* Add generic `ECPoint` class
* Implement elliptic-curve arithmetic


### 3.0.0

**Fixes**

* Restructure and fix `RelativeDistinguishedName`. **THIS IS A BREAKING CHANGE**
* Fix `Asn1Time` not truncating to seconds
* Fix parsing of Signature when decoding Certificates
* Remove bogus `serialize()` function from `Signature`  **THIS IS A BREAKING CHANGE**


**Features**

* Wrap exceptions during deserialization in `KmmResult`, i.e. changing all `deserialize()` methods in companion objects  **THIS IS A BREAKING CHANGE**
* Move class `JweDecrypted` from package `at.asitplus.wallet.lib.jws` to `at.asitplus.crypto.datatypes.jws`  **THIS IS A BREAKING CHANGE**
* Support more JWE algorithms, e.g. AES
* Add `header` to constructor parameters of `JweEncrypted`
* Extend properties of `JsonWebKey`
* Introduce `CertificateChain` typealias with `.leaf` and `.root` convenience properties
* Use `CertificateChain` inside `JwsHeaderMonolith` instead of `Array<ByteArray>'
* Use `CertificateChain` inside `JsonWebKey` instead of `Array<ByteArray>'

* SubjectAltNames and IssuerAltNames:
    * Perform some structural validations on SAN and IAN
    * Expose `TbsCertificate.issuerAltNames` and `TbsCertificte.subjectAltnames`, which contain (somewhat) parsed
      `AlternativeNames` structures for easy access to `dnsName`. `iPAddress`, etc.


## 2.0

### 2.6.0
* Pull in `JsonWebKeySet` from `vclib`
* Implement JWK Set Url (`jku`) in JWS headers
* Implement Attestation JWT (`jwt`) in JWS headers
* Implement Confirmation keys (`cnf`) in JWT
* Implement `CborWebToken` (RFC 8392)
* Boolean ASN.1 decoding helper function
* Certificate to/from JCA certificate conversion functions

### 2.5.0
* Parse more certificates from `x5c` in JWS headers
* Kotlin 1.9.23 thanks to updated conventions
* Generate `KnownOIDs` using [KotlinPoet](https://square.github.io/kotlinpoet/)
* Work around KT-65315 thanks to updated conventions
* BigNum as API dependency and iOS export (seems nonsensical,
  but is somehow required when using this inside a compose multiplatform app)
* Rename `BERTags.NULL` to `BERTags.ASN1_NULL` to fix broken ObjC export

### 2.4.0
* Add Support for EC Point compression
* Add Support for full Cose-Key Spec
* Correct Multibase Encoding
* Change `DID:KEY` encoding to Base58_BTC to comply with draft
* Add Multibase Encoder/Decoder
* Add UVarInt datatype (63 bit max)
* Remove MultibaseHelper
* Finally make `CoseKey`'s EC Point compression play nicely with kotlinx.serialization
* Rename `CoseKey.fromKeyId` to `CoseKey.fromDid`
* Rename `JsonWebKey.fromKeyId` to `JsonWebKey.fromDid`

### 2.3.0
* Change `PublicKey.toJsonWebKey()` return type from `KmmResult<JsonWebKey>` to `JsonWebKey`
* Add `Signature.parseFromJca` function
* Refactor `PublicKey.keyID` to `PublicKey.didEncoded` to better reflect what it actually is
* Rename `PublicKey.fromKeyId` to `PublicKey.fromDid`

### 2.2.1
* Update conventions
    * Rename CBOR annotations
    * Target Java 17

### 2.2.0
* Dependency Updates
    * KmmResult 1.5.4
* Refactor `MultiBaseHelper` to only handle conversion
* Change `JwsHeader.publicKey` from JsonWebKey to PublicKey
* Remove `SignatureValueLength` parameters from JWS & COSE Algorithm Enum class
* Remove deprecated functions
* Rename `Jws` classes
    * New `CryptoAlgorithm` class
    * New `Signature` class for easy Asn1 - RawByteArray conversion
* Rename function in file `JcaExtensions.kt` from `.toPublicKey` to `.toJcaPublicKey` to reflect connection to JVM
* Remove VcLib-specific constants

### 2.1.0
* Kotlin 1.9.20
* COSE Support
* Full RSA and HMAC Support
* New interface `Asn1OctetString` to unify both ASN.1 OCTET STREAM classes
* Fix broken `content` property of `Asn1EncapsulatingOctetString`
* Refactor `.derEncoded` property of `Asn1Encodable` interface to function `.encodeToDer()`
* Consistent exception handling behaviour
    * Throw new type `Asn1Exception` for ASN.1-related errors
    * Throw `IllegalArgumentException` for input-related errors
    * Add `xxxOrNull()` functions for all encoding/decoding/parsing functions
    * Add `xxxSafe()` functions to encapsulate encoding/decoding in `KmmResult`
    * Return `KmmResult` for conversions between different key representations ( i.e. `PublicKey`, `CoseKey` and `JsonWebKey`)


### 2.0.0
* JWS Support
* Bugfixes and streamlining all over the place
* Proper BIT STRING
* BitSet (100% Kotlin BitSet implementation)
* Recursively parsing (and encapsulating) ASN.1 structures in OCTET Strings
* Initial pretty-printing of ASN.1 Strucutres
* Massive ASN.1 builder DSL streamlining
* More convenient explicit tagging

## 1.0

### 1.0.0
First public release

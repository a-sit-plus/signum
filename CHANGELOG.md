# Changelog

## NEXT
**This is a major refactor, opening up Signum for third-party extensions
(any algorithm goes! any provider goes!, any platform goes!)
at the cost of introducing breaking changes**

See the [migration guide](https://a-sit-plus.github.io/signum/migration/) for how to upgrade from Signum 3.x / Supreme 0.x.

* Add ML-DSA-65 and ML-DSA-87: formats in `indispensable-mldsa` (all targets), operations in `supreme-mldsa` (JVM,
  Android, iOS). Call `Signum.installIndispensableMlDsa()` or `Signum.installSupremeMlDsa()` first
    * Publish `indispensable-mldsa`, `supreme-mldsa`, `josef-mldsa` and `cosef-mldsa` under their own version
      (`mldsaVersion`, from 0.1.0)
    * Add the bridges `josef-mldsa` and `cosef-mldsa` (RFC 9964, built with modulator):
      `JwsAlgorithm.Signature.ML_DSA_65`/`ML_DSA_87`, `CoseAlgorithm.Signature.ML_DSA_65`/`ML_DSA_87` (`-49`, `-50`) and
      AKP keys via `MlDsaJwkFormat` and `MlDsaCoseKeyFormat`. Call `Signum.installJosefMlDsa()` or
      `Signum.installCosefMlDsa()` first, also to verify only
    * ML-DSA signature algorithms compare by parameter set
    * Accept ASN.1 `NULL` parameters like absent ones in ML-DSA identifiers, SPKI and PKCS#8; reject other parameters
      and signatures of the wrong length
    * Add `MlDsaParameterSet.publicKeyLength`, `signatureLength` and `expandedPrivateKeyLength`
    * Add did:key support (`mldsa-65-pub`, `mldsa-87-pub`) with `MlDsaParameterSet.didCodec` and `byDidCodec`
    * Add `MlDsaPrivateKey` with RFC 9881 PKCS#8 (seed, expanded and both forms); derive the public key with
      `withPublicKey()`
    * Sign with Bouncy Castle (JVM, Android) and CryptoKit (iOS 26+); verify with the platform where available
      (Android 17+, JDK 24+), else Bouncy Castle
    * Create persistent keys with the `mlDsa` option in the Android Keystore (Android 17+), the iOS Keychain and
      `JKSProvider`
    * iOS restores private keys only from their seed; keys with only the expanded form throw
      `UnsupportedCryptoException` there
    * ML-DSA-44 is not supported and decodes as unknown
* Add `Signer.isCompatibleWith(SignatureAlgorithm)`
* Reject RSA key generation with a public exponent ≤ 3 (**breaking**); deprecate
  `SigningKeyConfiguration.RSAConfiguration.F0`
* Replace `indispensable-asn1` and `indispensable-oids` with [awesn1](https://a-sit-plus.github.io/awesn1/)
  (**breaking**), exposed as API dependencies: packages move from `at.asitplus.signum.indispensable.asn1` to
  `at.asitplus.awesn1`, and some members and OID constants are renamed (see the migration guide)
* XCFrameworks: drop the `kotlinx-datetime` exports and export awesn1 `crypto` and `oids` (**breaking**)
* Move `InvalidSignature` from `at.asitplus.signum.supreme.sign` to `at.asitplus.signum.indispensable.sign`, with
  deprecated type alias to ease migration
* Publish `javadoc` jars that only link to the hosted API docs
* Make signer and verifier lookup `suspend` (**breaking**): `signerFor`, `verifierFor`, `makeVerifier`, the provider
  interfaces and the asymmetric `encryptorFor`, `decryptorFor` and `Encryptor.encrypt`
* Sign ECDSA with third-party digests: ephemeral, in-memory and `JKSProvider` signers hash through
  `DigestOperationProvider`s
    * `digest` takes any `Digest` in the `ec` and `rsa` options of `Signer.Ephemeral`
    * iOS verifies such signatures, too
* Support coroutine cancellation when signing, from [#474](https://github.com/a-sit-plus/signum/pull/474) (thanks to
  [@AlonsoFloo](https://github.com/AlonsoFloo))
    * _Indispensable_ exposes `kotlinx-coroutines-core` as an API dependency
    * Cancelling dismisses an open Android biometric or iOS unlock prompt; iOS throws `CancellationException` instead of
      `UnlockFailed`
* Sign digest-less ECDSA (`EcdsaAlgorithm` with `digest = null`) on iOS, with ephemeral, Keychain and Secure Enclave
  keys: the input is zero-padded to the curve's native digest and signed with the pre-hashed algorithm
* iOS Keychain:
    * Add `IosKeychainOperationsProvider.generateOpaqueKey` for keys that are no `SecKey`, and `preAuthenticateOpaque`
    * Keep `null` (digest-less ECDSA) in an EC key's `digests` instead of dropping it
    * Add `IosSigner.authenticationTimeout`
    * Add `IosSigner.isSecureEnclaveBacked()`, which asks the Keychain or CryptoKit about the stored key
    * Roll back persisted items when key creation fails
    * Fix retrieving signers while the device is locked
      ([#498](https://github.com/a-sit-plus/signum/issues/498)): new public keys get the configured `availability`
      instead of `kSecAttrAccessibleWhenUnlocked`. Keys created by Supreme 0.x keep the old class; re-create them
* Android Keystore:
    * The unlock prompt offers the device lock if the key accepts it; `cancelText` is not shown then
    * Fix signers for digest-less ECDSA (`digest = null`), which failed with `UnsupportedCryptoException`
    * StrongBox `PREFERRED` uses StrongBox only for keys every StrongBox supports (EC P-256, RSA 2048 with F4, SHA-256);
      use `REQUIRED` to force it
    * Roll back entries left by failed key creation
* Rework `indispensable-josef` (**breaking**, see the migration guide):
    * `JwsHeader` is an interface
    * Remove `JwsSigned` (use `JwsCompact`), `JsonWebToken` and its JWT and attestation models (implement `JwtPayload`)
    * Add `JwtAudienceSerializer`; `JwtPayload.audience` is a `List<String>?`
    * Split the wire forms (`JwsRaw`, `.Raw`) from the typed views `JwsCompact<H, P>`, `JwsFlattened<H, P>` and
      `JwsGeneral<H, P>`, which replace `JwsTyped` and its aliases
    * Replace `JwsHeader.Part` and the `protectedHeader` parameters with `JwsHeaderWrapped<H>`, which validates `crit`
    * Add `.typed<H, P>()` and `JwsTypedSerializerTemplate`
    * Rename `toJwsCompact()` -> `toCompact()`, `toJwsFlattened()` -> `toFlattened()`, `toJwsGeneral()` -> `toGeneral()`
      (and the `…Typed` variants)
    * Replace the signing factories with `JwsSigner`, which requires `processCritical`; typed constructors are internal
    * Remove `JwsCompactStringSerializer` and `JwsProtectedHeaderSerializer`; add `JwsCompactRawStringSerializer`
    * Rename `getPayload(serialFormat)` -> `getPayload(payloadFormat)`
    * Remove `JwsHeader.publicKey`, `keyAttestationParsed` and `verifierAttestationParsed`
    * Add `JwkCurve`; `JsonWebKey.curve` and `fromCoordinates` use it instead of `ECCurve`. Comparing `jwk.curve` with
      an `ECCurve` still compiles, but is always `false`
    * An unknown `kty` or `crv` decodes to `JwkType.UNKNOWN` or `JwkCurve.UNKNOWN` instead of `null`
    * Replace `MessageAuthenticationCode.toJwsAlgorithm()` with `HMAC.toJwsAlgorithm()`, and
      `SymmetricEncryptionAlgorithm.toJweKwAlgorithm()` with the same on AES key wrap and AES-GCM
    * Merge the `SymmetricKey.toJsonWebKey` overloads; keys other than AES key wrap and AES-GCM need `algorithm`
    * Open `JwsAlgorithm`, `JweAlgorithm` and their families: `when` over them needs an `else`
    * `JweEncryption` and `JwkType` are classes instead of enums
    * `JwkType` and `JwkCurve` compare by wire value: `JwkCurve.UNKNOWN("P-256") == JwkCurve.P256`
    * Algorithms compare by identity: `JweAlgorithm.UNKNOWN("A128KW") != JweAlgorithm.A128KW`
    * `SignatureAlgorithm.toJwsAlgorithm()` returns `JwsAlgorithm.Signature` and throws `UnsupportedCryptoException` for
      algorithms without a JWS identifier
    * `JwsAlgorithmSerializer` throws `SerializationException` for unknown identifiers; `JwaSerializer` decodes
      identifiers of providers to their values
    * Rename `JWS.getSignature` -> `JwsRaw.getSignature`, which returns a `Signature` and throws
      `SerializationException`
    * Deprecate `JwsAlgorithm.Signature.digest`; use `algorithm.preHashedSignatureFormat`
    * `JwsSigner` maps its signers' algorithms on construction: register providers before
* COSE: open the algorithm and key types (**breaking**):
    * Open `CoseAlgorithm`, its families and `CoseKeyParams`: `when` over them needs an `else`
    * `CoseKeyType`, `CoseEllipticCurve` and `CoseKeyOperation` are classes instead of enums; remove
      `CoseEllipticCurve.keyLengthBits`, `coordinateLengthBytes` and `signatureLengthBytes`
    * Replace the general reverse mappings with `toCoseAlgorithm()` on `HMAC`, `MessageAuthenticationCode.Truncated`,
      AES-GCM, ChaCha20-Poly1305 and `WellKnownDigest`; `SymmetricKey.toCoseKey` takes `algorithm`
    * Remove `ECCurve.toCoseCurve()`
    * `SignatureAlgorithm.toCoseAlgorithm()` throws `UnsupportedCryptoException` for RSA-PSS with non-default
      parameters
    * Add `COSE.getSignature(algorithm, plainSignature)`
    * `PublicKey.toCoseKey(algorithm)` accepts every COSE RSA signature algorithm, including those of providers
    * `CoseHeaderWrapped` checks that the header serializer keeps the algorithm identifier
* Make JWS and COSE signature algorithms provider-based:
    * Add `JwsSignatureAlgorithmProvider` and `CoseSignatureAlgorithmProvider`
    * Add `JwsSignatureValue` and `CoseSignatureValue`; decoded signatures re-encode to the received bytes
    * Add `Signum.installJosef()` and `Signum.installCosef()`; call them before registering your own providers
    * Replace `CryptoSignature.rawByteArray` with `Signature.joseBytes` and `Signature.coseBytes` (**breaking**)
    * The newest provider decoding an identifier wins, for `toJwsAlgorithm()` and `toCoseAlgorithm()` too; MAC, JWE,
      symmetric, hash and HPKE identifiers cannot be shadowed
    * `JwsSigner` and `CoseSigner` accept signers of any registered algorithm that pass `Signer.isCompatibleWith`
* Make JWK and COSE key conversion provider-based:
    * Add the AKP key type (RFC 9964): `JwkType.AKP`, `JsonWebKey.pub`, `CoseKeyType.AKP` and
      `CoseKeyParams.AkpParams`; public keys only
    * Add the OKP key type (RFC 8037) as a wire format: `JwkType.OKP`, `CoseKeyType.OKP` and `CoseKeyParams.OkpParams`;
      public keys only
    * Add `JwkPublicKeyFormatProvider` and `CosePublicKeyFormatProvider`
    * Add `PublicKey.jsonWebKey` and `PublicKey.coseKey`, which return a received key unchanged
    * Deprecate `PublicKey.toJsonWebKey(keyId)` and `PublicKey.toCoseKey(algorithm, keyId)`; use `jsonWebKey.copy(…)`
      and `coseKey.copy(…)`. For a decoded key, they return the received key with `kid` (and `alg`) replaced
    * `JsonWebKey.toPublicKey()` and `CoseKey.toPublicKey()` throw `UnsupportedCryptoException` instead of
      `IllegalArgumentException` (**breaking**)
    * `JsonWebKey.jwkThumbprint` throws `IllegalArgumentException` for an unknown `kty` (**breaking**)
    * JWK thumbprint URIs name the hash `sha-256` (RFC 9278) instead of `sha256` (**breaking**)
    * `JsonWebAlgorithm.UNKNOWN` values with the same identifier are equal
    * Add COSE Key Thumbprints (RFC 9679): `coseKeyThumbprint()`, `coseKeyThumbprintUri` and `toMinimalCoseKey()`
* COSE: add `CborRaw`, a byte-exact view of a CBOR data item of unknown structure
    * `CborRaw.deserialize()` validates strictly; navigate with `type`, `tags`, typed accessors, `items()`,
      `entries()`, `get()`, `unwrapEmbedded()` and `decodeAs()`
    * Add `CborRaw.tagged()`, `embedded()` and `unwrapEmbeddedOrNull()`
    * Add `CborRaw.ByteStringSerializer` (CBOR in a byte string) and `CborRaw.InlineSerializer` (the item itself)
* COSE: `coseCompliantSerializer` is a `BinaryFormat` instead of a `Cbor` and keeps embedded `CborRaw` byte-exact
  (**breaking**); `CborRaw`, COSE messages and `CoseKey` decoding need it
    * Widen the `serialFormat` and `payloadFormat` parameters from `Cbor` to `BinaryFormat`
* COSE: decode payloads deterministically (**breaking**):
    * Unwrap typed payloads only from tag-24 byte strings; reject trailing bytes
    * A `null` payload means `nil` (detached) only; an empty byte string is an empty payload
* COSE: reject integers outside the `Int` range in labels, content types, algorithms, key types, operations and
  curves; unknown header algorithms throw `SerializationException`
* COSE: `CoseKey` decodes like `JsonWebKey` (see "Unknown Values" in the manual):
    * `CoseKey.type` is nullable; an unknown `kty` decodes to `CoseKeyType.UNKNOWN` (**breaking**)
    * An unknown or text `alg` decodes to `CoseAlgorithm.UNKNOWN`; an `alg` of another family is kept
    * `CoseKey.operations` is a `Set<CoseKeyOperation>` instead of an `Array` (**breaking**)
    * An unknown `crv` decodes to `CoseEllipticCurve.UNKNOWN`, a text `crv` to `null`
    * `CoseKeyType`, `CoseEllipticCurve` and `CoseKeyOperation` compare by wire value
    * Drop unknown labels instead of rejecting them
    * Drop private key parameters: remove `d` from the EC and RSA key parameters (**breaking**)
    * Decoding needs `coseCompliantSerializer` (**breaking**)
    * Encoding omits absent parameters under every `Cbor` configuration
    * Reject duplicate and tagged labels; every decoding failure is a `SerializationException`
    * Fix decoding the Base IV (label 5)
    * Encode RSA `n` and symmetric `k` as byte strings under a plain `Cbor`
    * `CoseKey.toSymmetricKey()` throws `UnsupportedCryptoException` instead of `IllegalArgumentException`
      (**breaking**)
    * A key decoded before the provider of its `alg` is registered keeps `CoseAlgorithm.UNKNOWN`; decode it again
* COSE: add `CoseIdentifier` (`int / tstr`), `CoseAlgorithm.identifier` and `CoseKeyOperation.identifier`; deprecate
  `CoseKeyOperation.value` and the root `CoseAlgorithm.coseValue`
* COSE: add `CoseKeySet` (RFC 9052 Section 7)
* COSE: `CoseKeyTypeSerializer` throws `SerializationException` instead of `IllegalArgumentException`
* COSE: make `CoseAlgorithm.HPKE`, `HPKE_KE` and their objects `@Serializable`
* COSE header parameters:
    * Add `x5t` (`CoseHeader.certificateHash`, `CoseCertificateHash`, `CoseAlgorithm.Hash`), `x5u` (`certificateUrl`)
      and CWT Claims (`cwtClaims`)
    * Rename `CoseHeader.criticalHeaders` -> `crit`, now a non-empty `List<CoseIdentifier>` (**breaking**)
    * Rename `CoseHeader.kid` -> `keyId`, with deprecated extension to ease migration
    * Add `CoseHeader.Labels`
    * `X5ChainSerializer`, `CriticalHeadersSerializer` and the content type throw `SerializationException`;
      `X5ChainSerializer` reads one certificate or a chain
    * `CoseHeader.contentType` and `CoseHeader.type` are `CoseContentType`s (**breaking**)
* `InstantLongSerializer` decodes every NumericDate form of RFC 7519 and RFC 8392 (JSON fractions and exponents, CBOR
  floats), keeps fractional seconds and rejects non-finite and out-of-range values; the deprecated cosef variant
  delegates to it
* Remove `EphemeralKey` (**breaking**): use `Signer.Ephemeral`
* Remove the `KmmResult` wrappers from all conversions and operations (**breaking**): they return values and throw
* Compile with `-Xreturn-value-checker=full`: the API is must-use, ignorable results carry `@IgnorableReturnValue`.
  Enable `-Xreturn-value-checker=check` to get warnings for ignored results
* `Base64Strict` and `Base64UrlStrict` reject whitespace (**breaking**)
* `montgomeryMul` returns the identity for `k = 0`, and `straussShamir` for `u = v = 0`
* Extend the provider contracts for custom curves, ECDH, verification and external encryption algorithms
    * Every `PrimeFieldWeierstrassCurve.Point` lies in the curve's prime-order subgroup: the point factories check
      the curve equation, then the new `PrimeFieldWeierstrassCurve.isInSubgroupAssumingOnCurve` (for cofactor 1,
      return `true`)
* Reshape the core data types (**breaking**):
    * Rename `CryptoPublicKey` -> `PublicKey`, `CryptoPrivateKey` -> `PrivateKey` and `CryptoSignature` -> `Signature`,
      with deprecated type aliases to ease migration. They are interfaces with `Ecdsa…` and `Rsa…` implementations
      in `…indispensable.sign`; `Signature` is no longer serializable
    * Move `SignatureAlgorithm` to `…indispensable.sign`, `Digest` to `…digest`, `HMAC` and
      `MessageAuthenticationCode` to `…mac`
    * Rename `SignatureAlgorithm.ECDSA` -> `EcdsaAlgorithm`, `SignatureAlgorithm.RSA` -> `RsaAlgorithm` and
      `RSAPadding` (signatures) -> `RsaAlgorithm.Padding`, with deprecated type aliases and `ECDSAwithSHA*` and
      `RSAwithSHA*` constants to ease migration
    * Remove `X509SignatureAlgorithm`, `X509SignatureAlgorithmDescription` and `DataIntegrityAlgorithm`; use
      `SignatureAlgorithm`
    * `Digest`, `HMAC`, `HKDF` and `PBKDF2` are no longer enums; their constants still compile. `Digest` is an
      interface with `WellKnownDigest` for the built-ins
    * `ECCurve` is an interface; `PrimeFieldWeierstrassCurve.Point` replaces `ECPoint`
    * `ECCurve.cofactor` is a `BigInteger`, so that large cofactors (e.g. BLS12-381) fit
    * `RFC9380.map_to_curve_simple_swu` returns `RFC9380.AffineCoordinates`, since its output need not lie in the
      prime-order subgroup
    * `EcdsaAlgorithm` and `RsaAlgorithm` are no longer data classes; `RsaAlgorithm.padding` -> `parameters.type`
    * `AsymmetricEncryptionAlgorithm` is no longer sealed
    * Remove `CryptoPublicKey.fromIosEncoded` and `CryptoPrivateKey.attributes`; `iosEncoded` is an extension on
      `PublicKey`
    * `SymmetricEncryptionAlgorithm`, `SymmetricKey` and `SealedBox` lose type parameters, and `KeyType` is removed,
      from [#401](https://github.com/a-sit-plus/signum/pull/401) (thanks to [@kyay10](https://github.com/kyay10))
    * `SymmetricEncryptionAlgorithm` has no `oid`; the built-in algorithms keep theirs
    * Remove `CryptoException`; `UnsupportedCryptoException` extends `UnsupportedOperationException`,
      `CryptoOperationFailed` extends `RuntimeException`
    * Move PKCS#1, SEC1 and PKCS#8 behind `.asn1` and `fromAsn1`; remove `fromPKCS1encoded`, `asSEC1` and friends,
      `CryptoSignature.x509Encoded` and `fromX509Encoded`
    * Rename `toCryptoPublicKey()` -> `toPublicKey()` and `toCryptoPrivateKey()` -> `toPrivateKey()` on JCA keys, with
      deprecated aliases to ease migration; remove `getJcaPublicKey()` and `fromJcaPublicKey(…)`
    * Rename `RsaPublicKey.Size.RSA_3027` -> `RSA_3072`, with a deprecated alias
* Certificates and CSRs (**breaking**):
    * Add the module `indispensable-pkix` with typed extensions, general names, attributes, trust anchors and
      validation interfaces; call `Signum.installPkix()`
    * Decode `OtherName` through providers, and keep unrecognized values as DER
    * Rename `X509Certificate` -> `Certificate`, `Pkcs10CertificationRequest` -> `CertificationRequest`,
      `Pkcs10CertificationRequestAttribute` -> `CsrAttribute` and `X509CertificateExtension` -> `CertificateExtension`
    * `TbsCertificate` and `TbsCertificationRequest` take semantic types (`BigInteger`, `SignatureAlgorithm`, `Name`,
      `Instant`, `PublicKey`)
    * Add `Name.commonNames` and `Certificate.findExtension<T>()`
    * Accept absent hash parameters in RSASSA-PSS like `NULL`
      ([#505](https://github.com/a-sit-plus/signum/issues/505))
    * `toString()` of `Name`, `RelativeDistinguishedName` and text attributes returns RFC 4514 strings
    * Match names as RFC 5280 Section 7.1 and RFC 4518 prescribe, for every text attribute (Unicode 17,
      `NFKC_Casefold`): names that differ only in case or spacing are equal
    * `RelativeDistinguishedName` holds a `Set` of attributes
    * Reject RDNs that are empty or repeat an attribute type, even with identical values
    * `Certificate`, `TbsCertificate`, `CertificationRequest` and `TbsCertificationRequest` are no longer data classes
    * RDNs never hash their attributes, whatever they were created from: validation and `equals` sort them by type,
      and a parsed or decoded RDN keeps them in a set that iterates in source order and finds an attribute by binary
      search. Crafted names with colliding hashes made decoding and comparison quadratic
    * `TbsCertificationRequest.equals` and `hashCode` no longer hash the attributes: they sort them by type. Crafted
      attributes with colliding hashes made comparison quadratic
    * Stop packaging `CaseFolding.txt`; ship `Unicode.LICENSE.txt`
    * Name strings: resolve hex-pair escapes, accept the `OID.` prefix, trim only SPACE, and keep every character in
      `toString()`
    * Attribute values without well-defined text (e.g. TeletexString, invalid content) stay opaque as
      `AttributeTypeAndValue.Unknown`
    * `Certificate.toJcaCertificate()` returns the certificate directly; `toKmpCertificate()` is on
      `java.security.cert.Certificate`
    * Remove `X509Certificate.decodeFromByteArray` (use `Certificate.fromAsn1`) and the `raw…` and `decoded…`
      members; `TbsCertificate.extensions` is non-null; reject differing outer and inner signature algorithms
    * Remove `SubjectAltNameImplicitTags`, `Asn1BitStringSerializer` and `ListSerializerTemplate`
* Signing and verification (**breaking**):
    * Move `Signer`, `SignatureResult`, `SignatureInput`, `signerFor`, `verifierFor` and certificate signing from
      _Supreme_ to `…indispensable.sign`, with deprecated type aliases to ease migration for `Signer`,
      `SignatureResult`, `UserInitiatedCancellation` and `UnlockFailed`
    * Rename `Verifier` -> `SignatureVerifier`
    * `Signer.sign(ByteArray)` and `sign(Sequence<ByteArray>)` are extensions; remove the `SignatureResult` helpers
    * Remove `SignatureResult.Error`; rename `UserInitiatedCancellationReason` -> `UserInitiatedCancellation`
    * `exportPrivateKey()` is only on `Signer.WithExportableKey`
    * Remove `PlatformVerifier`, `KotlinVerifier` and `Signer.makePlatformVerifier`; deprecate `platformVerifierFor`
      (use `verifierFor`)
    * Move digest, MAC, KDF and key agreement from _Supreme_ to `…indispensable.digest`, `.mac`, `.kdf` and `.agree`
    * Make `Signer.Ephemeral`, `exportPrivateKey`, `verify`, `SignatureInput.convertTo`, `digest`, `mac`,
      `ECDH.Ephemeral`, HPKE and RFC 9380 hash-to-curve `suspend`
    * Move the DSL types to `at.asitplus.signum.dsl`, and import the accessors from there
    * Call `Signum.installSupreme()` before any _Supreme_ operation
    * `Signer.Ephemeral` defaults to ECDSA on P-384 with SHA-384, also for an `ec { }` block without a `curve`
      (Supreme 0.x: P-256)
    * `JKSProvider` records a key's digests in its certificate, and signers pick their default from them; keys without
      the record keep SHA-256
    * `JKSProvider` records an RSA key's paddings, too, and signers respect them; keys without the record keep PSS as
      the default
    * `JKSProvider` no longer writes to a key store file with `readOnly = true`: creating or deleting a key throws
    * `JKSProvider` publishes an alias only after key creation succeeds, and is available on Android
    * ECDSA verifiers reject scalars of the wrong length for the curve with `InvalidSignature`
    * RSA verifiers reject signatures not as long as the modulus with `InvalidSignature`
* Add the `@SignumInternals` opt-in
* Remove `JsonWebKey.fromIosEncoded`, `CoseKey.fromIosEncoded` and the deprecated
  `at.asitplus.signum.indispensable.josef.io.InstantLongSerializer`
* Provider selection and extensibility:
    * Try the next provider after `null` or a non-fatal failure; collect all failures on exhaustion
    * The registry is copy-on-write: concurrent lookups and registrations are safe, and `load()` returns a snapshot
    * Route SPKI conversion for custom EC curves through registered codecs
    * Select ECDH-capable providers for key agreement, falling back to the built-in NIST JCA mapping
    * Add `SignatureAlgorithm.equalsCryptographically` and `cryptographicHashCode`
    * The PKCS#8 coding of `EcdsaPrivateKey` uses providers for external curves
    * Keep unsupported PKCS#8 and SPKI as `PrivateKey.Unknown` and `PublicKey.Unknown` instead of throwing
      (**breaking**)
    * Add `JavaKeyStoreOperationsProvider` for further key types in `JKSProvider`
    * `signerFor`, `verifierFor` and in-memory key agreement must return the requested key and algorithm; the typed
      `signerFor` throws `UnsupportedCryptoException` instead of `ClassCastException`
    * `digest()` and `mac()` throw `IllegalStateException` for results of the wrong length
    * Unknown values build their lookup failure lazily; `decodeWith` and `asn1DecodersWith` pass it as
      `() -> UnsupportedCryptoException` (**breaking** for providers that build unknown values)
    * Remove the `decodeWith` and `asn1DecodersWith` overloads whose `unknownCtor` takes no encoded value; use the ones
      that pass it (**breaking** for providers that build unknown values)
    * PEM decoders dispatch on the PEM label; add `Asn1Decoders.WithPEM.acceptsPemLabel` (**breaking** for own
      implementations)
    * Pass `UnsupportedCryptoException` unchanged through the ASN.1 conversion boundary instead of wrapping it in an
      `Asn1Exception` (**breaking**), and never wrap fatal errors
    * `TransformingSerializerTemplate` wraps parent failures too, and passes fatal errors and
      `UnsupportedCryptoException` unchanged
* Remove `entries` from open types (**breaking**): decode identifiers or use the constants
    * Remove `Enumerable`, `Enumeration` and `entries` on algorithm, digest, curve, MAC, symmetric and JOSE and COSE
      identifier types; `WellKnownDigest.entries` and `RSAPadding.entries` remain
    * Remove `ECCurve.withOid`, `valueOf` and `of(bits)`
    * Remove `ECCurve.jwkName`, `ECCurveSerializer` and `ECPointSerializer`
    * Make the constructors of the AES algorithm families internal
    * Remove the enum-like API of `BlockCipher.ModeOfOperation`
* Keep received certificates as DER (**breaking**):
    * JOSE `x5c` (`JwsHeader`, `JweHeader`, `JsonWebKey`) is a `List<ByteArray>`
    * Attestations keep the DER in `SelfAttestation.rawCertificate` and `AndroidKeystoreAttestation.rawCertificateChain`
      and parse `certificate` and `certificateChain` on access; neither is a data class
    * Add `CertificateChain(encoded)`, `NonEmptyByteArrayListBase64Serializer` and
      `NonEmptyByteArrayListBase64UrlSerializer`
    * `AndroidKeystoreAttestation` requires a non-empty chain
* Harden decoding of untrusted input:
    * Reject EC coordinates beyond the field in `fromUncompressed` and `fromCompressed` instead of reducing them
    * Reject ECDSA scalars longer than 128 bytes
    * Reject EC private scalars outside `[1, n)` and oversized SEC1 keys
    * Range-check RSA private key components before the CRT checks
    * Reject certificate serial numbers over 128 octets
    * `RsaPublicKey` requires an odd modulus, an odd exponent and `3 ≤ e < n` (**breaking**)
    * RSA-PSS requires trailer field 1 and a salt of at most 1024 bytes
    * Reject raw input longer than the curve's digest size for digest-less ECDSA
    * Decode only canonical, unpadded base64url in compact JWS and JWE, `ByteArrayBase64UrlSerializer` and
      `ByteArrayBase64UrlNoPaddingSerializer` (**breaking**); add `String.decodeBase64UrlStrict()`
    * Reject invalid UTF-8 in JOSE and in iOS attestations' `clientDataJSON` with `SerializationException`
    * scrypt: reject parameters whose memory size overflows an `Int`
* Symmetric encryption:
    * Reject zero-length tags in `CBC.HMAC.Custom` (**breaking**)
    * Require MAC keys of at least 128 bits (**breaking**)
    * `Ciphertext` is internal; use `SealedBox`, which has the same properties (**breaking**)
    * Compare encrypt-then-MAC tags in constant time
    * Reject a sealed box whose algorithm differs from an encrypt-then-MAC key's
    * Check nonce and tag lengths in `sealedBox.withNonce(…).from(…)`; on iOS, a bad nonce no longer aborts the
      process
    * iOS: check PKCS #7 padding in constant time and reject empty input with `IllegalArgumentException`
* HPKE:
    * `DHKEM.DeserializePrivateKey` requires exactly `Nsk` bytes
    * `DHKEM.SerializePrivateKey` accepts the key of `GenerateKeyPair`
    * `DHKEM_P521_HKDF_SHA512` reports `Npk` and `Nenc` as 133 bytes (was 132)
    * The sequence number stays unchanged at the message limit; `HPKE.Context` is not thread-safe
* JOSE:
    * Every decoding failure is a `SerializationException`; `UnsupportedCryptoException` passes unchanged
    * Decoding fails if the header model drops a received `crit` (**breaking** for `@Transient` `crit`)
    * `JweHeader` models `crit` and `zip` (`compression`); `JweEncrypted.deserialize` validates `crit`
    * `JsonWebKey.toPublicKey()` throws if the `x5c` leaf holds another key (RFC 7517 Section 4.7)
    * `jwkThumbprint` throws `IllegalArgumentException` for missing required members
    * `jwkThumbprint` and `toMinimalJsonWebKey()` use canonical members
    * `JweHeader.equals` and `hashCode` no longer decode the `kid`
    * Build `JwsGeneral` and `JwsFlattened.Raw` signing inputs on access
* did:key:
    * Reject input over 8192 characters
    * Drop the non-standard EC multicodecs `0x1290`–`0x1292` and `8` (**breaking**)
    * `PublicKey.fromDid` rejects fragments naming anything but the key; `JsonWebKey.fromDid` and `CoseKey.fromDid`
      set the canonical did:key as `kid`
* COSE:
    * Reject CBOR integers beyond the `Long` range, and `Int`, `Short` and `Byte` values outside theirs
    * Reject maps with a key twice (RFC 8949 Section 5.6); a `@CborLabel` element no longer decodes from its serial
      name
    * Reject tagged values in a `COSE_Key`
    * A COSE_Sign signature without `alg` takes it only from the body's protected bucket
    * Validate header labels and re-encode many `CborRaw` values in linear time
* PKIX:
    * Decode `keyUsage` only from a canonical BIT STRING
    * Reject duplicate extension OIDs in a CSR `ExtensionRequest`
    * Cap `DNSName` at `MAX_LENGTH` (2048) and labels at `MAX_LABEL_LENGTH` (255) characters
    * Compare DNS names, and the hosts of `RFC822Name` and `UriName`, case-insensitively
    * `UriName` accepts URIs without an authority (`urn:uuid:…`)
    * `TrustAnchor.Certificate` throws `UnsupportedCryptoException` for name constraints it cannot interpret
    * Mark everything in `at.asitplus.signum.indispensable.pki.validate` and `TrustStore` as `@ExperimentalPkiApi`
    * `checkValidityAt` declares the exceptions it throws, so that Swift can catch them
    * Add the constructor `TbsCertificationRequest(subjectName, publicKey)`
    * A SAN or IAN `iPAddress` must be a plain 4- or 16-octet address (**breaking**)
    * A `CertificateExtensionProvider` result must keep the wire's `oid` and `critical` (**breaking** for providers)
    * `TbsCertificationRequest.extensions` rethrows the lookup failure as `UnsupportedCryptoException`
    * `EDIPartyName(X509GeneralName.EdiParty)` throws `Asn1Exception` instead of `ClassCastException`
    * Bound authority serial numbers, `GeneralSubtree` bounds and notice numbers to 128 octets; add
      `Asn1Integer.toBigInteger(maxOctets)`
    * Order combining marks in O(n log n); unescape names without boxing; collect policy nodes into one set
* Verification: report a JCA `SignatureException` and unparsable certificate or CSR signatures as `InvalidSignature`
* `Signer.sign(TbsCertificate)` and `sign(TbsCertificationRequest)` throw `IllegalArgumentException` for a mismatched
  algorithm, curve or key (**breaking**)
* iOS: a cancelled or failed unlock during key agreement and `trySetupUninterruptedSigning` throws `UnlockFailed`
* iOS: `SwiftException` and `CoreFoundationException` extend `RuntimeException`, so `catch (e: Exception)` covers failed
  decryption and attestation
* `EcdsaPrivateKey.WithPublicKey(privateKey, curve)` derives the public key once
* Redact secrets in `toString()` of `RsaPrivateKey.Parameters`, `RsaPrivateKey.PrimeInfo`,
  `CoseKeyParams.SymmKeyParams` and `JsonWebKey.k`
* Require `@OptIn(SecretExposure::class)` wherever private or secret key material leaves a key (`PrivateKey.asn1`,
  raw key components, `MlDsaPrivateKey.seed`, `jsonWebKeyBytes`, …) (**breaking**)
* Require `@OptIn(HazardousMaterials::class)` for encrypt-then-MAC `innerCipher`, `RSAPadding.entries`,
  `RSAPadding.fromString` and `SignatureInput.unsafeCreate` (**breaking**)
* Manual: document failures, untrusted input, where PKIX decoding is strict or lenient, trusted providers, HPKE
  thread safety, compressed HPKE points and non-constant-time EC key derivation; warn to work with semantic types
  rather than wire models.
  `coseCompliantSerializer` states its CBOR-bomb protection as a contract
* Dependency updates:
    * Kotlin 2.4.21
    * KmmResult 2.0.0
    * Bouncy Castle 1.87
    * multibase 1.4.1
    * kotlinx.serialization 1.13.0
    * kotlinx.io 0.9.3
    * bignum 0.4.0
    * New: awesn1 0.11.1; cidre 0.4.0 and uri-kmp 0.0.21 (API dependencies of `indispensable-pkix`)
* COSE messages modelled after _Indispensable Josef_ (**breaking**), building on
  [#506](https://github.com/a-sit-plus/signum/pull/506) and [#507](https://github.com/a-sit-plus/signum/pull/507)
  (thanks to [@StjepanovicSrdjan](https://github.com/StjepanovicSrdjan)):
    * `CoseHeader` is an interface: define one model per header; `EmptyCoseHeader` has no parameters
    * Add `CoseHeaderWrapped<H>`, mirroring `JwsHeaderWrapped`
    * Add the raw messages `CoseSign1.Raw`, `CoseMac0.Raw` and `CoseSign.Raw`, which round-trip byte-exact, their base
      `CoseRaw` with `CoseRawSerializer`, and the `CBOR_TAG` constants
    * Add the typed views `CoseSign1<H, P>`, `CoseMac0<H, P>` and `CoseSign<H, S, P>` (`typed()`), and
      `CoseTypedSerializerTemplate`
    * Decoding failures are `SerializationException`s with the cause attached; `UnsupportedCryptoException` passes
      unchanged; reject a COSE_Sign without signatures
    * Write messages untagged; `encodeToByteArray(tagged = true)` tags them
    * Decoding keeps no copy of the input
    * The message serializers work only under `coseCompliantSerializer`
    * Add `CoseSigner` and `CoseMacCreator`, which require `processCritical`. Generic `ES256` accepts SHA-256 ECDSA
      keys on any curve (RFC 9053 Section 2.1)
    * Authenticate the received protected header and payload bytes
    * Authenticate an empty protected header `h'A0'` as the empty byte string, and keep it on the wire
      ([#570](https://github.com/a-sit-plus/signum/issues/570))
    * Check both header buckets for duplicates, overlaps, `crit` and parameter consistency
    * Add `CwtClaims`, `CwtClaimKeys` and `CwtAudienceSerializer`; `CwtClaims.audience` is a `List<String>?`
    * Remove the legacy factories, `CoseSigned`, `CoseMac`, `CoseBytes`, `CoseInput`, `CoseHeaderSerializer`,
      `CoseSignedSerializer`, `CoseMacSerializer` and `CborWebToken`
      (see the [migration guide](https://a-sit-plus.github.io/signum/migration/#cose-indispensable-cosef))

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
    * Represent protected and unprotected header fragments explicitly via `JwsHeader.Part`, merging them into a `JwsHeader` only when the combined header is valid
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
* COSE: Add identifiers `-9`, `-51`, `-52` for fully-specified algorithms for ECDSA, see [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html#name-elliptic-curve-digital-sign)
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
* In `JwsHeader` add property `vcTypeMetadata` with key `vctm`, see [SD-JWT VC](https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-10.html#name-sd-jwt-vc-type-metadata)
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
    * `CryptoPublicKey.fromJcaPublicKey`
    * `CryptoPublicKey.RSA.fromJcaPublicKey`
    * `CryptoPublicKey.EC.fromJcaPublicKey`
    * `CryptoSignature.invoke`
    * `CryptoPublicKey.RSA(n: ByteArray, e: ByteArray)`
    * `CryptoPublicKey.EC(curve: ECCurve, x: ByteArray, usePositiveY: Boolean)`
    * `CryptoPublicKey.EC(curve: ECCurve, x: ByteArray, y: ByteArray)`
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
    * `CryptoPublicKey`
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
    * In `CoseSigned`, member `rawSignature` (`ByteArray`) is now `signature` (`CryptoSignature.RawByteEncodable`)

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
* Refactor `CryptoPublicKey.Rsa` to use `Asn1Integer`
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
* Change CSR to take an actual `CryptoSignature` instead of a ByteArray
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
* Change CSR to take an actual `CryptoSignature` instead of a ByteArray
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
* Rename `CryptoPublicKey.Rsa` -> `CryptoPublicKey.RSA` for consistency reasons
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
    * `CryptoSignature`s in X.509 are now indefinite length

**Changes**

* Always DID-encode keys in compressed form (but keep decoding support)
* Rename `CryptoAlgorithm` to `X509SignatureAlgorithm` to better describe what it is
    * Rename `toCryptoAlgorithm` to `toX509SignatureAlgorithm` accordingly
* Rework CryptoSignature to two-dimensional interface:
    * CryptoSignature <- {EC <- {IndefiniteLength, DefiniteLength}, RsaOrHmac}
    * CryptoSignature <- {RawByteEncodable <- {EC.DefiniteLength, RsaOrHmac}, NotRawByteEncodable <- EC.IndefiniteLength}

### 3.1.0

**Fixes**

* Standardize class names: `Ec` -> `EC` everywhere
* Fix an edge case where very small `r`/`s` in `CryptoSignature.EC` would be corrupted
* Remove bogus ASN.1 encoding from JWS Algorithms
    * `CryptoSignature.EC` now requires specification of a curve or size when reading raw bytes

**Features**

* Support ASN.1 encoding/decoding for `BigInteger`
* Expose `generator`, `order` and `cofactor` of `ECCurve`
* Extend list of values in `JweAlgorithm` and `JweEncryption`
* Extend properties in `JweHeader`
* Extend properties in `JwsHeader`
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
* Fix parsing of CryptoSignature when decoding Certificates
* Remove bogus `serialize()` function from `CryptoSignature`  **THIS IS A BREAKING CHANGE**


**Features**

* Wrap exceptions during deserialization in `KmmResult`, i.e. changing all `deserialize()` methods in companion objects  **THIS IS A BREAKING CHANGE**
* Move class `JweDecrypted` from package `at.asitplus.wallet.lib.jws` to `at.asitplus.crypto.datatypes.jws`  **THIS IS A BREAKING CHANGE**
* Support more JWE algorithms, e.g. AES
* Add `header` to constructor parameters of `JweEncrypted`
* Extend properties of `JsonWebKey`
* Introduce `CertificateChain` typealias with `.leaf` and `.root` convenience properties
* Use `CertificateChain` inside `JwsHeader` instead of `Array<ByteArray>'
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
* Change `CryptoPublicKey.toJsonWebKey()` return type from `KmmResult<JsonWebKey>` to `JsonWebKey`
* Add `CryptoSignature.parseFromJca` function
* Refactor `CryptoPublicKey.keyID` to `CryptoPublicKey.didEncoded` to better reflect what it actually is
* Rename `CryptoPublicKey.fromKeyId` to `CryptoPublicKey.fromDid`

### 2.2.1
* Update conventions
    * Rename CBOR annotations
    * Target Java 17

### 2.2.0
* Dependency Updates
    * KmmResult 1.5.4
* Refactor `MultiBaseHelper` to only handle conversion
* Change `JwsHeader.publicKey` from JsonWebKey to CryptoPublicKey
* Remove `SignatureValueLength` parameters from JWS & COSE Algorithm Enum class
* Remove deprecated functions
* Rename `Jws` classes
    * New `CryptoAlgorithm` class
    * New `CryptoSignature` class for easy Asn1 - RawByteArray conversion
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
    * Return `KmmResult` for conversions between different key representations ( i.e. `CryptoPublicKey`, `CoseKey` and `JsonWebKey`)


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

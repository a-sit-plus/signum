# Changelog

## NEXT
**This is a major refactor, opening up Signum for third-party extensions
(any algorithm goes! any provider goes!, any platform goes!)
at the cost of introducing breaking changes**

See the [migration guide](https://a-sit-plus.github.io/signum/migration/) for how to upgrade from Signum 3.x / Supreme 0.x.

* Add `Signer.isCompatibleWith(SignatureAlgorithm)`: whether a signer can produce signatures for an algorithm
  (cryptographically equal algorithm, ECDSA key on a curve both algorithms admit, RSA key of at least the minimum size)
* Add ML-DSA-65 and ML-DSA-87 formats on all Indispensable targets via `indispensable-mldsa` and
  signature operations for JVM, Android and iOS via `supreme-mldsa`, which brings `indispensable-mldsa`
  and `supreme` with it. Call `Signum.installIndispensableMlDsa()` or `Signum.installSupremeMlDsa()` before use.
    * Publish `indispensable-mldsa`, `supreme-mldsa`, `josef-mldsa` and `cosef-mldsa` with their own version
      (`mldsaVersion`, starting at 0.1.0), depending on the matching `indispensable`, `indispensable-josef`,
      `indispensable-cosef` and `supreme` versions.
    * Add the bridge modules `josef-mldsa` and `cosef-mldsa` for ML-DSA in JWS and COSE (RFC 9964): JOSE `ML-DSA-65`
      and `ML-DSA-87` (`JwsAlgorithm.Signature.ML_DSA_65`, `ML_DSA_87`), COSE `-49` and `-50`
      (`CoseAlgorithm.Signature.ML_DSA_65`, `ML_DSA_87`). Call `Signum.installJosefMlDsa()` or
      `Signum.installCosefMlDsa()` before signing or decoding, also in applications that only verify; until then,
      these identifiers are unknown. ML-DSA public keys convert to and from AKP JWKs and COSE keys (RFC 9964
      Section 3) through `MlDsaJwkFormat` and `MlDsaCoseKeyFormat`. The bridges are built with modulator: declare them directly, or apply the modulator Gradle plugin to get them together with both of their
      carriers.
    * ML-DSA signature algorithms compare by parameter set.
    * Accept ASN.1 `NULL` algorithm parameters like absent ones in ML-DSA signature algorithm identifiers,
      SubjectPublicKeyInfo and PKCS#8, also for JCA keys. Decoded values re-encode to the received bytes, newly
      constructed ones omit parameters, and other parameter values are rejected. Reject ML-DSA signatures of the wrong
      length when parsing. JCA keys and ASN.1 inputs share the same strict public-key decoding.
    * `MlDsaParameterSet` exposes `publicKeyLength`, `signatureLength` and `expandedPrivateKeyLength` as `BitLength`.
    * Encode and decode ML-DSA public keys as `did:key` (multicodecs `mldsa-65-pub` 0x1211 and `mldsa-87-pub` 0x1212,
      with the raw FIPS 204 public key); add `MlDsaParameterSet.didCodec` and `MlDsaParameterSet.byDidCodec`.
    * Add `MlDsaPrivateKey` with RFC 9881 PKCS#8 support for the seed, expanded-key and combined forms.
      Decoded keys are `MlDsaPrivateKey.WithoutPublicKey`; attach a known public key with `withPublicKey(publicKey)`,
      or derive it with `withPublicKey()` through an `MlDsaPublicKeyDerivationProvider` (`supreme-mldsa` registers
      one on the JVM, Android and iOS). Ephemeral signers export `MlDsaPrivateKey.WithPublicKey`, `signerFor` accepts
      it, and JCA private keys convert to and from it.
    * Sign and generate keys in memory with Bouncy Castle on the JVM and Android (`supreme-mldsa` depends on it there),
      and with CryptoKit on iOS (iOS 26 and later). Verify with the platform's ML-DSA where available (Android 17 and
      later, JDK 24 and later), and with Bouncy Castle otherwise; on iOS, verification needs iOS 26 and later.
    * Create persistent ML-DSA keys with the `mlDsa` signing-key option in the Android Keystore (Android 17 and later),
      the iOS Keychain (through CryptoKit) and `JKSProvider`.
    * On iOS, CryptoKit restores private keys only from their seed: `signerFor` and
      `MlDsaPrivateKey.WithoutPublicKey.withPublicKey()` accept the RFC 9881 `seed` and `both` forms (CryptoKit checks
      that the seed generates the public key, and the expanded key of the `both` form is not used), and ephemeral
      signers export the seed. Keys with only the expanded key throw `UnsupportedCryptoException` on iOS.
    * Do not support ML-DSA-44 (NIST security category 2): its keys and signatures decode as unknown, and its JOSE and
      COSE identifiers (`ML-DSA-44`, `-48`) are unknown algorithms.

* Reject RSA key generation with a public exponent of 3 or less with `IllegalArgumentException` on all targets and
  providers (**breaking**): use `SigningKeyConfiguration.RSAConfiguration.F4` (the default). Deprecate
  `SigningKeyConfiguration.RSAConfiguration.F0`. Keys with such exponents still decode and verify.

* Replace `indispensable-asn1` and `indispensable-oids` with the external [awesn1](https://a-sit-plus.github.io/awesn1/)
  library (**breaking**): _Indispensable_ exposes `at.asitplus.awesn1:crypto`, `at.asitplus.awesn1:oids` and
  `at.asitplus.awesn1:kxs-io` as API dependencies, and the old artefacts are no longer published. Packages move from
  `at.asitplus.signum.indispensable.asn1` to `at.asitplus.awesn1`, and some members are renamed (e.g. `BitSet.from` is
  `BitSet.fromBytes`; the `…Safe` variants returning `KmmResult` are gone), as are 22 generated OID constants (e.g.
  `curveEd25519` is `ed25519`; `KnownOIDs.Camerfirma_EV_policy` and `KnownOIDs.digiCertEVCert` now name different OIDs)
* Remove the unused `kotlinx-datetime` exports from Signum XCFrameworks (**breaking**); _Indispensable_ exports awesn1
  `crypto` and `oids` instead of `indispensable-asn1` and `indispensable-oids`
* Move `InvalidSignature` from Supreme (`at.asitplus.signum.supreme.sign`) to Indispensable (`at.asitplus.signum.indispensable.sign`), so that all signature verifiers, including third-party providers, share one failure type; a deprecated typealias remains in Supreme
* Publish `javadoc` jars that only contain a README linking to the hosted API docs, to save space
* Make signer and verifier lookup `suspend`, so that providers can be backed by asynchronous or remote services (**breaking**):
    * `SignatureAlgorithm.signerFor`, `EcdsaAlgorithm.signerFor` and `RsaAlgorithm.signerFor` are `suspend`
    * `SignatureAlgorithm.verifierFor`, `SpecializedSignatureAlgorithm.verifierFor`, `Signer.makeVerifier` and the deprecated `platformVerifierFor` are `suspend`, as are the new `Certificate.verifier`, `TbsCertificate.verifier` and `CertificationRequest.verifier`
    * Provider interface functions, such as `InMemoryKeysProvider.createSignerForKey` and `SignatureVerifierProvider.verifierFor`, are `suspend`
    * Supreme: `Encryptor.encrypt` (asymmetric) is `suspend`, like `Decryptor.decrypt`
* Support coroutine cancellation when signing, from [#474](https://github.com/a-sit-plus/signum/pull/474) (thanks to [@AlonsoFloo](https://github.com/AlonsoFloo)):
    * Indispensable exposes `kotlinx-coroutines-core` as an API dependency on all targets
    * Android Keystore: cancelling `sign`, `keyAgreement` or `trySetupUninterruptedSigning` dismisses an open biometric prompt
    * iOS Keychain: cancelling `sign`, `keyAgreement` or `trySetupUninterruptedSigning` dismisses an open unlock prompt and throws `CancellationException`, not `UnlockFailed`; the cancelled authentication context is not reused
* iOS Keychain:
    * External providers can supply keys the Keychain cannot hold as a `SecKey` (e.g. CryptoKit Secure Enclave ML-DSA) through `IosKeychainOperationsProvider.generateOpaqueKey`, reusing Supreme's alias lifecycle, access control, unlock prompts and reuse, and App Attest binding. Opaque signers bypass the `SecKey` path and can use `preAuthenticateOpaque` for fallback authentication
    * Add `IosSigner.authenticationTimeout`, the key's authentication reuse window
    * Roll back persisted Keychain items when key creation fails. Apps and extensions sharing a Keychain access group must coordinate concurrent creation of the same alias.
* Android Keystore:
    * StrongBox `PREFERRED` keeps keys out of StrongBox (TEE, or software if `backing` allows) unless every StrongBox supports them (EC on P-256
      with SHA-256 or no digest, or RSA 2048 with public exponent 65537 and SHA-256). StrongBox may create other keys and then refuse to
      use them, as Titan M2 does for SHA-512 RSA signing. Use `REQUIRED` to put such keys into StrongBox anyway
    * Roll back Android Key Store entries left by failed key creation
* Rework `indispensable-josef` (**breaking**):
    * Remove monolithic `JwsHeader` implementation; replaced by `JwsHeader` interface
    * Remove the deprecated `JwsSigned` (use `JwsCompact`), as well as `JsonWebToken` and the related JWT and attestation models (implement `JwtPayload`)
    * Add `JwtAudienceSerializer` for `JwtPayload.audience`, a `List<String>?` (`JsonWebToken.audience` was a `String?`): it reads both RFC 7519 forms of `aud`, an array or a single string, and writes a single audience as a string
    * Separate decoded `JwsCompact<H, P>`, `JwsFlattened<H, P>`, and `JwsGeneral<H, P>` views (replacing `JwsTyped<J, P>` and its `JwsCompactTyped`, `JwsFlattenedTyped` and `JwsGeneralTyped` aliases) from `JwsRaw` and nested `.Raw` wire representations, allowing raw parsing of custom headers and unsupported algorithms
    * Replace `JwsHeader.Part` and `protectedHeader` constructor parameters with `JwsHeaderWrapped<H>` for combined headers and protected/unprotected member placement; it validates the placement of and references in `crit`
    * Typed access now uses `.typed<H, P>()`; add `JwsTypedSerializerTemplate`, which takes header and payload serializers and creates concrete serializers through `jwsCompactSerializer()`, `jwsFlattenedSerializer()`, and `jwsGeneralSerializer()`
    * Rename JWS conversions `toJwsCompact()`, `toJwsFlattened()`, `toJwsGeneral()` (and `toJwsCompactTyped()`, `toJwsFlattenedTyped()`) to `toCompact()`, `toFlattened()`, and `toGeneral()`
    * Replace typed and callback signing factories with `JwsSigner`; make typed constructors and copying internal. `JwsSigner` selects among same-algorithm signers by unambiguous key ID, preferring exact matches over unlabeled keys, and requires explicit processing of critical parameters (`processCritical`)
    * Remove `JwsCompactStringSerializer` and `JwsProtectedHeaderSerializer`; add `JwsCompactRawStringSerializer`
    * Rename the `serialFormat` parameter of `getPayload` to `payloadFormat`
    * Remove `JwsHeader.publicKey`, `keyAttestationParsed` and `verifierAttestationParsed`
    * Add `JwkCurve`, the JWK `crv` value (`P256`, `P384`, `P521`, `UNKNOWN`), with `toEcCurve()`. `JsonWebKey.curve` is
      a `JwkCurve?` instead of an `ECCurve?`, and `JsonWebKey.fromCoordinates` takes a `JwkCurve`; comparing
      `jwk.curve` with an `ECCurve` still compiles, but is always `false`
    * An unknown `kty` decodes to `JwkType.UNKNOWN` and an unknown `crv` to `JwkCurve.UNKNOWN`, both written back,
      instead of `null`
    * Replace `MessageAuthenticationCode.toJwsAlgorithm()` with `HMAC.toJwsAlgorithm()`, and
      `SymmetricEncryptionAlgorithm.toJweKwAlgorithm()` with `toJweKwAlgorithm()` on
      `SymmetricEncryptionAlgorithm.AES.WRAP.RFC3394` and `SymmetricEncryptionAlgorithm.AES.GCM`
    * Merge the `SymmetricKey.toJsonWebKey` overloads into `toJsonWebKey(keyId, vararg includedOps, algorithm)`;
      keys other than AES key wrap and AES-GCM need the `alg` as the named `algorithm` argument
    * Open the JOSE algorithm and key types: `JwsAlgorithm` and `JweAlgorithm` (with `JweAlgorithm.HPKE`, `HPKE_KE` and
      `Symmetric`) are abstract classes, `JwsAlgorithm.Signature` is an open class with a public constructor, and
      `JwsAlgorithm.Signature.EC`, `.RSA` and `JwsAlgorithm.MAC` are abstract. `when` over them is no longer exhaustive:
      add an `else` branch
    * `JweEncryption` and `JwkType` are no longer enums but classes with the same constants (and `name`) on their
      companion. `entries`, `values()`, `valueOf()`, `ordinal`, `Comparable` and `EnumSet`/`EnumMap` support are gone
    * Algorithms compare by identity. `JweAlgorithm.UNKNOWN` equals another `UNKNOWN` with the same identifier, but no
      longer a known algorithm: `JweAlgorithm.UNKNOWN("A128KW") != JweAlgorithm.A128KW`
    * `SignatureAlgorithm.toJwsAlgorithm()` returns `JwsAlgorithm.Signature` and throws `UnsupportedCryptoException`
      for algorithms without a JWS identifier (e.g. ECDSA with SHA-1, a curve that does not match the digest,
      non-default RSA-PSS parameters), instead of `IllegalArgumentException`
    * `JwsAlgorithmSerializer` throws `SerializationException` for unknown identifiers instead of
      `NoSuchElementException`. `JwaSerializer` decodes identifiers contributed by a provider (e.g. `ML-DSA-65` once
      `josef-mldsa` is installed) to the provider's value instead of `JsonWebAlgorithm.UNKNOWN`, which changes the
      `algorithm` and the equality of a decoded `JsonWebKey`
    * `JWS.getSignature` becomes `JwsRaw.getSignature`, returns a `Signature` and throws `SerializationException`
      instead of `IllegalArgumentException` for malformed signatures, such as an ECDSA signature of the wrong length
    * Deprecate `JwsAlgorithm.Signature.digest`; use `algorithm.preHashedSignatureFormat`
    * `JwsSigner` maps every signer's algorithm to JWS when it is constructed, so register JWS signature providers
      before constructing it
* COSE: Open the COSE algorithm and key types (**breaking**)
    * `CoseAlgorithm` and `CoseAlgorithm.Symmetric` are open interfaces, `CoseAlgorithm.Signature` is an open class with
      a public constructor, and `CoseAlgorithm.DataIntegrity`, `.MAC`, `.SymmetricEncryption`, `.Hash`, `.HPKE`,
      `.HPKE_KE`, `CoseKeyParams` and `CoseKeyParams.EcKeyParams` are abstract. `when` over them is no longer
      exhaustive: add an `else` branch
    * `CoseKeyType`, `CoseEllipticCurve` and `CoseKeyOperation` are no longer enums but classes with the same constants
      (and `name`) on their companion. `entries`, `values()`, `valueOf()`, `ordinal`, `Comparable` and
      `EnumSet`/`EnumMap` support are gone. `CoseEllipticCurve.toEcCurve()` returns an `ECCurve`, and
      `keyLengthBits`, `coordinateLengthBytes` and `signatureLengthBytes` are removed
    * Replace the general reverse mappings with mappings on the types that have a COSE identifier:
      `HMAC.toCoseAlgorithm()`, `MessageAuthenticationCode.Truncated.toCoseAlgorithm()`,
      `SymmetricEncryptionAlgorithm.AES.GCM.toCoseAlgorithm()`, `SymmetricEncryptionAlgorithm.ChaCha20Poly1305.toCoseAlgorithm()`
      and `WellKnownDigest.toCoseAlgorithm()` (was `Digest.toCoseAlgorithm()`). `SymmetricKey.toCoseKey` takes the
      `alg` as a trailing named `algorithm` argument, required for keys other than AES-GCM and ChaCha20-Poly1305
    * Remove `ECCurve.toCoseCurve()`; `PublicKey.coseKey` sets the curve
    * `SignatureAlgorithm.toCoseAlgorithm()` throws `UnsupportedCryptoException` for RSA-PSS with non-default
      parameters, instead of mapping it to `PS256`, `PS384` or `PS512` by digest
    * Add `COSE.getSignature(algorithm, plainSignature)`, which decodes a signature value for an algorithm, like
      `JwsRaw.getSignature`, and throws `SerializationException` for a missing or non-signature algorithm and for
      malformed values
    * `PublicKey.toCoseKey(algorithm)` accepts every COSE signature algorithm for RSA as the algorithm of an RSA key,
      including those of providers
    * `CoseHeaderWrapped` checks that the header serializer preserves the algorithm identifier (`identifier`), not the
      algorithm instance
* Make JWS and COSE signature algorithms provider-based, so that third-party signature schemes work in JOSE and COSE:
    * Add `JwsSignatureAlgorithmProvider` (_Indispensable Josef_) and `CoseSignatureAlgorithmProvider`
      (_Indispensable Cosef_), which decode algorithm identifiers (`decodeFromJws(String)`, `decodeFromCose(Int)`),
      claim the identifier that signers of a `SignatureAlgorithm` emit (`encodeToJws(SignatureAlgorithm)`,
      `encodeToCose(SignatureAlgorithm)`), and parse and encode signature values. One object can implement both and
      the core ASN.1 format providers
    * Add `JwsSignatureValue` and `CoseSignatureValue`, the JWS and COSE forms of a signature value. A `Signature`
      decoded from a JWS or COSE structure retains it as its source representation (`sourceFormat` is no longer
      `<no source>`), so re-encoding it reproduces the received bytes
    * Add `Signum.installJosef()` and `Signum.installCosef()`, which install the built-in providers
      (`IndispensableJwsSignatureAlgorithms`, `IndispensableCoseSignatureAlgorithms`). Every JOSE and COSE lookup
      installs them; call them explicitly before registering your own providers, so that those take precedence
    * Replace `CryptoSignature.rawByteArray` with the extension properties `Signature.joseBytes`
      (`at.asitplus.signum.indispensable.josef`) and `Signature.coseBytes` (`at.asitplus.signum.indispensable.cosef`)
      (**breaking**). They throw `UnsupportedCryptoException` for signatures no provider encodes, such as
      `EcdsaSignature.IndefiniteLength`. ECDSA signatures are never DER-encoded or DER-decoded in JOSE and COSE
    * Decoding an identifier yields the value of the newest provider that decodes it, so a provider can shadow a
      built-in identifier such as `ES256`. Identifiers of MAC, JWE, symmetric, hash and HPKE algorithms cannot be
      taken over. `toJwsAlgorithm()` and `toCoseAlgorithm()` resolve the same way: the newest provider claiming the
      algorithm determines the identifier, and the result is what decoding that identifier yields. A provider that
      only decodes another identifier to an existing algorithm leaves the identifier its signers emit unchanged
    * `JwsSigner` and `CoseSigner` select signers for any registered signature algorithm: the header's algorithm must
      decode to a registered signature algorithm, and signers are matched against what decoding its identifier yields (so a shadow
      of a built-in identifier applies to signing as well). The algorithm must be cryptographically equal to the
      signer's, an ECDSA key must be on a curve both algorithms admit, and an RSA key must meet the minimum size
      (`Signer.isCompatibleWith`)
* Make JWK and COSE key conversion provider-based, so that third-party key types work in JOSE and COSE:
    * Add the AKP key type (RFC 9964 Section 3): `JwkType.AKP` with `JsonWebKey.pub`, and `CoseKeyType.AKP` with
      `CoseKeyParams.AkpParams`. Public keys only: decoding drops `priv` (label `-2`)
    * Add the OKP key type (RFC 8037, RFC 9053 Section 7.2) as a wire format only: `JwkType.OKP` and `CoseKeyType.OKP`
      with `CoseKeyParams.OkpParams`, with JWK and COSE Key thumbprints over `crv`, `kty` and `x`. OKP curves stay
      `JwkCurve.UNKNOWN` and `CoseEllipticCurve.UNKNOWN`, and a provider converts the key. OKP keys no longer decode to
      `JwkType.UNKNOWN("OKP")` and `CoseKeyType.UNKNOWN(1)`, and COSE keeps their parameters. Public keys only: decoding
      drops `d`
    * Add the representation providers `JwkPublicKeyFormatProvider` and `CosePublicKeyFormatProvider`, with the
      built-ins `IndispensableJwkFormats` and `IndispensableCoseKeyFormats` (EC on the built-in curves, RSA), which
      `Signum.installJosef()` and `Signum.installCosef()` register. The newest provider claiming a key wins
    * Add `PublicKey.jsonWebKey` and `PublicKey.coseKey`. `JsonWebKey.toPublicKey()` and `CoseKey.toPublicKey()` retain
      the received JWK or COSE key as source representation, which these return unchanged; otherwise they return the
      providers' encoding, without `kid`
    * Deprecate `PublicKey.toJsonWebKey(keyId)` and `PublicKey.toCoseKey(algorithm, keyId)`: use
      `jsonWebKey.copy(keyId = …)` and `coseKey.copy(algorithm = algorithm ?: coseKey.algorithm, keyId = …)`; unlike
      `toCoseKey`, `copy` does not check that the algorithm fits the key. For a key decoded from a JWK or COSE key,
      they now return the received key with `kid` (and `alg`) replaced, metadata such as `use` or `x5c` included
    * `JsonWebKey.toPublicKey()` and `CoseKey.toPublicKey()` throw `UnsupportedCryptoException` for unsupported and
      malformed keys, with the provider's exception as diagnostic, instead of `IllegalArgumentException` (**breaking**)
    * `JsonWebKey.jwkThumbprint` throws `IllegalArgumentException` for a JWK without a known `kty`, instead of hashing
      the whole JWK (**breaking**)
    * `JsonWebKey.jwkThumbprint` names the hash `sha-256`, as RFC 9278 requires, instead of `sha256`
      (`urn:ietf:params:oauth:jwk-thumbprint:sha-256:…`) (**breaking**): stored thumbprint URIs no longer match, the
      digest after the last colon is unchanged
    * `JsonWebAlgorithm.UNKNOWN` values with the same identifier are equal, so a `JsonWebKey` with an unknown `alg`
      equals its decoded round trip
    * Add the COSE Key Thumbprint (RFC 9679): `CoseKey.coseKeyThumbprint()`, `CoseKey.coseKeyThumbprintUri` and
      `CoseKey.toMinimalCoseKey()`
* COSE: Add `CborRaw`, a read-only, byte-exact view of a single CBOR data item that retains all tags, for data of unknown structure
    * `CborRaw.deserialize()` validates the input strictly (well-formed indefinite lengths, valid UTF-8, bounded nesting); `type`, `tags`, typed accessors, `items()`, `entries()` (order preserved), `get()` and `unwrapEmbedded()` navigate it, and `decodeAs()` hands any part to a typed serializer
    * `CborRaw.tagged()` puts a tag in front of an item, and `CborRaw.embedded()` wraps it as `24(<< … >>)` (the reverse of `unwrapEmbedded()`); both write shortest heads and leave the item unchanged, for top-level values that kotlinx-serialization cannot tag
    * The extension `CborRaw.unwrapEmbeddedOrNull()` unwraps a tag-24 byte string and returns `null` for any other item, for values that may arrive embedded or as they are
    * `CborRaw.ByteStringSerializer` (de)serializes CBOR embedded in a byte string; use it as the payload serializer of typed views such as `CoseSign1`/`CoseMac0`; raw messages also hold their unprotected headers as `CborRaw`
    * `CborRaw.InlineSerializer` (de)serializes a `CborRaw` as the data item itself, for `CborRaw` properties of your own classes and your own serializers; byte-exact under `coseCompliantSerializer`, refused by any other format
* COSE: `coseCompliantSerializer` is a `BinaryFormat` instead of a `Cbor`, and keeps `CborRaw` values embedded in
  structures byte-exact, tags included (**breaking** for code that needs a `Cbor`: configure your own for types without
  `CborRaw`; `CborRaw` values and COSE messages throw a `SerializationException` under a plain `Cbor`, and so does
  decoding a `CoseKey` or `CoseKeySet`)
    * Widen the `serialFormat` and `payloadFormat` parameters of `CoseSign1`, `CoseSign`, `CoseMac0`,
      `CoseHeaderWrapped` and `toTypedPayload` from `Cbor` to `BinaryFormat`
* COSE payload decoding is deterministic (**breaking**):
    * Typed payloads are unwrapped only from a byte string tagged with 24, and are otherwise decoded as they are, instead of trying both. Payloads with trailing bytes are rejected
    * An empty byte string payload no longer decodes to `null`: `null` now means `nil` (a detached payload) only, a `ByteArray` payload is empty, and typed payloads fail to decode
* COSE: Reject integers outside the `Int` range in header labels, content types, algorithms, key types, key operations and curves, instead of silently wrapping values above `Int.MAX_VALUE` to negative numbers or misreading the following item; under `coseCompliantSerializer` this includes integers beyond the `Long` range, which header labels and content types read as wrapped values (2^64−1 as label −1). Unknown algorithm identifiers in headers throw a `SerializationException` instead of a `NoSuchElementException`
* COSE: `CoseKey` decodes like _Indispensable Josef_'s `JsonWebKey`, keeping what it can name and dropping what it cannot model (see "Unknown Values" in the manual):
    * `CoseKey.type` is nullable (**breaking**): an unknown integer `kty` decodes to `CoseKeyType.UNKNOWN` and is written back, a text `kty` to `null`; such keys have no key parameters
    * An unknown or text `alg` keeps its identifier as `CoseAlgorithm.UNKNOWN` and is written back. An `alg` of another family, such as a MAC algorithm on an EC2 key, is kept instead of failing with a `ClassCastException`
    * `CoseKey.operations` is a `Set<CoseKeyOperation>` instead of an `Array` (**breaking**): duplicates merge, and unknown or text values are kept as `CoseKeyOperation.UNKNOWN` and written back
    * An unknown integer `crv` decodes to `CoseEllipticCurve.UNKNOWN` and is written back, a text `crv` to a `null` curve
    * Unknown labels are dropped instead of rejected
    * Private key parameters are dropped and no longer modelled (**breaking**): `d` is removed from `CoseKeyParams.EcKeyParams`, `EcYByteArrayParams`, `EcYBoolParams` and `RsaParams`, without a replacement. This also removes the RSA `d` label, which was -4 instead of RFC 8230's -3
    * Decoding needs `coseCompliantSerializer`; a plain `Cbor` throws a `SerializationException` (**breaking**). Encoding works with any `Cbor`
    * Encoding leaves out absent parameters under every `Cbor` configuration; with `encodeDefaults = true`, it wrote them as `null` before
    * Reject duplicate and tagged labels. Every decoding failure is a `SerializationException`
    * Fix decoding the Base IV (label 5), which failed with "Unsupported COSE key label: 5"
    * Encode RSA `n` and symmetric `k` as byte strings under a plain `Cbor`, too
    * `CoseKey.toSymmetricKey()` throws `UnsupportedCryptoException` instead of `IllegalArgumentException` for a missing or unknown `alg` and for one that is no symmetric encryption algorithm, including the MAC algorithm of keys from `CoseKey.forMacKey` (**breaking**)
    * `CoseKey.fromDid` sets the DID as `kid`, as `JsonWebKey.fromDid` does
    * A key decoded before the provider of its `alg` is registered, such as an AKP key before `Signum.installCosefMlDsa()`, keeps `CoseAlgorithm.UNKNOWN`, and `toPublicKey()` throws `UnsupportedCryptoException`; decode it again after registration
* COSE: Add `CoseIdentifier` (`int / tstr`), for algorithm and key operation identifiers and for header labels, `CoseAlgorithm.identifier` and `CoseKeyOperation.identifier`. Deprecate `CoseKeyOperation.value` and `coseValue` on the root `CoseAlgorithm`, which throw `UnsupportedCryptoException` for a text identifier; the known algorithm families keep `coseValue`
* COSE: Add `CoseKeySet` (COSE_KeySet, RFC 9052 Section 7). A key with an unknown `kty` stays in the set, with a `CoseKeyType.UNKNOWN` or `null` `type`, a malformed key fails the whole set, and an empty set decodes
* COSE: `CoseKeyTypeSerializer` throws `SerializationException` instead of `IllegalArgumentException`
* COSE: Make `CoseAlgorithm.HPKE`, `CoseAlgorithm.HPKE_KE` and their objects (`HPKE_0` … `HPKE_7`, `HPKE_0_KE` … `HPKE_7_KE`) `@Serializable` with `CoseAlgorithmSerializer`, like the other algorithm objects
* COSE header parameters:
    * Add `x5t` (RFC 9360) as `CoseHeader.certificateHash`, with `CoseCertificateHash`, using the new `CoseAlgorithm.Hash` (with `WellKnownDigest.toCoseAlgorithm()`)
    * Add `x5u` (RFC 9360) as `CoseHeader.certificateUrl`
    * Add `CWT Claims` (RFC 9597) as `CoseHeader.cwtClaims`
    * Rename `CoseHeader.criticalHeaders` to `crit`, after `JwsHeader`, and change it to a non-empty `List<CoseIdentifier>`, as defined in RFC 9052 (**breaking**)
    * Rename `CoseHeader.kid` to `keyId`, after `JwsHeader`; a deprecated extension `CoseHeader.kid` keeps reading code compiling
    * Add `CoseHeader.Labels` with the labels of the header parameters
    * `X5ChainSerializer`, `CriticalHeadersSerializer` and the content type throw `SerializationException` for malformed values; `X5ChainSerializer` reads a single certificate or a chain by its item type
    * Change `CoseHeader.contentType` to `CoseContentType`, a media type or a CoAP content format, as defined in RFC 9052 (**breaking**)
* `InstantLongSerializer`: Decode every NumericDate representation allowed by RFC 7519 and RFC 8392
    * JSON: any JSON number, including fractions and exponents (e.g. `1700000000.5`, `1.7e9`); previously only integers (and integer mantissas with exponents) were accepted
    * CBOR: half-, single- and double-precision floats in addition to integers
    * Fractional seconds are retained when decoding; encoding still produces whole seconds
    * Non-finite and out-of-range values are rejected with a `SerializationException`
    * The deprecated `at.asitplus.signum.indispensable.cosef.InstantLongSerializer` now delegates to `at.asitplus.signum.indispensable.io.InstantLongSerializer`
* Retire `EphemeralKey` (**breaking**): use `Signer.Ephemeral` instead
* Remove `KmmResult` wrappers from key and algorithm conversions (including specialized-key and JCA conversions), signer and verifier creation, verification, private-key export, signing certificates and CSRs, digests, MACs, key derivation, key agreement, JOSE and COSE codecs, and encryption and decryption (**breaking**). These APIs return values directly and throw on failure. Remove the corresponding `getOrThrow()` calls.
* Compile with Kotlin's return value checker (`-Xreturn-value-checker=full`) instead of relying on `KmmResult`: Signum's API is marked must-use, and functions whose result may be ignored, such as `SignatureVerifier.verify` and `CertificationRequest.verify`, carry `@IgnorableReturnValue`. Enable `-Xreturn-value-checker=check` in your build to get warnings for ignored results
* Change `Base64Strict` and `Base64UrlStrict` to no longer be lenient during de-/encoding: decoding rejects whitespace (**breaking**)
* Extend provider contracts for custom curves, ECDH and signature verification. Allow external symmetric and asymmetric encryption algorithm types with their own operations.
* Reshape the core data types (**breaking**; deprecated typealiases remain where noted):
    * `CryptoPublicKey`, `CryptoPrivateKey` and `CryptoSignature` become the interfaces `PublicKey`, `PrivateKey` and `Signature`, with `EcdsaPublicKey`/`RsaPublicKey`, `EcdsaPrivateKey`/`RsaPrivateKey` and `EcdsaSignature`/`RsaSignature` in `at.asitplus.signum.indispensable.sign` (deprecated typealiases remain). `Signature` is no longer kotlinx-serializable (`CryptoSignatureSerializer` is removed)
    * `SignatureAlgorithm` moves to `at.asitplus.signum.indispensable.sign`, `Digest` to `…indispensable.digest`, and `HMAC` and `MessageAuthenticationCode` to `…indispensable.mac`, without aliases
    * `SignatureAlgorithm.ECDSA`/`.RSA` become `EcdsaAlgorithm`/`RsaAlgorithm` in `at.asitplus.signum.indispensable.sign` (deprecated typealiases and `ECDSAwithSHA*`/`RSAwithSHA*` constants remain); `RSAPadding` (signatures) becomes `RsaAlgorithm.Padding`
    * Remove `X509SignatureAlgorithm`, `X509SignatureAlgorithmDescription` and `DataIntegrityAlgorithm`. Use `SignatureAlgorithm` directly, with `.asn1` and `SignatureAlgorithm.fromAsn1(…)`
    * `Digest`, `HMAC`, `HKDF` and `PBKDF2` are no longer enums; `Digest` is an interface with `WellKnownDigest` for the built-ins, and `MessageAuthenticationCode` and `KDF` are open interfaces. Constants such as `Digest.SHA256`, `HMAC.SHA256` and `HKDF.SHA256` still compile, but `values()`, `ordinal` and exhaustive `when` are gone
    * `ECCurve` is an interface (built-ins via `ECCurve.SECP_256_R_1` etc.). The point API of the sealed class `ECPoint` moves to `ShortWeierstrassCurve.Point`, and `ECPoint` is removed
    * `SymmetricEncryptionAlgorithm<A, I, K>` becomes `SymmetricEncryptionAlgorithm<A, I>`, and `SymmetricKey` and `SealedBox` take the algorithm type as their only type parameter; `KeyType` has been removed, from [#401](https://github.com/a-sit-plus/signum/pull/401) (thanks to [@kyay10](https://github.com/kyay10))
    * Remove `CryptoException`; `UnsupportedCryptoException` now extends `UnsupportedOperationException` and `CryptoOperationFailed` extends `RuntimeException`
    * PKCS#1, SEC1 and PKCS#8 encodings move behind `.asn1` and `fromAsn1` (e.g. `RsaPublicKey.fromAsn1.PKCS1(…)`, `rsaKey.asn1.pkcs1`, `EcdsaPrivateKey.fromAsn1.SEC1(…)`, `ecKey.asn1.sec1`), replacing `fromPKCS1encoded`, `pkcsEncoded`, `asPKCS1`, `FromPKCS1`, `asSEC1`, `FromSEC1`, `asPKCS8` and `FromPKCS8`. The `encodeCurve` and `encodePublicKey` flags of EC private keys are removed, and so are `CryptoSignature.x509Encoded` and `fromX509Encoded`
    * JCA conversions return values directly: `toCryptoPublicKey()` and `toCryptoPrivateKey()` on JCA keys become `toPublicKey()` and `toPrivateKey()` (deprecated aliases remain), and the `getJcaPublicKey()` and `fromJcaPublicKey(…)` aliases are removed
* Certificates and CSRs (**breaking**):
    * New module `indispensable-pkix` with typed certificate extensions, general names, X.500 attributes, trust anchors, trust stores and certificate validation interfaces. Call `Signum.installPkix()` to decode these into their typed classes; otherwise, they are retained as generic values
    * Decode PKIX `OtherName` values through ordered provider dispatch, and retain unrecognized ASN.1 values as generic DER data
    * `X509Certificate` becomes `Certificate`, `Pkcs10CertificationRequest` becomes `CertificationRequest`, `Pkcs10CertificationRequestAttribute` becomes `CsrAttribute` and `X509CertificateExtension` becomes `CertificateExtension`
    * `TbsCertificate` takes a `BigInteger` serial number, a `SignatureAlgorithm`, `Name`s instead of lists of `RelativeDistinguishedName`s, `Instant` validity and a `PublicKey`; `TbsCertificationRequest` takes a `Name` and a `PublicKey`, and has a convenience constructor for requested extensions
    * Add `Name.commonNames` to read the common names of a distinguished name
    * `toString()` of `Name`, `RelativeDistinguishedName` and text attributes (`TextAttributeTypeAndValue`) returns the
      RFC 4514 string that `fromString` parses, instead of a debug form. Compare names with `equals`, not by these
      strings
    * Add `Certificate.findExtension<T>()` to look up a typed extension
    * Match distinguished names as RFC 5280 Section 7.1 prescribes: `RelativeDistinguishedName` and `Name` equality
      and hash codes use the `caseIgnoreMatch` string preparation of RFC 4518 (full case folding, NFKC, removal of
      invisible characters, insignificant spaces) for every attribute type with a text value, whatever its string
      type. Before, only attribute types with a known provider were case-folded, and every space counted
      (**breaking**: names that differed only in this way are equal now). The tables are those of Unicode 17.0.0
      instead of Unicode 3.2, and case folding with NFKC is Unicode's `NFKC_Casefold`, which also ignores
      default-ignorable characters such as the Hangul fillers: deliberate deviations from RFC 4518 that the KDoc of
      `RelativeDistinguishedName.equals` explains
    * Reject an RDN that repeats an attribute type also when the attributes are identical (`L=a+L=a`), whether parsed
      or decoded. Before, identical attributes merged into one, and the RDN decoded as `L=a`. Repeating a type is
      valid under RFC 5280; rejecting it is a deliberate deviation, explained in the KDoc of
      `RelativeDistinguishedName`
    * Stop packaging `CaseFolding.txt` into the artifacts; the Unicode licence ships as `Unicode.LICENSE.txt`
    * Distinguished name strings: resolve hex-pair escapes (`\C3\A4` is `ä`, as UTF-8 per RFC 4514 Section 2.4) instead
      of keeping them as literal text, and accept the legacy `OID.` prefix on dotted attribute types (`OID.2.5.4.3=…`).
      Trim only SPACE around values: other space characters belong to the value, so `CN=\u00A0#41` is the text
      `\u00A0#41`, not a hexstring. `Name.toString()` writes every character of a value back, so that parsing the
      string gives the same text: it keeps runs of spaces and other space characters, and writes control characters
      such as TAB as hex pairs, instead of turning all whitespace into single spaces
    * X.500 attribute values without well-defined text stay opaque and compare by their exact encoding: TeletexString,
      GeneralString, GraphicString, VideotexString and invalid content (malformed UTF-8, BMPString or UniversalString,
      bytes above 0x7F in an ASCII string type). Previously their lossy decoding made different values compare equal.
      Such values decode as `AttributeTypeAndValue.Unknown` and are written as `#` hexstrings (**breaking** for
      TeletexString values, which decoded as text before)
    * `Certificate.toJcaCertificate()` returns the JCA certificate directly, and `toKmpCertificate()` is defined on `java.security.cert.Certificate`
    * Remove `X509Certificate.decodeFromByteArray` (use `Certificate.fromAsn1`), `rawTbsCertificate`, `rawSignatureAlgorithm`, `rawSignature`, `decodedSignature` and `decodedPublicKey`. `TbsCertificate.extensions` is non-null (empty if absent), and `issuerUniqueID` and `subjectUniqueID` are `ByteArray`s. Decoding rejects certificates whose outer signature algorithm differs from the TBS certificate's
    * Remove `SubjectAltNameImplicitTags`, `Asn1BitStringSerializer` and `ListSerializerTemplate`
* Signing and verification (**breaking**):
    * Signing and verification types (`Signer`, `SignatureResult`, `SignatureInput`, `verifierFor`, `signerFor`, `makeVerifier`, signing of `TbsCertificate`s and `TbsCertificationRequest`s) move from Supreme to `at.asitplus.signum.indispensable.sign`; deprecated typealiases remain in Supreme for `Signer`, `SignatureResult`, `UserInitiatedCancellation` and `UnlockFailed`. Supreme's `Verifier` becomes `SignatureVerifier`, without an alias
    * `Signer.sign(ByteArray)` and `sign(Sequence<ByteArray>)` become extension functions (import `at.asitplus.signum.indispensable.sign.sign`). The `SignatureResult` helpers `signatureOrNull`, `isSuccess`, `asKmmResult()`, `modify` and `FromException` are removed
    * Remove `SignatureResult.Error`: unexpected signing failures are thrown. `UserInitiatedCancellationReason` becomes `UserInitiatedCancellation`
    * `exportPrivateKey()` is only available on `Signer.WithExportableKey`
    * Remove `PlatformVerifier`, `KotlinVerifier`, their configuration and `Signer.makePlatformVerifier`; verifiers are selected through providers and configured with `VerifierConfiguration`, and `platformVerifierFor` is a deprecated alias of `verifierFor`
    * Digest, MAC, KDF and key-agreement operations move from Supreme to `at.asitplus.signum.indispensable.digest`, `.mac`, `.kdf` and `.agree`
    * `Signer.Ephemeral`, `Signer.WithExportableKey.exportPrivateKey`, `SignatureVerifier.verify`, `SignatureInput.convertTo`, `digest`, `mac`, `ECDH.Ephemeral` and the HPKE operations are now `suspend` (signing of `TbsCertificate`s and `TbsCertificationRequest`s, `deriveKey` and `keyAgreement` already were)
    * DSL types move to `at.asitplus.signum.dsl`, and the DSL accessors (`ec`, `rsa`, `hardware`, `purposes`, …) are extension properties that need to be imported from there
    * `Signum.installSupreme()` must be called before using any Supreme operation
    * `JKSProvider` records the `digests` of a new EC or RSA key in a non-critical extension of its self-signed certificate (OID `JKSProvider.SUPPORTED_DIGESTS_EXTENSION_OID`), and signers for the key pick their digest from them, as on Android and iOS: a configured digest must be recorded, and without one the signer uses the only recorded digest (the curve's native digest for a default EC key, SHA-256 for a default RSA key) instead of always SHA-256 (**breaking**). Keys without the extension keep SHA-256 as the default
    * `JKSProvider` is now also available on Android
    * Fix ECDSA verification on JVM, Android and iOS accepting zero-padded IEEE P1363 signatures (e.g. a curveless COSE
      `ES256` signature with 33-byte scalars): every built-in ECDSA verifier now throws `InvalidSignature` for an
      `EcdsaSignature.DefiniteLength` whose scalar length differs from the key curve's, and for an
      `EcdsaSignature.IndefiniteLength` whose scalars do not fit the curve. The Kotlin verifier threw
      `IllegalArgumentException` in these cases
    * Reject RSA signatures that are not exactly as long as the modulus (RFC 8017 Section 8.2.2) with `InvalidSignature`
      in the JVM, Android and iOS verifiers, instead of relying on the platform API (whose JCA providers threw their own
      exception types)
* Add the `@SignumInternals` opt-in for declarations that are only public for technical reasons
* Remove `JsonWebKey.fromIosEncoded`, `CoseKey.fromIosEncoded` and the deprecated `at.asitplus.signum.indispensable.josef.io.InstantLongSerializer`
* Provider selection and algorithm extensibility:
    * Try the next provider after a null result or a non-fatal failure (digest and MAC lookup stop once the input iterator has been obtained). Collect failures in lookup order on exhaustion, identify requests by type, and render opaque values using type metadata only. `UnsupportedCryptoException` opts out of coroutine stack-trace recovery, so the collected failures stay attached when it crosses coroutine boundaries.
    * Provider registration must not race with provider lookups
    * Route typed SPKI conversion for non-built-in EC curves through registered public-key codecs
    * Select ECDH-capable provider results for ephemeral ECDH and private-key agreement. Fall back to the built-in NIST JCA mapping when registered providers decline.
    * Add `SignatureAlgorithm.equalsCryptographically` and `cryptographicHashCode`, which ignore format-specific metadata such as an ECDSA required curve. Certificates and CSRs compare and hash their signature algorithms this way, so values signed with a curve-bound signer equal their decoded X.509 form, and decoded `TbsCertificate`s can be signed and verified with curve-bound signers and verifiers
    * Preserve unsupported PKCS#8 as byte-exact `PrivateKey.Unknown` values, and unsupported SubjectPublicKeyInfo as `PublicKey.Unknown`, instead of throwing (**breaking**)
    * Add `JavaKeyStoreOperationsProvider` (with `suspend` `createKeyPair` and `getJKSSigner`) for further key types in `JKSProvider`. JKS publishes an alias after key creation and signer resolution succeed, and concurrent creates for the alias preserve the first successful entry.
* Remove `entries` from open types (**breaking**): providers add algorithms at any time, so a list of all known values
  cannot be complete. Decode identifiers or use the constants instead
    * Remove `Enumerable` and `Enumeration`, and `entries` on `SignatureAlgorithm`, `EcdsaAlgorithm`, `RsaAlgorithm`,
      `RsaAlgorithm.Parameters`, `Digest`, `ECCurve`, `MessageAuthenticationCode`, `SymmetricEncryptionAlgorithm` and
      all JOSE and COSE identifier types. The closed built-in sets keep `entries`: `WellKnownDigest.entries` and
      encryption `RSAPadding.entries`
    * Remove `ECCurve.withOid`, `ECCurve.valueOf` and `ECCurve.of(bits)`; there is no public curve lookup. A curve is
      a type of its own, carried by key representation providers
    * Remove `ECCurve.jwkName`, `ECCurveSerializer` and `ECPointSerializer`; curves and points are no longer kotlinx-serializable. `indispensable-josef` serializes the JWK `crv` member itself
    * Make the constructors of the AES algorithm families internal; use the constants
    * `BlockCipher.ModeOfOperation` no longer exposes enum-like API (`entries`, `values()`, `valueOf()`, `ordinal`, `name`)
* Harden decoding of untrusted input:
    * Reject EC coordinates that do not fit the curve's coordinate length or are not smaller than the field modulus in
      `fromUncompressed` and `fromCompressed`, instead of reducing them. Leading zero bytes up to twice the coordinate
      length still decode
    * Reject ECDSA signature scalars longer than `EcdsaSignature.MAX_SCALAR_BYTES` (128) in DER and curve-less P1363
      decoding, before bignum conversion
    * Reject EC private scalars outside `[1, n)` on every curve, built-in ones included, and SEC1 private keys longer
      than the curve's order
    * Range-check RSA private key components before the CRT consistency checks
    * Reject certificate serial numbers longer than 128 octets when decoding (construction keeps the RFC 5280 limit of
      20 octets)
    * HPKE: `DHKEM.DeserializePrivateKey` requires exactly `Nsk` bytes
    * Check nonce and authentication tag lengths when loading a sealed box with `sealedBox.withNonce(…).from(…)`.
      On iOS, a malformed GCM or ChaCha20-Poly1305 nonce no longer aborts the process
* Symmetric encryption:
    * Reject a zero-length authentication tag in `CBC.HMAC.Custom` (**breaking**)
    * Require dedicated MAC keys of at least 128 bits (`MIN_MAC_KEY_BYTES`) in `keyFrom` and `randomKey(macKeyLength)`
      (**breaking**)
    * Compare encrypt-then-MAC authentication tags in constant time
* HPKE: document that `HPKE.Context` is not thread-safe, and keep the sequence number unchanged when the message limit
  is reached
* JOSE: build the signing inputs of a `JwsGeneral` per index on access instead of copying the payload for every
  signature on decoding
* JOSE: every failure while decoding a typed JWS (`typed()`, `JwsCompact<H, P>(…)` and friends) or a JOSE structure is
  a `SerializationException`; `UnsupportedCryptoException` passes unchanged. `JwsGeneral.Raw` without signatures
  fails with `SerializationException`
* JOSE: `JweHeader.equals` and `hashCode` no longer use the derived `publicKey`, so comparing headers never decodes a
  did:key `kid`
* did:key: reject input longer than `PublicKey.MAX_DID_KEY_LENGTH` (8192 characters) before base58 decoding
* did:key: drop the non-standard multicodec prefixes `0x1290`, `0x1291`, `0x1292` and `8`, which Signum 2.x/3.x wrote
  for EC keys (**breaking**). Such keys no longer decode; the official P-256/P-384/P-521 codecs accept compressed and
  uncompressed points
* ASN.1 conversion boundary: an `UnsupportedCryptoException` raised while converting to or from an ASN.1 model passes
  unchanged instead of becoming an `Asn1Exception` (**breaking**). Fatal errors are no longer wrapped
* `TransformingSerializerTemplate` wraps failures of the parent serializer, too, and passes fatal errors and
  `UnsupportedCryptoException` unchanged
* COSE: reject CBOR integers beyond the `Long` range wherever a `Long` is read, instead of letting kotlinx wrap them
  to negative values (a COSE algorithm of 2^64 - 7 read as ES256, a NumericDate of 2^63 as the distant past); `ULong`
  keeps its full range
* COSE: check header labels with hash sets, so that validating a header with many labels takes linear time
* PKIX: decode `keyUsage` only from a canonical BIT STRING (at most 7 unused bits, zero padding); otherwise the
  extension stays `CertificateExtension.Unknown`
* PKIX: reject duplicate extension OIDs in a CSR `ExtensionRequest`, as certificates do
* PKIX: cap `DNSName` at `DNSName.MAX_LENGTH` (2048) characters and labels at `DNSName.MAX_LABEL_LENGTH` (255), and
  probe only short names for being an IP address
* PKIX: an `iPAddress` in `SubjectAlternativeName` and `IssuerAlternativeName` must be a plain 4- or 16-octet address
  (**breaking**); the address-plus-mask form remains valid in name constraints
* PKIX: a `CertificateExtensionProvider` result must carry the wire's `oid` and `critical`; a mismatch falls through to
  the next provider and finally to `CertificateExtension.Unknown`, and the encoder checks the same (**breaking** for
  providers that normalize OIDs or drop `critical`)
* PKIX: `TbsCertificationRequest.extensions` rethrows why no provider could interpret the extension request, as an
  `UnsupportedCryptoException`
* PKIX: `EDIPartyName(X509GeneralName.EdiParty)` throws `Asn1Exception` instead of `ClassCastException` when no
  decoder accepts the name
* `RsaPublicKey` requires an odd modulus, an odd exponent and `3 ≤ e < n`, and its `Asn1Integer` constructor throws
  `IllegalArgumentException` for non-positive values instead of `ClassCastException` (**breaking**)
* RSA-PSS parameters require the trailer field 1 and a salt of at most `PssPadded.MAX_SALT_LENGTH` (1024) bytes
* `AndroidKeystoreAttestation` requires a non-empty certificate chain
* PEM decoders with an alternative format (RSA and EC public keys, private keys) dispatch on the PEM label instead of
  the text of an exception; `Asn1Decoders.WithPEM` gains `acceptsPemLabel` (**breaking** for own implementations)
* JOSE: `JsonWebKey.jwkThumbprint` throws `IllegalArgumentException` when a required member is missing, instead of
  hashing an incomplete key
* COSE: reject tagged values in a `COSE_Key`, as tagged labels already are
* Providers: a signer from `signerFor`, the signer used for in-memory key agreement and a verifier from `verifierFor`
  must hold the requested key and algorithm; otherwise it counts as a failure of its provider, and the next one is
  tried. The typed `EcdsaAlgorithm.signerFor` and `RsaAlgorithm.signerFor` throw `UnsupportedCryptoException` instead of
  `ClassCastException`
* Providers: `digest()` and `mac()` throw `IllegalStateException` when a provider returns a value that is not
  `outputLength` long
* Unknown values (`CertificateExtension.Unknown` and friends) build their lookup failure only when it is accessed, so
  they no longer retain every provider's exception
    * `decodeWith` and `asn1DecodersWith` hand the unknown-value constructor the lookup failure as a function,
      `() -> UnsupportedCryptoException` (**breaking** for representation providers that build unknown values)
* Verification: a JCA `SignatureException` and a signature value of a certificate or CSR that cannot be parsed are
  reported as `InvalidSignature`
* `Signer.sign(TbsCertificate)` and `Signer.sign(TbsCertificationRequest)` throw `IllegalArgumentException` instead of
  `Asn1StructuralException` for a mismatched algorithm, curve or key (**breaking**)
* iOS: a cancelled or failed unlock during key agreement and `trySetupUninterruptedSigning` throws `UnlockFailed`, as
  signing already did
* Decoding no longer parses received certificates: JOSE `x5c` (`JwsHeader`, `JweHeader`, `JsonWebKey`) and
  `AndroidKeystoreAttestation.certificateChain` are `List<ByteArray>`, `SelfAttestation.certificate` is a `ByteArray`,
  all DER as received. Equality compares the bytes (**breaking**)
    * Add `CertificateChain(encoded)`, which parses a chain through the registered providers
    * Add `EncodedCertificateChainBase64Serializer` and `EncodedCertificateChainBase64UrlSerializer`
    * `SelfAttestation` and `AndroidKeystoreAttestation` are no longer data classes; `AndroidKeystoreAttestation` no
      longer takes a `CertificateChain` (**breaking**)
* Manual: document what decoding and verification throw ("Failures"), what decoding guarantees for untrusted input and
  what is left to the application ("Decoding Untrusted Input"), where PKIX decoding is strict and where it is lenient,
  that registered providers are trusted code, that JOSE decodes base64url leniently, and that HPKE contexts are not
  thread-safe. `coseCompliantSerializer` states its protection against CBOR bombs as a contract
* COSE: `coseCompliantSerializer` rejects `Int`, `Short` and `Byte` values outside their range instead of letting them
  wrap (2^32 - 7 read as -7); `UInt`, `UShort` and `UByte` take their unsigned range
* COSE: `coseCompliantSerializer` and `CborRaw.deserialize` reject maps that hold a key twice, at any depth
  (RFC 8949 Section 5.6), and an element with a `@CborLabel` no longer decodes from a text key with its serial name,
  which let an unprotected `"typ"` stand in for a protected `16`. Re-encoding many received `CborRaw` values takes
  linear instead of quadratic time
* Base64url: received base64url must be canonical and unpadded (**breaking**). Compact JWS and JWE,
  `ByteArrayBase64UrlSerializer` and `ByteArrayBase64UrlNoPaddingSerializer` (JWS JSON members, JWK and JOSE header
  members, iOS attestations) reject the standard alphabet's `+` and `/`, padding, whitespace and nonzero trailing bits.
  `JweEncrypted.deserialize` no longer strips such characters. Add `String.decodeBase64UrlStrict()`, which these use
* JOSE and iOS attestation: headers, string payloads and `clientDataJSON` that are not valid UTF-8 fail to decode with
  `SerializationException` instead of decoding with U+FFFD replacement characters
* iOS: AES-ECB and AES-CBC decryption checks PKCS #7 padding in constant time and rejects empty input with
  `IllegalArgumentException` instead of crashing with `ArrayIndexOutOfBoundsException`; `ECB_NOPADDING` handles empty
  input
* PKIX: unescaping distinguished names no longer boxes bytes, and policy tree queries collect into one set instead of
  one per level
* The provider registry (`ServiceLoader`) is copy-on-write: lookups no longer write, so lookups and registrations on
  several threads at once can no longer lose registered providers. `load()` returns the providers registered at the
  time of the call
* did:key: `PublicKey.fromDid` rejects a fragment that names anything but the key itself, and its KDoc documents that
  it accepts any multibase encoding, while `didEncoded` writes base58btc. `JsonWebKey.fromDid` and `CoseKey.fromDid`
  set the canonical did:key as `kid`, whatever spelling they received
* PKIX: matching names puts combining marks in canonical order in O(n log n) instead of O(n²) time. The authority
  certificate serial number, `GeneralSubtree` minimum and maximum, and notice numbers longer than 128 octets fail to
  decode, like an oversized serial number, so the extension or qualifier falls back to unknown. Add
  `Asn1Integer.toBigInteger(maxOctets)` for such bounded conversions
* Manual: a warning to work with semantic types rather than wire models
* JOSE: decoding a JWS fails if the header model does not keep a received `crit`, which would hide it from the
  recipient's check (**breaking** for header models that mark `crit` as `@Transient`: serialize it). The manual's
  examples serialize `crit`
* JOSE: `JweHeader` models `crit` and `zip` (`compression`), and `JweEncrypted.deserialize` validates `crit` as for
  JWS instead of dropping both
* JOSE: `JsonWebKey.toPublicKey()` throws `UnsupportedCryptoException` if the leaf certificate of the key's `x5c`
  holds a different key or does not parse (RFC 7517 Section 4.7)
* JOSE: `jwkThumbprint` and `toMinimalJsonWebKey()` use canonical members (full-length EC coordinates, RSA integers
  without leading zero octets), so padded encodings of a key no longer change its thumbprint
* JOSE: `JwsFlattened.Raw.signatureInput` is built on first access, so expanding a general JWS into flattened views no
  longer encodes the payload once per signature
* COSE: a COSE_Sign signature without `alg` takes the body's `alg` only from the body's protected bucket, which a
  signature covers, never from its unprotected bucket. The KDoc of `CoseSign.Raw.typed` no longer claims that body and
  signatures must not share a parameter: they are separate layers (RFC 9052 Section 3)
* Reject raw input longer than the curve's native digest (32, 48 or 64 bytes) for digest-less ECDSA
  (`EcdsaAlgorithm` with `digest = null`) when signing and verifying, on every platform, instead of ignoring the excess
  bytes, which every signature then also covered
* Reject a sealed box whose algorithm differs from the key's when decrypting with an encrypt-then-MAC key, as the other
  `decrypt` overloads already did
* HPKE: `DHKEM_P521_HKDF_SHA512` reports `Npk` and `Nenc` as 133 bytes (was 132). The manual and `DeserializePublicKey`
  document that decoding also accepts compressed points, while _Supreme_ always produces uncompressed ones
* JOSE: decoding a JWS whose protected header is an empty object and `JweEncrypted.deserialize` throw
  `SerializationException` like all other decoding failures
* `EcdsaPrivateKey.WithPublicKey(privateKey, curve)` derives the public key once instead of twice. The manual and the
  KDoc of the scalar multiplication state that deriving it is not constant-time
* scrypt: reject parameters whose `128 * blockSize * parallelization` or `128 * blockSize * cost` overflows an `Int`,
  instead of silently deriving a weaker key
* Keep secrets out of `toString()`: `RsaPrivateKey.Parameters`, `RsaPrivateKey.PrimeInfo`, `CoseKeyParams.SymmKeyParams`
  and the `k` member of `JsonWebKey` render redacted
* Require the `SecretExposure` opt-in wherever private or secret key material leaves a key (**breaking**):
  `PrivateKey.asn1`, `RsaPrivateKey.asn1`, `EcdsaPrivateKey.asn1`, the raw components of `RsaPrivateKey` and
  `EcdsaPrivateKey` (`privateKey`, `privateKeyBytes`, `prime1`, …), `MlDsaPrivateKey.seed` and `expandedKey`,
  `MlDsaPrivateKeyChoice.of`, `jsonWebKeyBytes`, and `toJsonWebKey` / `toCoseKey` on a `SymmetricKey`. Add
  `@OptIn(SecretExposure::class)` at the call site; decoding needs no opt-in
* Require the `HazardousMaterials` opt-in for `innerCipher` of encrypt-then-MAC algorithms and for
  `RSAPadding.entries` / `RSAPadding.fromString`, which hand out unauthenticated CBC and PKCS#1 v1.5 or unpadded RSA
  (**breaking**)
* Dependency Updates:
    * Kotlin 2.4.21
    * KmmResult 2.0.0
    * Bouncy Castle 1.87
    * multibase 1.4.1
    * kotlinx.serialization 1.13.0
    * kotlinx.io 0.9.3
    * bignum 0.4.0
    * New: awesn1 0.11.0; cidre 0.4.0 and uri-kmp 0.0.21 (API dependencies of `indispensable-pkix`)
* COSE messages modeled after _Indispensable Josef_ (**breaking**), building on PRs [#506](https://github.com/a-sit-plus/signum/pull/506) and [#507](https://github.com/a-sit-plus/signum/pull/507) (thanks to [@StjepanovicSrdjan](https://github.com/StjepanovicSrdjan))
    * `CoseHeader` is an interface. Applications define one annotated model per header, covering both buckets; reusable `X5ChainSerializer` and `CriticalHeadersSerializer` handle special properties. `EmptyCoseHeader` is the header without parameters
    * Add `CoseHeaderWrapped<H>`, mirroring `JwsHeaderWrapped`: a header with the labels placed in the unprotected bucket (`unprotectedLabels`); `fromParts` decodes the union of received buckets
    * Add raw messages `CoseSign1.Raw`, `CoseMac0.Raw` and `CoseSign.Raw` (with `CoseSign.SignatureRaw`), which hold unprotected headers as `CborRaw`. `Raw(bytes)` (accepting an outer COSE tag) and `encodeToByteArray()` round-trip to equal messages: protected headers, payload and signatures or tag stay verbatim, unprotected headers are written as received, unprotected parameters no model declares included; `getPayload()` decodes the payload
    * Add the sealed base `CoseRaw` of the raw messages, with `CoseRawSerializer`, which picks the message type by its outer tag and rejects untagged messages, and `CoseSign1.CBOR_TAG`, `CoseMac0.CBOR_TAG` and `CoseSign.CBOR_TAG`
    * Add typed views `CoseSign1<H, P>`, `CoseMac0<H, P>` and `CoseSign<H, S, P>` with the sealed base `CoseTyped`, created with the `typed()` extensions on raw messages (import `at.asitplus.signum.indispensable.cosef.typed`, as in _Indispensable Josef_) or `CoseSign1<H, P>(bytes)` etc., and `CoseTypedSerializerTemplate` for their serializers. Typed views decode their signatures eagerly, serialize through their raw message and print as it
    * Decoding a message (`Raw(bytes)`, the message serializers, `typed()`, `CoseHeaderWrapped.fromParts`, `getPayload`) fails with a `SerializationException` that carries the original exception as its cause, also for exceptions from your own header and payload serializers; an `UnsupportedCryptoException` passes unchanged. `CoseSign.Raw` rejects a COSE_Sign without signatures (RFC 9052 Section 4.1)
    * Messages are written untagged, as in 3.x; `encodeToByteArray(tagged = true)` writes the outer COSE tag, `CoseRawSerializer` always writes it, and a `@ValueTags` property adds it to an embedded message that lacks it
    * Received messages retain no copy of the input: decoding parses it in place and keeps only the parts, and every `CborRaw` owns exactly its own bytes
    * Their serializers round-trip the same way under `coseCompliantSerializer`, top-level or embedded in another serializable class, and accept and reject exactly what `Raw(bytes)` does. Under any other format, including a plain kotlinx `Cbor`, they throw a `SerializationException` naming `coseCompliantSerializer`
    * Add `CoseSigner` (`sign1`, `sign`) and `CoseMacCreator` (`mac0`), taking a header with `unprotectedLabels` or a `CoseHeaderWrapped`; `COSE_Sign` keeps ordered signatures, separate body and signature headers, and one serialized payload. Like `JwsSigner`, `CoseSigner` selects among same-algorithm signers by key ID and rejects a signer without a COSE signature algorithm at construction with `UnsupportedCryptoException` (generic `ES256` accepts SHA-256 ECDSA keys on any curve, as RFC 9053 Section 2.1 defines it, unlike JWS `ES256`), and both require explicit processing of the encoded `crit` labels (`processCritical`)
    * Retain received protected/payload bytes for authentication and typed reserialization, including detached versus attached-empty payloads, instead of re-encoding the parsed header as `CoseSigned`/`CoseMac` did. Typed payload creation keeps the tag-24 policy
    * Authenticate an empty protected header received as an empty map (`h'A0'`) as the zero-length byte string, as RFC 9052 Sections 3 and 4.4 and the cose-wg examples do, and keep the `h'A0'` on the wire ([#570](https://github.com/a-sit-plus/signum/issues/570))
    * Check both buckets over all labels, including undeclared ones: reject duplicate labels, bucket overlaps, non-protected or dangling `crit` references, `IV` with `Partial IV`, algorithm/curve/key-ID mismatches, and unprocessed critical parameters before signing
    * Add `CwtClaims` for application-owned CWT claim sets, and `CwtClaimKeys` with the keys of the IANA CWT claims and confirmation methods
    * Add `CwtAudienceSerializer` for `CwtClaims.audience`, a `List<String>?` (`CborWebToken.audience` was a `String?`): it reads both RFC 8392 forms of `aud`, an array or a single text string, and writes a single audience as a text string
    * Remove the legacy signed/MAC factories, `CoseSigned`, `CoseMac`, `CoseBytes`, `CoseInput`, `CoseHeaderSerializer`, `CoseSignedSerializer` and `CoseMacSerializer` (use `CoseTypedSerializerTemplate`), and `CborWebToken` (implement `CwtClaims` in your own claim set). See the [migration guide](https://a-sit-plus.github.io/signum/migration/#cose-indispensable-cosef)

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

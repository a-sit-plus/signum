# Extensibility

Signum is designed to let external libraries extend its functionality, adding new algorithms and implementations that seamlessly integrate into it.
This document describes the process for library developers.

!!! tip
    Want to see it all at work? [Bring your own signature scheme](examples.md#bring-your-own-signature-scheme) builds a complete scheme step by step, and
    [Signum on the web with cryptography-kotlin](examples.md#signum-on-the-web-with-cryptography-kotlin) plugs an entire third-party crypto library into Signum, without a single change to Signum itself.

## What Can Be Extended

Everything below is extended through **providers**: small objects you register with `ServiceLoader.register`, which Signum consults when it needs to decode, encode, verify, sign or look something up.
The table is exact for this release. It lists what a custom provider can and cannot extend, and which interfaces to implement.

| Area                                          | Extensible by a custom provider?                                                                                                                                                                                                                                                                          | Hooks (interfaces)                                                                                                                                                                                       |
|-----------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Digests                                       | **Yes**: identifiers, ASN.1 mapping and operation                                                                                                                                                                                                                                                          | `Asn1DigestAlgorithmProvider`, `DigestOperationProvider`                                                                                                                                                 |
| MACs                                          | **Yes**: identifiers, ASN.1 mapping and operation                                                                                                                                                                                                                                                          | `Asn1MACAlgorithmProvider`, `MessageAuthenticationCodeOperationProvider`                                                                                                                                 |
| KDFs                                          | **Yes**: operation                                                                                                                                                                                                                                                                                         | `KDFOperationProvider` (_Supreme_ registers `SupremeKDFProvider`)                                                                                                                                        |
| Signature algorithms and formats              | **Yes**                                                                                                                                                                                                                                                                                                    | `Asn1SignatureAlgorithmProvider` (also feeds `SignatureAlgorithm.entries`), `SignatureFormatProvider`, `SignatureVerifierProvider`                                                                       |
| Keys (formats, derivation, in-memory signers) | **Yes**                                                                                                                                                                                                                                                                                                    | `Asn1PublicKeyFormatProvider`, `Asn1PrivateKeyFormatProvider`, `EcdsaPublicKeyDerivationProvider`, `InMemoryKeysProvider`                                                                                |
| Elliptic curves                               | **Yes**: `ECCurve.entries` is collected from providers                                                                                                                                                                                                                                                     | `ECCurveProvider`                                                                                                                                                                                        |
| Platform key stores                           | **Yes**                                                                                                                                                                                                                                                                                                    | `AndroidKeyStoreOperationsProvider`, `IosKeychainOperationsProvider`, `JavaKeyStoreOperationsProvider`                                                                                                   |
| Platform type mappings                        | **Yes**                                                                                                                                                                                                                                                                                                    | `JcaMappingProvider` (JVM and Android), `IosMappingProvider` (iOS)                                                                                                                                       |
| PKIX types                                    | **Yes**                                                                                                                                                                                                                                                                                                    | `CertificateExtensionProvider`, `AttributeTypeAndValueProvider`, `AttributeTypeAndValueAsn1Provider`, `GeneralNameFormatProvider`, `OtherNameAsn1Provider`, `PolicyQualifierAsn1Provider`, `CsrAttributeAsn1Provider` |
| Certificate validation                        | **Interfaces only**: you implement them yourself, there is no built-in implementation in this release                                                                                                                                                                                                      | `CertificateValidator`, `CertificateChainValidator`, `ChainConstructor`, `TrustStore`                                                                                                                    |
| Symmetric encryption                          | **No**: external `SymmetricEncryptionAlgorithm` and `SymmetricKey` types are possible, but they must bring their own operations. _Supreme_'s `encrypt` and `decrypt` throw `UnsupportedCryptoException` for them                                                                                          | n/a                                                                                                                                                                                                      |
| Asymmetric encryption                         | **No**: same pattern                                                                                                                                                                                                                                                                                       | n/a                                                                                                                                                                                                      |
| Key agreement: ECDH                           | **Yes**: an `InMemoryKeysProvider` whose signer implements `UsableECDHPrivateValue` is selected both for ephemeral ECDH (`KeyAgreementPrivateValue.ECDH.Ephemeral`, configured through _Supreme_'s `ec { }` option) and for agreement with an `EcdsaPrivateKey` (via `createSignerForKey`)                  | `InMemoryKeysProvider` + `UsableECDHPrivateValue`                                                                                                                                                        |
| Key agreement: other schemes                  | **No**: `KeyAgreementPrivateValue.keyAgreement` throws `UnsupportedCryptoException` for anything that is not ECDH                                                                                                                                                                                          | n/a                                                                                                                                                                                                      |
| HPKE                                          | **No**: fixed suites; the X25519 and X448 KEMs throw `UnsupportedCryptoException`                                                                                                                                                                                                                          | n/a                                                                                                                                                                                                      |
| JOSE (_Indispensable Josef_)                  | **JWS signature algorithms only**: identifiers and signature values, through providers (see [JOSE and COSE](#jose-and-cose)). MAC and JWE algorithms, JWE encryption and JWK key types are fixed, and external curves are rejected by the JWK mapping                                                     | `JwsSignatureAlgorithmProvider` (also feeds `JwsAlgorithm.Signature.entries`)                                                                                                                            |
| COSE (_Indispensable Cosef_)                  | **Signature algorithms only**: identifiers and signature values, through providers (see [JOSE and COSE](#jose-and-cose)). MAC, content encryption, hash and HPKE algorithms and COSE_Key types are fixed, and external curves are rejected by the COSE mapping                                            | `CoseSignatureAlgorithmProvider` (also feeds `CoseAlgorithm.Signature.entries`)                                                                                                                          |

## Current Limitations

!!! info "Not everything is a provider yet"
    The areas marked **No** above are not open to providers in this release. Opening them up, too, is planned.
    Until then, the list below shows exactly where the boundaries are.

- **Symmetric and asymmetric encryption** are closed to _Supreme_'s built-in algorithms. You can define your own `SymmetricEncryptionAlgorithm`, `AsymmetricEncryptionAlgorithm` or `SymmetricKey` types, but _Supreme_ will not run them: its `encrypt` and `decrypt` operations throw `UnsupportedCryptoException`, so such types must bring their own operations. See [Encryption and Key Agreement](#encryption-and-key-agreement).
- **Key agreement** is extensible for ECDH only. Any other `KeyAgreementPrivateValue` makes `keyAgreement` throw `UnsupportedCryptoException`.
- **HPKE** uses fixed suites. The X25519 and X448 KEMs throw `UnsupportedCryptoException`.
- **JOSE and COSE** take part in provider-based extension for signature algorithms only. A custom signature scheme works in a JWS or a COSE structure once it brings a `JwsSignatureAlgorithmProvider` or a `CoseSignatureAlgorithmProvider`; see [JOSE and COSE](#jose-and-cose). MAC, JWE, content encryption, hash and HPKE algorithms, JWE encryption identifiers and the JWK and COSE_Key types (`JwkType`, `CoseKeyType`, `CoseKeyParams`) are fixed sets. Keys of custom schemes have no JWK or COSE_Key representation, and external curves are rejected by the JWK and COSE mappings.
- **Custom curves** are known to `ECCurve.entries`, `ECCurve.withOid` and `ECCurve.valueOf`, and your own verifier and key-format providers can use them. Signum's built-in EC arithmetic and _Supreme_'s built-in operations support P-256, P-384 and P-521 only, so _Supreme_ cannot generate a key on a custom curve.
- **Certificate validation** has interfaces only. `CertificateValidator`, `CertificateChainValidator`, `ChainConstructor` and `TrustStore` are there for you to implement, but there is no built-in implementation in this release.
- **iOS signers:** the constructor of `IosSigner` and `IosKeychainOperationsProvider.generateOpaqueKey` require `@OptIn(SignumInternals::class)`, so providers that bring their own iOS signer class need that opt-in. Android's `supportsStrongBox` is `@SignumInternals` as well.

Everything marked **Yes** above works through providers. The following sections cover how to register them and in which order they are consulted, and then go through the areas one by one.

## Registration and Ordering

Extension libraries expose one `Signum.installXxx()` extension function that registers their providers, any optional wire
serializers, and semantic attribute providers. This is the convention that Signum's own `Signum.installIndispensable()`, `Signum.installPkix()`, `Signum.installJosef()`, `Signum.installCosef()` and `Signum.installSupreme()` follow.
Applications call it during startup, before using those types and before other threads use Signum: registration must not run concurrently with provider lookups (see [Threads and Late Registration](#threads-and-late-registration)).
Functions that register additional things, rather than installing a whole extension, follow the `Signum.registerXxx()` pattern, with `Signum.registerAsn1Serializers` as the blueprint.

Register core and platform providers through `ServiceLoader.register`.
If a provider needs additional wire serializers on `Signum.Der`, it can also contribute them during registration through `Signum.registerAsn1Serializers`.

Core provider installation is lazy and idempotent. Providers registered later are tried first. **Call `Signum.installIndispensable()` before registering overrides
for its providers.** If lazy installation happens after registration, the built-ins take precedence.
Install Supreme before registering overrides for its operation providers.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/OperationProviderExamples.kt:ext-register-order"
```

1. Install the built-ins first. Otherwise lazy installation could happen after your registration, and the built-ins would win.
2. Registered last, so tried first.
3. Throwing `UnsupportedCryptoException` declines the request and lets the next provider handle it.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/OperationProviderExamples.kt:ext-register-order-use"
```

1. The latest provider wins.
2. A value the latest provider declines falls through to the next one.

Provider lookups run in registration order, newest first.

- **The first non-null result wins.** A null result or a non-fatal exception lets the next provider try. If all providers decline, lookup throws `UnsupportedCryptoException` with a diagnostic for each provider and the original failures as suppressed exceptions.
- **Codecs return `null` for input they do not recognise.** Throw if you recognise the OID, algorithm or value type and its payload fails to decode or validate.
- **Digest and MAC providers can decline until they start processing input.** After that, a failure ends the operation because the input may be one-shot or stream-backed.
- **Signing and verification factories are `suspend`.** `verifierFor`, `createSignerForKey` and `makeEphemeralSigner` can await asynchronous work such as a key import or a call to a remote key service.
- **Verification through a selected verifier fails with `InvalidSignature` when the signature does not match.** Use `at.asitplus.signum.indispensable.sign.InvalidSignature` from _Indispensable_ so that providers without _Supreme_ can report it.

Core provider installation is lazy and idempotent; it is also available explicitly as `Signum.installIndispensable()`.

### Cancellation

Every `CancellationException` stops lookup and propagates unchanged. When a provider leaks its own cancellation, the calling coroutine can end silently even though its job was still active.

Signum tells fatal from non-fatal failures exactly like KmmResult's `nonFatalOrThrow`:

| Platform        | Fatal                                                                                                                                                  |
|-----------------|--------------------------------------------------------------------------------------------------------------------------------------------------------|
| All             | `CancellationException`                                                                                                                                |
| JVM and Android | additionally `VirtualMachineError` (such as `OutOfMemoryError` and `StackOverflowError`), `ThreadDeath`, `InterruptedException` and `LinkageError` |

A fatal failure stops lookup and propagates unchanged. Everything else is non-fatal, including any other `Error` such as `AssertionError`, and lets the next provider try.

Use `withTimeoutOrNull` for provider-owned deadlines and turn an elapsed deadline into an ordinary provider failure. If you catch cancellation from a timeout or scope you own, translate that cancellation at the provider boundary and let cancellation of the calling coroutine propagate.

### Confidential Data

Signum does not redact the failures of your provider. Its exception messages, causes and suppressed exceptions can reach callers in lookup diagnostics, and the values your provider creates can reach logs through `toString()`.
Keeping secrets out of them is **your responsibility as a provider implementer**: never put key material, confidential input or anything parsed from it into exceptions or `toString()`.
Where a library you call might do so, catch its failure and throw your own exception with a public description, such as “Cannot decode private key”, instead.

Opaque values retain both their source and the lookup diagnostic. Their `toString()` renders only type information. The registry uses the request type name when building the lookup message.

### Atomicity

Undo any changes your provider made before it declines, including created aliases, generated keys or imports. The registry can immediately pass the same request to another provider and provides no rollback between attempts.

### Outages

An outage can be reported with the exception your provider uses for that failure. It is collected if lookup is exhausted. If callers use your provider directly, document which exceptions they should handle.

### Known Values (`entries`)

Companion objects implementing `Enumeration<T>` expose `entries: Set<T>`. These are the values that are
*currently known*: Signum's built-ins plus whatever registered providers contribute. The set is a snapshot,
not exhaustive, and may grow as providers are registered. Duplicates are removed by equality.
Provider-backed entries are computed on each access, so providers registered later are included.
A provider that fails non-fatally while contributing entries is skipped; the other providers' entries remain available.

* `SignatureAlgorithm.entries` collects `Asn1SignatureAlgorithmProvider.knownAlgorithms` from all registered
  providers. `knownAlgorithms` defaults to an empty list; override it to make your algorithms known.
  `EcdsaAlgorithm.entries` and `RsaAlgorithm.entries` are filtered views of it.
* `ECCurve.entries` collects `ECCurveProvider.curves` from all registered curve providers.
  `ECCurve.withOid` and `ECCurve.valueOf` search these entries.
* `JwsAlgorithm.Signature.entries` and `CoseAlgorithm.Signature.entries` collect `knownJwsAlgorithms` and
  `knownCoseAlgorithms` from the registered JWS and COSE signature providers. Values whose identifier belongs to a
  family that is not provider-based (MAC, JWE, hash, HPKE) are left out, and the enclosing `JwsAlgorithm.entries`,
  `JsonWebAlgorithm.entries` and `CoseAlgorithm.entries` list those families first.
* `SymmetricEncryptionAlgorithm.entries` lists the built-in symmetric algorithms; `BlockCipher.ModeOfOperation.entries`
  is derived from it.

### Threads and Late Registration

Perform startup configuration on one thread.
`ServiceLoader` registration is not synchronized: register all providers before other threads use Signum,
and never register from inside a provider callback. Registering while another thread looks up providers
or enumerates `entries` is unsupported and may fail (e.g., with a `ConcurrentModificationException` on the JVM).
Provider-only registration remains mutable,
including attribute names, aliases, and text construction. Later providers take precedence; previous
lookups do not freeze registration.

Registering providers after startup is supported in exactly this sense, but it is **highly discouraged**.
Register everything you need at startup, before calling into any business logic, and do not add providers on the go.
Signum supports late registration on a best-effort basis only.

### DER Templates

Signum uses one application-wide `Signum.Der` instance. Public signing, verification, platform conversion,
and ASN.1 representation helpers use it automatically. Nested ASN.1 codecs use the same instance.
The selected awesn1 template supplies its wire serializers.

On first access, Signum creates its own DER instance from a configuration template. By default, the
template is awesn1's finalized `DER`: Signum copies its settings and serializers, then applies its
registered extension serializers. `Signum.Der !== DER`, even when the instances produce the same bytes
and enforce the same limits.

awesn1 may already have encoded or decoded values before Signum starts. Its default instance remains
a valid template after the `DefaultDer` registry has sealed; Signum does not register anything into
that registry.

Optionally select a custom configuration **before** installing extensions: call `Signum.setDer(DER { ... })`
with your limits (for example `maxInputLength` and `maxNestingDepth`), then `Signum.installSupreme()` when using Supreme
(install its defaults before overrides), and then your own extension's `Signum.installXxx()` function.
Signum copies all four template settings (`encodeDefaults`, `explicitNulls`, `maxInputLength`, and
`maxNestingDepth`) and its serializers. `Signum.Der` is distinct from a custom template too. Selecting
a custom template does not initialize awesn1's default `DER` or seal its `DefaultDer` registry.
Signum helpers use the single finalized `Signum.Der`; they do not accept a separate configuration for each call.

### Startup Order and Serializer Precedence

The two registries have independent lifecycles:

- Configure awesn1's `DefaultDer` settings and register its serializers before the first access to
  awesn1's `DER`.
- Optionally call `Signum.setDer(...)` once, then install Signum extensions and contribute serializers
  before the first access to `Signum.Der`. Earlier use of awesn1's `DER` does not close this window.
- Repeated accesses return the same Signum instance. Late template selection or Signum serializer
  contribution throws. Signum's contributions do not modify the awesn1 instance or registry.

Calling a Signum encoding or decoding helper can access `Signum.Der`, so complete Signum serializer registration before using those helpers.
Contribute wire serializers before first access to `Signum.Der`.

Serializer precedence is the selected template, then contributions in registration order;
later contributions replace earlier registrations for the same type.
Register native open-polymorphic payload serializers (such as custom `otherName` types) through
`Signum.registerAsn1Serializers` alongside your provider installation.

## Representations and Encoding

Signum separates what a value means from how it is encoded. These four terms are used the same way on every page of this manual and in the API docs:

- A **semantic class** is what a value means, independent of its encoding (for example `PublicKey`, `Signature`, `SignatureAlgorithm`, `Digest`, `CertificateExtension`, `GeneralName`).
- A **representation** is an encoded form of a semantic value.
- A **wire model** is a serializable format class, such as an awesn1 model (`X509AlgorithmIdentifier`, `X509CertificateExtension`), `JwsRaw` or `CoseSign1.Raw`.
- A **platform type** is a JCA or `SecKey` object. Platform types are never called representations.

In this release, _Indispensable_ and _Indispensable PKIX_ follow this design, with the shared source-representation machinery described below. _Indispensable Josef_ and _Indispensable Cosef_ follow it for signature values only: a `Signature` decoded from a JWS or COSE structure retains its `JwsSignatureValue` or `CoseSignatureValue` as source, the JOSE and COSE wire models of a signature value. Any other value decoded from a JOSE or COSE structure, such as a key or an algorithm, retains no source representation; the JOSE and COSE structures keep the received bytes in their own wire models instead.

ASN.1 is the representation Signum ships with: awesn1 wire models, TLV elements and DER, plus PEM for types whose wire model has a PEM label. `toPem()` and `fromAsn1(pem)` exist only for those types.

Semantic types implement `WithSourceRepresentation`. Each instance supplies a backing
`SourceRepresentationStorage`, which holds its original decoded model when one exists. The model's
concrete type identifies its representation.
`sourceFormat` exposes the retained model's type name, or `<no source>` for a constructed value.

Use `SignumEncodingHelpers.decodeFrom` / `encodeTo` for explicit conversions, or `decodeWith` /
`encodeWith` to dispatch through providers. The ASN.1 wrappers expose `.asn1.toRepresentation()`,
`.asn1.toTlv()`, `.asn1.toDer()`, and companion `fromAsn1(...)` overloads for models, TLVs, DER, and streams.
Signum's ASN.1 and PEM helpers use `Signum.Der`. Its `maxInputLength` constrains DER byte input,
including nested byte decoding; it does not constrain encoded output or re-check the byte size of an
already-parsed TLV element.

A decoded value retains its source wire model, and encoding it to the same model type returns that model. DER and PEM are serialized from the retained model.
Encoding to another format is computed fresh, never cached, and leaves the retained source unchanged.
Programmatically constructed values have empty storage, even after encoding. Copies of a decoded value drop its source.

Equality compares meaning, not retained bytes. Keep storage out of semantic `equals` and `hashCode`.

Public constructors take semantic values. `AttributeTypeAndValueProvider` supplies text constructors
and OID/name lookup. `AttributeTypeAndValue.fromString(oid, text)` constructs semantic attributes without
selecting an encoding. ASN.1-specific companion factories, such as `AttributeTypeAndValue(oid, element)`,
decode through providers and retain the supplied wire model.

Unknown or malformed values become unknown carriers. They keep the value and the reason, round-trip, and do not hide the enclosing structure.

Conversions to and from JWK, COSE_Key and platform types (JCA, `SecKey`) exist as well, but they retain no source and are computed on demand.

Keep format-specific tags on serializable wire models and select their serializers explicitly at codec
boundaries. Semantic classes require no contextual ASN.1 registration.

### Writing Your Own Representation

Because meaning is not tied to an encoding, a new representation plugs in without changing any semantic class.
Write a decoder with `decodeFrom` and an encoder with `encodeTo`, and expose them as extension members, just like `.asn1` and `fromAsn1` do.
The example uses a one-line text format for `BasicConstraints`; the representation is simply `String`.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CustomRepresentationExample.kt:ext-representation-codec"
```

1. `decodeFrom` constructs the value with your lambda, then records the decoded input as its source.
2. Only public constructors are needed. The decoder builds the semantic class, not a format-specific variant of it.
3. `encodeTo` returns the retained source if it has the requested type, and only calls your lambda otherwise.

Authors of representations follow these rules:

- **Return fresh instances from decoders.** Never reuse a singleton or a shared instance for different inputs. If a decoder reuses an instance and thereby overwrites a retained source of the same type with a different one, `decodeFrom` throws an `ImplementationError`. (A decoder that accepts only one canonical encoding can opt out of source retention by making `sourceRepresentation` a getter instead of a backing field.)
- **Keep sources out of `equals` and `hashCode`.** Two values with the same meaning are equal, whatever they were decoded from.
- **Keep format tags on wire models.** Put format-specific discriminators, tags and fields in the wire model and select its serializer explicitly at the codec boundary. The semantic class stays free of them.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CustomRepresentationExample.kt:ext-representation-retain"
```

1. The decoded value hands back its retained source, the very same `String` instance it was decoded from.
2. A constructed value has no source, so its text is computed fresh.

Equality works across representations:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CustomRepresentationExample.kt:ext-representation-equality"
```

1. The same extension, decoded from DER. The registered extension provider returns a `BasicConstraints`.
2. Both values encode to identical DER bytes.


## Digest, MAC, and KDF Providers

Implement `Asn1DigestAlgorithmProvider` and `DigestOperationProvider`.
Your digest identifier should implement `Digest`.
`Asn1DigestAlgorithmProvider` should implement `decodeFromAsn1` to map an `X509AlgorithmIdentifier` to your digest identifier class, and `encodeToAsn1` for the reverse conversion.
`DigestOperationProvider` should implement the actual digest operation as `doDigest`.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/OperationProviderExamples.kt:ext-digest-provider"
```

1. Digest identifiers are semantic classes, so they come with their own source storage.
2. One object can serve both roles.
3. Return `null` for digests that are not yours.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/OperationProviderExamples.kt:ext-digest-use"
```

Implement `Asn1MACAlgorithmProvider` and `MessageAuthenticationCodeOperationProvider`.
Your MAC identifier should implement `MessageAuthenticationCode`.
`Asn1MACAlgorithmProvider` should implement `decodeFromAsn1` to map an `X509AlgorithmIdentifier` to your MAC identifier class, and `encodeToAsn1` for the reverse conversion.
`MessageAuthenticationCodeOperationProvider` should implement the actual MAC operation as `doMAC`.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/OperationProviderExamples.kt:ext-mac-provider"
```

1. Calling `digest` runs the registered digest providers using the combined key and message sequence.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/OperationProviderExamples.kt:ext-mac-use"
```

_Supreme_'s built-in HMAC uses the same nested lookup. If the digest lookup exhausts before the message iterator is
obtained, a later MAC provider can still compute the tag over the full message. After the iterator is obtained, a
decline fails with `IllegalStateException` and the sequence stays with the current attempt. This guard applies to both
digest and MAC providers, including one-shot and stream-backed inputs.

Digest and MAC identifiers convert through their ASN.1 providers. Use `.asn1.toDer()` and
`fromAsn1(...)`.

Implement `KDFOperationProvider`.
Your KDF identifier should implement `KDF`.
`KDFOperationProvider` should implement the actual KDF operation as `deriveKey`.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/OperationProviderExamples.kt:ext-kdf-provider"
```

1. A KDF identifier can be as small as an object that implements `KDF`.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/OperationProviderExamples.kt:ext-kdf-use"
```

A KDF can use another operation, such as the MAC used by HKDF. Its adapter decides whether any decline from that lookup
can safely reach the caller.

## Signatures

For data formats, implement `Asn1SignatureAlgorithmProvider`, `SignatureFormatProvider`, `Asn1PublicKeyFormatProvider`, and `Asn1PrivateKeyFormatProvider`.
Your signature algorithm identifier should implement `SignatureAlgorithm`.
Your signature format class should implement `Signature`.
Your public key class should implement `PublicKey`.
Your private key class should implement `PrivateKey`, and likely `PrivateKey.WithPublicKey`.

`Asn1SignatureAlgorithmProvider` should implement `decodeFromAsn1` to map an `X509AlgorithmIdentifier` to your algorithm identifier.
Override `Asn1SignatureAlgorithmProvider.knownAlgorithms` to contribute your algorithms to `SignatureAlgorithm.entries`.
`SignatureFormatProvider` should implement `parseSignature` to parse `X509SignatureValue`s given an algorithm identifier.
`Asn1PublicKeyFormatProvider` should implement `decodeFromAsn1` and, if desired `decodeFromDidKey`.
`Asn1PrivateKeyFormatProvider` should implement `decodeFromAsn1`.
Each of these four format providers also exposes `encodeToAsn1` for the corresponding Signum type.
Return `null` for values your provider does not support. A value your provider recognises but cannot parse throws instead,
as described in [Registration and Ordering](#registration-and-ordering). The encoding methods default to `null`, so providers that only decode remain valid.

The `.asn1.toRepresentation()` extensions reuse a matching retained source, or ask the registered
providers to construct the wire model. Producing another format leaves the original source unchanged.
Your provider should construct the model directly rather than recursively calling the same base conversion.

!!! info
    If your algorithm carries metadata that only some formats can express, override `SignatureAlgorithm.equalsCryptographically` and `cryptographicHashCode` together.
    Both default to `equals` and `hashCode`. Signum uses them wherever it compares signature algorithms of certificates, certification requests and signatures, and when it checks a signer or verifier against the algorithm of the data.
    `EcdsaAlgorithm` ignores `requiredCurve` this way, because X.509 identifiers do not carry it.
    The overrides must form an equivalence relation that holds whenever `equals` holds.

For actual operations, implement the following:

- `SignatureVerifierProvider` to provide signature verifiers for your algorithm
    - If you depend on _Supreme_, it provides platform verifier templates that you can use.
      Refer to `SupremeJVMVerifierProvider` and `SupremeCCVerifierProvider` for the template code to adapt.
      Using these templates also requires you to implement the platform conversion providers listed further down.
- `InMemoryKeysProvider` to provide in-memory signing operations:
    - Override `makeEphemeralSigner` to provide ephemeral key creation (via `Signer.Ephemeral`).
        - You will need to provide a DSL extension property for an `EphemeralSignerConfiguration._algSpecific` option. See [DSL Extensibility](#dsl-extensibility).
    - Override `createSignerForKey` to provide in-memory signer creation for existing keys.
        - If you depend on _Supreme_, you can once again reuse its platform class templates.
          See `SupremeJVMInMemoryKeysProvider` and `SupremeIosInMemoryKeysProvider`.
          You will need to implement the platform conversion providers.

A generic signature's BIT STRING does not identify its algorithm. Decode as `AbstractSignature`,
then supply an algorithm using `withSignatureAlgorithm`.

### A Cursory Signature Scheme

The cursory scheme is a deliberately silly signature scheme, built only to show every moving part.
It is, as the name suggests, not secure in the slightest: one bit of key, one bit of signature, and an attacker who needs nothing more than a coin toss.
Please do not protect anything you care about with it, not even a single bit.
[Bring your own signature scheme](examples.md#bring-your-own-signature-scheme) walks through it as an example, the regions here are the same.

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
3. `sign` suspends. `SignatureResult.make` maps a user-initiated cancellation, such as `UnlockFailed`, to `SignatureResult.Failure`. If your signer dismisses a user prompt because its caller was cancelled, report cancellation instead.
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

The same scheme works in JWS and COSE, too, once it has JOSE and COSE identifiers; see [JOSE and COSE](#jose-and-cose).

### Signum on the Web with cryptography-kotlin

Signum does not have to implement every operation itself. A provider can delegate to another crypto library, and
[Signum on the web with cryptography-kotlin](examples.md#signum-on-the-web-with-cryptography-kotlin) does exactly that: it implements
`SignatureVerifierProvider` and `InMemoryKeysProvider` (about 90 lines of provider code) on top of cryptography-kotlin's WebCrypto backend,
so that Signum's ECDSA signing and verification run on the web.
**No Signum source changes are needed**: the public provider API provides everything that is needed to accomplish this.

Three details are worth knowing, because they apply to any provider that wraps an asynchronous library:

- The factory (`createSignerForKey`) only wraps the key, and the asynchronous key import happens on the first `sign`.
- The provider brings its own `ec { }` block, via the same `defaultOption` hook as in [DSL Extensibility](#dsl-extensibility).
  Two providers that each define an `ec` block do not share configuration vocabulary.
- WebCrypto cannot sign pre-hashed input, so the signer rejects it. The typed `EcdsaAlgorithm.signerFor` casts to `ECDSASigner`, which that signer is not, so the example uses `SignatureAlgorithm.signerFor`.

### App Attest Client Data

`IosHomebrewAttestation.ClientData` encodes RSA keys and EC keys on the built-in curves in the
original JSON form. For other keys it emits an integer `version` of `2` and uses the registered
public-key format provider to encode and decode a base64url DER SubjectPublicKeyInfo. Install that
provider before preparing or parsing client data. App Attest binds the exact `clientDataJSON` bytes
to the App Attest key. Use a separate proof of possession for the public key in the client data.

## JOSE and COSE

_Indispensable Josef_ and _Indispensable Cosef_ ask providers about signature algorithms: which identifiers exist, which
identifier the signers of an algorithm emit, and how a signature value is parsed and encoded. Implement
`JwsSignatureAlgorithmProvider` for JWS and `CoseSignatureAlgorithmProvider` for COSE. Everything else about your scheme
(signers, verifiers, ASN.1 formats) stays with the core providers described in [Signatures](#signatures).

- `knownJwsAlgorithms` and `knownCoseAlgorithms` list your identifiers, as `JwsAlgorithm.Signature(identifier, algorithm)` and
  `CoseAlgorithm.Signature(coseValue, algorithm)`. They feed `JwsAlgorithm.Signature.entries` and `CoseAlgorithm.Signature.entries`.
  Algorithm values are compared by identity: create each value once, keep it in your provider, and hand out that instance.
- `encodeToJws(SignatureAlgorithm)` and `encodeToCose(SignatureAlgorithm)` claim the identifier that signers of an algorithm
  emit: return one of your listed values for your algorithms and `null` for any other. They default to `null`, so an
  identifier that is only listed decodes, but no signer emits it.
- `parseJwsSignature` and `parseCoseSignature` receive the `SignatureAlgorithm` and the signature value (`JwsSignatureValue`,
  `CoseSignatureValue`). Return `null` for algorithms that are not yours, and throw if the bytes are malformed for yours.
  Construct a fresh `Signature` directly from the bytes and check their length. Do not go through `X509SignatureValue`, whose
  content is DER for ECDSA: JOSE and COSE require the IEEE P1363 form.
- `encodeToJws(Signature)` and `encodeToCose(Signature)` encode your signature values and return `null` for any other
  signature. They default to `null`.

A signature decoded from a JWS or COSE structure retains its `JwsSignatureValue` or `CoseSignatureValue` as source, so
`joseBytes` and `coseBytes` reproduce the received bytes. Encoding it to another format is computed by the providers.

The cursory scheme from [A Cursory Signature Scheme](#a-cursory-signature-scheme) gets a JWS and a COSE identifier like this:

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

### Identifiers, Shadowing and Signer Selection

Decoding an identifier yields the first match in `entries`, i.e. the value of the newest provider that lists it, as for
[curves](#curves). Identifiers of the families that are not provider-based (MAC, JWE, symmetric, hash and HPKE algorithms) are
left out of `JwsAlgorithm.Signature.entries` and `CoseAlgorithm.Signature.entries`, so a signature provider cannot take them over.
An identifier no provider lists fails to decode in a JWS or COSE header with a `SerializationException`; as the `alg` of a `JsonWebKey`, it decodes to `JsonWebAlgorithm.UNKNOWN`.

The way back, `toJwsAlgorithm()` and `toCoseAlgorithm()`, follows [Registration and Ordering](#registration-and-ordering) as well:
the newest provider whose `encodeToJws` or `encodeToCose` claims the `SignatureAlgorithm` determines the identifier. The built-ins
claim their own values, and JOSE claims curveless ECDSA as `ES256`, `ES384` or `ES512` by digest (RFC 7518 Section 3.4).
A provider that adds another identifier for an existing algorithm (say, RFC 9864's `ESP256` in JOSE) lists it, but declines to
claim the algorithm, so the `alg` that existing signers emit stays the same. Claiming the algorithm switches its signers to the new
identifier. The value returned is what decoding the claimed identifier yields, so encoding and decoding agree. It must be
cryptographically equal to the algorithm and admit its required curve; otherwise, the mapping throws `UnsupportedCryptoException`
instead of asking older providers.

A provider registered after the built-ins can **shadow** a built-in identifier, such as `ES256` or `-7`. This follows the same
trust model as overrides of curves, OIDs and verifiers in _Indispensable_, and it has consequences:

!!! warning "Shadowing a built-in identifier"
    * Only register providers you trust. A shadow decides what a received `ES256` means.
    * A JWS or COSE structure signed with the built-in constant (e.g. `JwsAlgorithm.Signature.ES256`) decodes to the shadow, which is not the constant (`!==`). Compare algorithms by identifier, or with `equalsCryptographically`, rather than by identity.
    * A shadow of `ES256` that is not bound to P-256 removes the curve binding of RFC 7518 Section 3.4 for signing and for verification.
    * Signers are selected for what the header's identifier decodes to. With `ES256` shadowed on a curve other than P-256, a header holding the built-in `ES256` constant selects a signer on the shadow's curve, not a P-256 signer, and the result decodes to the shadow and verifies.
    * `JwsSigner` maps every signer's algorithm when it is constructed. With `ES256` shadowed on a curve other than P-256, constructing a `JwsSigner` for a P-256-bound signer fails. `CoseSigner` does not map at construction.

`JwsSigner` and `CoseSigner` accept a header algorithm only if it is one of the known `entries` (so that the result can be decoded
again). They match signers against what decoding the header's identifier yields, since only the identifier goes on the wire: the
algorithm must be cryptographically equal to the signer's, an ECDSA key must be on a curve both algorithms admit, and an RSA key must
meet the algorithm's minimum size.

The ML-DSA bridges `josef-mldsa` and `cosef-mldsa` are built exactly this way; see [Post-Quantum Signatures](features.md#post-quantum-signatures).

## Curves

Use `ECCurve` for named curve parameters and `ECPoint` for a curve-specific point representation.
Implement `ShortWeierstrassCurve` to use `ShortWeierstrassCurve.Point` with an external curve over a
prime field. External curves can use their own key formats and signing through the existing providers.
Register an `EcdsaPublicKeyDerivationProvider` to construct `EcdsaPrivateKey.WithPublicKey` on an
external curve. Signum uses the derived point to validate supplied public keys.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CurveProviderExamples.kt:ext-curve-provider"
```

1. Your curve implements `ECCurve`.
2. The provider hands out its curves, and they become known to `ECCurve.entries`.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CurveProviderExamples.kt:ext-curve-register"
```

Signum's built-in EC arithmetic and Supreme's built-in operations support P-256, P-384, and P-521.
`ECCurve.withOid` and `ECCurve.valueOf` return the first matching entry, so an override can shadow a
built-in by OID or name. The `ECCurve.SECP_*_R_1` constants, built-in EC key parsers, and JOSE and COSE
curve mappings still use the built-in curve instances. Curves are not kotlinx-serializable.
JOSE maps only the built-in curves to JWK `crv` names.

On the JVM, expose aliases of curve enum constants with getters, for example
`val BP256: ShortWeierstrassCurve get() = FoobarCurve.BRAINPOOL_P256R1`. A stored alias works when
initialization is acyclic. If a class-initialization cycle reads the enum constant before it is assigned,
a stored alias can capture `null` permanently. Defer reading the getter until the enum is initialized.

## Encryption and Key Agreement

Supreme's encryption, decryption and HPKE are **closed**, whereas ECDH key agreement is open to providers.

### What Does Not Plug In

You can define your own `SymmetricEncryptionAlgorithm` and supply `requiredNonceSize` and `authenticationTagSize`
when applicable. For an encrypt-then-MAC construction, implement `SymmetricEncryptionAlgorithmEncryptThenMac`
to supply the inner cipher, MAC, preferred MAC key length, and transformations. The standard
`SealedBox` factories use this metadata to check nonce and tag lengths. `isBlockCipher` and
`isStreamCipher` report independent classifications. An external `SymmetricKey` can keep its key material opaque.

But these are **data types only**. _Supreme_'s `encrypt` and `decrypt` do not know them, and throw `UnsupportedCryptoException`.
The same goes for external implementations of `AsymmetricEncryptionAlgorithm`, and for any `KeyAgreementPrivateValue` that is not ECDH.
Whoever brings such a type must bring its operations as well.
An agreement public value that also implements `PublicKey` can use its registered public-key format provider for SPKI encoding.

HPKE has fixed suites, and the X25519 and X448 KEMs throw `UnsupportedCryptoException`.

### ECDH Through a Provider

ECDH is the exception. An `InMemoryKeysProvider` whose signer implements `UsableECDHPrivateValue` is selected in two places:

- for **ephemeral** ECDH (`KeyAgreementPrivateValue.ECDH.Ephemeral`), configured through the provider's own `ec { }` option (see [DSL Extensibility](#dsl-extensibility)), and
- for **agreement with an `EcdsaPrivateKey`**: Signum asks the registered `InMemoryKeysProvider`s through `createSignerForKey` and uses the first signer that implements `UsableECDHPrivateValue`.

That is how a cryptography-kotlin-backed provider can run Signum's ECDH entry points on a different crypto library.

## Key Stores

Calling a concrete store selects that store, including through the common `SigningProvider` interface. Each store
owns its aliases and enforces the meaning of its DSL. A store can consult its own operation providers using the same
selection rules. This also applies to an application-owned remote HSM store.

=== "JVM and Android JKS"

    Implement the suspending `JavaKeyStoreOperationsProvider.createKeyPair` and `getJKSSigner`. Return `null` for configurations or stored key types your adapter does not support. Null results and non-fatal failures in either function let the next operations provider try. JKS obtains the public key from the stored certificate and publishes an alias after both key creation and signer resolution succeed.

    The example decorates Supreme's own provider, which is the simplest way to extend: it only observes what the keystore does.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/ext/JksProviderExamples.kt:ext-keystore-jks"
    ```

    1. Implement `JavaKeyStoreOperationsProvider` to take part in key creation and signer loading.
    2. Delegate to `SupremeJKSOperationsProvider` for everything you do not handle yourself.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/ext/JksProviderExamples.kt:ext-keystore-jks-register"
    ```

    ```kotlin
    --8<-- "at/asitplus/signum/examples/ext/JksProviderExamples.kt:ext-keystore-jks-use"
    ```

    1. Creating a key asks the provider for a key pair.
    2. Loading the key again goes through `getJKSSigner`.

=== "Android KeyStore"

    Implement `AndroidKeyStoreOperationsProvider`. `initKeyGenSpec` receives the resolved configuration and returns the JCA algorithm and a builder for the supplied alias. Return `null` to decline a configuration. The default `generateKeyPair` applies Supreme's certificate, attestation, authentication, and backing policy to the builder.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/ext/AndroidKeystoreProviderExamples.kt:ext-keystore-android"
    ```

    1. A provider defines its own option on `AndroidSigningKeyConfiguration`, so that callers can select it.
    2. Without the option, this provider declines.
    3. The builder is the Android Keystore's own `KeyGenParameterSpec.Builder`.
    4. The alias lookup calls `getAndroidKeystoreSigner` with native metadata and the attestation chain when available. This example uses an alias prefix to select its keys. An extension can select its signer using its own public-key type.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/ext/AndroidKeystoreProviderExamples.kt:ext-keystore-android-register"
    ```

    ```kotlin
    --8<-- "at/asitplus/signum/examples/ext/AndroidKeystoreProviderExamples.kt:ext-keystore-android-use"
    ```

    1. The option selects the provider's key generation.
    2. The signer found by alias comes from `getAndroidKeystoreSigner`.

    After `Signum.installSupreme()`, register your provider with `ServiceLoader.register<AndroidKeyStoreOperationsProvider>(...)`. Null results and non-fatal generation failures let the next operations provider try. When key creation fails, Supreme removes any Android Key Store entry created for the alias by that call.

    `AndroidKeystoreSigner` supplies the authenticated signing flow. Pass the JCA signature name accepted by Android Keystore and map native signature bytes by overriding `parseSignatureFromJca`.

    Override `supportsStrongBox(algorithm)` (it requires `@OptIn(SignumInternals::class)`) to return `false` for a TEE-only algorithm. With `strongBox = PREFERRED`, Supreme skips StrongBox for that algorithm. `REQUIRED` fails before generation. Set `hardware { backing = REQUIRED }` to require hardware backing.

=== "iOS Keychain"

    Implement `IosKeychainOperationsProvider.getOperationsBundle` to supply the native key type, size,
    purposes, and algorithm metadata. Supreme adds the alias tags and access control, generates and stores
    the keys, and performs the configured App Attest binding. Return `null` for unsupported configurations.

    Implement `makeIosSigner` to recognize the stored algorithm metadata and construct an `IosSigner`
    subclass. Its protected constructor and `secKeyType` hook require `@OptIn(SignumInternals::class)`, which is why the example decorates Supreme's own provider instead of bringing a signer class.
    A provider that does bring its own signer supplies the signature algorithm and implements
    `bytesToSignature` using the existing `IosMappingProvider` signature parser. The superclass handles private-key retrieval, authentication prompts and reuse, signing permission,
    native signing, and unlock errors.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/ext/IosKeychainProviderExamples.kt:ext-keystore-ios"
    ```

    1. Implement `IosKeychainOperationsProvider`, and delegate to `SupremeIosKeychainOperationsProvider` for everything that is not yours.
    2. This sees every key request.
    3. This sees every signer that is created for a stored key.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/ext/IosKeychainProviderExamples.kt:ext-keystore-ios-register"
    ```

    ```kotlin
    --8<-- "at/asitplus/signum/examples/ext/IosKeychainProviderExamples.kt:ext-keystore-ios-use"
    ```

    1. Creating a key asks the provider for an operations bundle.
    2. Looking the key up again goes through `makeIosSigner`.

    Register the operations and mapping providers after `Signum.installSupreme()` and use the existing `IosKeychainProvider` alias methods.

    **Keys outside the Keychain (CryptoKit).** Some native keys cannot be held as a `SecKey`, for example CryptoKit's Secure Enclave ML-DSA keys,
    which are restored from their `dataRepresentation`. For these, implement
    `IosKeychainOperationsProvider.generateOpaqueKey` (it requires `@OptIn(SignumInternals::class)`). Supreme passes the `SecAccessControl` built from the
    requested protection; it includes `privateKeyUsage` unless `backing = DISCOURAGED`, so reject backings you
    cannot honor. Return an `IosOpaqueKey` holding the public key, the bytes that restore the native key,
    whether the Secure Enclave was used, and the algorithm metadata. Return `null` without side effects for
    configurations that are not yours.

    Supreme stores these bytes, the public key, and the key metadata in one Keychain record under the alias,
    with the requested availability and backup policy. It runs App Attest binding, rejects duplicate aliases,
    rolls back failed creations, and deletes the record even if the adapter is not installed.
    `makeIosSigner` selects the signer from the stored algorithm metadata as above.

    The signer overrides `signNative`. It reads its bytes with `loadOpaqueKeyBlob()` and performs the native
    operation inside `withUnlockContext`. That function supplies the `LAContext` the native key must use
    (`null` if no unlock is needed). It records the authentication for timed reuse only after the operation
    succeeds. The signer must check that the restored key matches `publicKey`, and it must throw
    `UnlockFailed` for cancelled or failed authentication. Opaque signers never reach the Keychain `SecKey` path; doing so
    fails with `UnsupportedCryptoException`. For keys with a reuse timeout, `trySetupUninterruptedSigning` evaluates the
    device-owner authentication policy on the context through `preAuthenticateOpaque`. Override `preAuthenticateOpaque`
    (or `trySetupUninterruptedSigning`) to perform an authenticated native operation instead.

Define one DSL extension property on `PlatformSigningKeyConfigurationBase<*>._algSpecific` for your algorithm (see [DSL Extensibility](#dsl-extensibility)) and use it across the platform providers. Add a signer-option extension only when the signer needs additional configuration. This lets common code select the same algorithm on each platform.

## Platform Mappings

Sometimes, low-level interfacing with the platform types is required.
Signum Indispensable offers support for this through conversion methods.
These conversion methods are also themselves extensible by your algorithms.

Additionally, some of Signum Supreme's platform providers (JKS, Android KeyStore, iOS Keychain) also use them.
Platform types are converted on demand and keep no source.

=== "JVM and Android (JCA)"

    Implement `JcaMappingProvider`:

    - `getJCAMessageDigestInstance` to map Signum `Digest` -> JCA `MessageDigest`
    - `getJCASignatureInstance` and `getJCASignatureInstancePreHashed` to map Signum `SignatureAlgorithm` -> JCA `Signature`
        - `parseJCASignatureBytes` and `getJCASignatureBytes` to map Signum `Signature` <-> output of this JCA `Signature` instance
    - `publicKeyToJcaPublicKey` and `jcaPublicKeyToPublicKey` to map Signum `PublicKey` <-> JCA `PublicKey`
    - `privateKeyToJcaPrivateKey` and `jcaPrivateKeyToPrivateKey` to map Signum `PrivateKey` <-> JCA `PrivateKey`
    - `curveForJcaName` and `jcaNameForCurve` to implement `ECCurve.byJcaName` and `ECCurve.jcaName`

    ```kotlin
    --8<-- "at/asitplus/signum/examples/ext/JcaMappingExamples.kt:ext-mapping-jca"
    ```

    1. A JCA key class for the cursory key. It carries the X.509 encoding of the Signum key.
    2. Every function has a default, so implement only what you map.
    3. Return `null` for keys that are not yours.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/ext/JcaMappingExamples.kt:ext-mapping-jca-register"
    ```

    ```kotlin
    --8<-- "at/asitplus/signum/examples/ext/JcaMappingExamples.kt:ext-mapping-jca-use"
    ```

    1. The key converts to JCA and back.
    2. The digest resolves to your `MessageDigest`.

=== "iOS"

    Implement `IosMappingProvider`:

    - `signatureAlgorithmToSecKeyAlgorithm` and `signatureAlgorithmToSecKeyAlgorithmPreHashed` to map Signum `SignatureAlgorithm` -> Security `SecKeyAlgorithm`
        - `parseSignatureBytes` and `getSignatureBytes` to map Signum `Signature` <-> Security `SecKeyCreateSignature`/`SecKeyVerifySignature` with the algorithm
    - `secKeyToPublicKey` and `publicKeyToSecKey` to map Signum `PublicKey` <-> Security `SecKeyRef`
    - `secKeyToPrivateKey` and `privateKeyToSecKey` to map Signum `PrivateKey` <-> Security `SecKeyRef`

    The example maps an ECDSA-with-SHA-224 algorithm, which Apple's Security framework supports and Supreme's built-in iOS ECDSA signer does not select.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/ext/IosMappingExamples.kt:ext-mapping-ios"
    ```

    1. Implement `IosMappingProvider`.
    2. Map your algorithm to the native `SecKeyAlgorithm`.
    3. Parse the native signature bytes into a Signum signature.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/ext/IosMappingExamples.kt:ext-mapping-ios-register"
    ```

    ```kotlin
    --8<-- "at/asitplus/signum/examples/ext/IosMappingExamples.kt:ext-mapping-ios-use"
    ```

    1. The algorithm resolves to the native identifier.

    ```kotlin
    --8<-- "at/asitplus/signum/examples/ext/IosMappingExamples.kt:ext-mapping-ios-parse"
    ```

## PKIX Types

A custom extension implements `CertificateExtension`, including its OID, critical flag, and source storage.
A `CertificateExtensionProvider` converts between that semantic type and `X509CertificateExtension`.
Register it with `ServiceLoader.register<CertificateExtensionProvider>(MyExtensionProvider)`; return `null` for unsupported types or OIDs.
Throw when the body of a recognised OID is malformed.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/PkixProviderExamples.kt:ext-pkix-extension"
```

1. Semantic classes keep their source, so that a decoded value can hand back its retained wire model.
2. Decline every OID that is not yours.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/PkixProviderExamples.kt:ext-pkix-extension-register"
```

```kotlin
--8<-- "at/asitplus/signum/examples/ext/PkixProviderExamples.kt:ext-pkix-extension-use"
```

1. The extension comes back as your type.

`GeneralNameFormatProvider` follows the same pattern for `GeneralName` and `X509GeneralName`.
For the `otherName` choice, implement `OtherNameAsn1Provider`:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/PkixProviderExamples.kt:ext-pkix-othername"
```

```kotlin
--8<-- "at/asitplus/signum/examples/ext/PkixProviderExamples.kt:ext-pkix-othername-register"
```

```kotlin
--8<-- "at/asitplus/signum/examples/ext/PkixProviderExamples.kt:ext-pkix-othername-use"
```

X.500 text attributes use `AttributeTypeAndValueProvider` for semantic construction and DN naming,
and `AttributeTypeAndValueAsn1Provider` for the ASN.1 form:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/PkixProviderExamples.kt:ext-pkix-attribute"
```

1. One object can serve both the text and the ASN.1 form.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/PkixProviderExamples.kt:ext-pkix-attribute-register"
```

```kotlin
--8<-- "at/asitplus/signum/examples/ext/PkixProviderExamples.kt:ext-pkix-attribute-use"
```

1. The attribute name `BADGE` constructs your type.
2. It survives the DER round trip.

`AttributeTypeAndValue.oidForName` normalizes input names to uppercase; `nameForOid` resolves a canonical
name for RFC 2253 output. `decoderFor` returns a constructor for a supported OID, or `null`. The constructor
runs inside provider dispatch, so a deliberate decline lets lower-priority providers try the same input.
The ASN.1 text adapter uses this same service; each provider can decline an OID before its payload is read.

The core provider supplies standard names, aliases, and generic text attributes; text construction does not
initialize `Signum.Der`. Provider-only registration also works after earlier name lookups or DER use.
Unknown dotted OIDs with supplied text become generic `TextAttributeTypeAndValue` values, with empty
source storage. RFC 4514 `#` hex values remain explicitly encoded ASN.1 and go through ASN.1 decoding.

The built-in PKIX adapters return `null` for unrecognised OIDs and name choices. A known OID or name with a malformed
body throws, so that another codec can try it. Where a codec supports unknown values, exhaustion produces a generic ATV
instance that retains the source representation.

To retry a previously unknown value after adding a provider, decode its retained source representation.

RDN construction checks only structure, so names and
certificates can retain uninterpreted attributes. Semantic constructors perform basic checks;
certificate-path validation belongs to separate validators.

Encoding back to the source format preserves its representation, including invalid payloads. Conversion
to another format requires a supporting provider. Certificate serial-number parsing is lenient,
while programmatic serial-number construction is strict.

`PolicyQualifierAsn1Provider` and `CsrAttributeAsn1Provider` extend policy qualifiers and certification request attributes in the same way.
Certificate validation is a different matter: it has [interfaces only](#current-limitations).

## DSL Extensibility

Most generic structures in Signum are configured using DSL notation, for example `Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }`.

This is realized using our DSL data structures.
(For those interested, refer to [`ConfigurationDSL.kt`](https://github.com/a-sit-plus/signum/blob/main/indispensable/src/commonMain/kotlin/at/asitplus/signum/dsl/ConfigurationDSL.kt).)

For extensibility purposes, the DSL operates using extension properties.
Some extension points ask you to define your own algorithm-specific options.
Here is how you do this:

- To **define a new mutually-exclusive option**, define an extension property on the DSL structure using the `option(...)` member of the specified generic:
  `_algSpecific.option("at.mypackage.mylibrary.foobar", ::FoobarAlgSpecificConfiguration)`.
  The string key needs to differ from all other possible options for this generic, or undefined behavior may result.
  Choose a string that is sufficiently unique.
  The configuration class should extend `DSL.Data` (or an indicator subclass where specified by the generic holder, such as `EphemeralSignerConfiguration.AlgorithmSpecific` here).
  In your provider implementation (for example `InMemoryKeysProvider::makeEphemeralSigner`), you can then check if your algorithm was selected by reading `.v` on the accessor, which yields `null` when it was not.
- To use **defaults when nothing was configured**, use `defaultOption(...)` instead of `option(...)`. It applies the defaults if no option was chosen at all, and yields `null` if a *different* provider's option was chosen, so that your provider declines.
  Read it with `DSL.options(config.yourBlock)`.
  This is how a general-purpose provider can own the unconfigured `Signer.Ephemeral()`. Register it deliberately: a registered default-option provider captures every unconfigured call.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/DslExtensionExamples.kt:ext-dsl"
```

1. The block's configuration class.
2. `defaultOption` supplies defaults for an unconfigured block, and declines when a competing option was chosen.
3. A competing option, defined with plain `option`.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/DslExtensionExamples.kt:ext-dsl-use"
```

1. Nothing configured: the defaults apply.
2. A competing option was chosen: the provider gets `null` and declines.

Two providers that each define their own `ec { }` block do not share configuration vocabulary.
Keep this in mind when you name your blocks.

- To **integrate a DSL property** that doesn't interact with existing properties, define an extension property on the DSL structure using its `childOrDefault`, `childOrNull`, etc. methods.
  The string key needs to differ from all other DSL properties on this DSL type, or undefined behavior may result.
  Choose a string that is sufficiently unique.
  The nested configuration class should extend `DSL.Data`, and may itself have nested DSL data structures.
  There is no specific reason, beyond convention, why such a property needs to be an extension property.
  You could place the same property, with or without a backing field, inside the DSL class itself.
  Note that the classes returned from `childOrNull` etc. are only accessors into the underlying generic storage defined on `DSL.Data` itself.
  Only generic accessors (the objects you call `.option` on) hold their own storage and need backing fields.
  Refer to [`ConfigurationDSL.kt`](https://github.com/a-sit-plus/signum/blob/main/indispensable/src/commonMain/kotlin/at/asitplus/signum/dsl/ConfigurationDSL.kt) and the [`DSLInheritanceDemonstration`](https://github.com/a-sit-plus/signum/blob/main/supreme/src/commonTest/kotlin/at/asitplus/signum/supreme/dsl/DSLInheritanceDemonstration.kt)/[`DSLVarianceDemonstration`](https://github.com/a-sit-plus/signum/blob/main/supreme/src/commonTest/kotlin/at/asitplus/signum/supreme/dsl/DSLVarianceDemonstration.kt) test sources if you wish to customize your DSL data structures fully.
  You can retrieve the configured structure using `.v` on the accessor, for example inside `JavaKeyStoreOperationsProvider.getJKSSigner`, to select the `SignatureAlgorithm` based on the key and the configuration.

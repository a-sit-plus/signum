# Extensibility

_Signum_ is built to be extended. Third-party libraries can add algorithms, curves, key types, encodings and
implementations, and what they add works with the rest of _Signum_ like the built-ins do.
This page is the contract for library authors: what you can extend, how to register it, and which rules your provider
has to play by.

!!! tip "See it all at work"
    [Bring your own signature scheme](examples.md#bring-your-own-signature-scheme) builds a complete scheme step by step, and
    [Signum on the web with cryptography-kotlin](examples.md#signum-on-the-web-with-cryptography-kotlin) plugs an entire third-party crypto library into _Signum_, without changing a single line of _Signum_ itself.

## Terminology

_Signum_ hard-wires very little. Almost everything else it looks up through **providers**: objects that a module, or
you, register at startup. A provider contributes one or more of four kinds of things:

| Kind                          | Contributes                                                     | For example                                                                                                                                      |
|-------------------------------|-----------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------|
| **Semantic type provider**    | Semantic classes, i.e. *what* a value is                        | Signature algorithms, elliptic curves, key and signature types, certificate extensions                                                          |
| **Representation provider**   | Codecs between semantic classes and their encoded forms         | ASN.1 (DER and PEM) for keys, signatures and algorithm identifiers. ASN.1 is the representation _Signum_ ships by default, not the only possible one |
| **Operation provider**        | Implementations of cryptographic operations                     | Signing, verification, digests, MACs, key derivation, key agreement, key generation in a key store                                              |
| **Platform mapping provider** | Mappings for native platform interop                            | _Signum_ keys, algorithms and signatures to and from JCA and iOS Security framework types                                                       |

An unqualified **provider** can be any combination of these. Provider interfaces are ordinary Kotlin interfaces, so one
object can implement several of them. Whether and how a module combines them is an implementation detail.

Three related terms appear throughout the manual:

- **Signing provider** (_Supreme_): private key management on a platform key store (Java `KeyStore`, Android Keystore,
  iOS Keychain). It creates, loads and deletes keys by alias and hands out signers for them.
- **Add-on**: a set of modules that brings an algorithm family to every layer. ML-DSA, for example, brings semantic types and
  representations in `indispensable-mldsa`, operations and platform mappings in `supreme-mldsa`, and JWS and COSE
  support in `josef-mldsa` and `cosef-mldsa`.
- **JCA provider**: a provider in the sense of the Java Cryptography Architecture, such as Bouncy Castle. _Supreme_ can
  be told which one to use on the JVM and Android.

_Signum_'s own modules are providers, too, and the table below shows which kinds each of them contributes.
The data modules model and encode values; _Supreme_ performs the operations on top of them.

| Module                            | Semantic types | Representations | Operations | Platform mappings |
|-----------------------------------|:--------------:|:---------------:|:----------:|:-----------------:|
| _Indispensable_                   |       ✔        |        ✔        |            |         ✔         |
| _Indispensable PKIX_              |       ✔        |        ✔        |            |                   |
| _Indispensable Josef_ / _Cosef_   |       ✔        |        ✔        |            |                   |
| _Supreme_                         |                |                 |     ✔      |                   |
| `indispensable-mldsa`             |       ✔        |        ✔        |            |                   |
| `supreme-mldsa`                   |                |                 |     ✔      |         ✔         |
| `josef-mldsa` / `cosef-mldsa`     |       ✔        |        ✔        |            |                   |

[_Supreme_](supreme.md) is the operation provider for the JVM, Android and iOS. On top of operations, it adds private key
management and exposes high-level platform functionality such as attestation, biometric authentication and
hardware-backed keys. Third-party operation providers that need those foundations build on it, as `supreme-mldsa` does.

## What Can Be Extended

Custom providers are registered with `ServiceLoader.register`. The table below is exact for this release: what a
custom provider can extend, what it cannot, and which interfaces to implement.

| Area                                          | Extensible by a custom provider?                                                                                                                                                                                                                                                                                                                           | Hooks (interfaces)                                                                                                                                                                                                    |
|-----------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Digests                                       | **Yes**: identifiers, ASN.1 mapping and operation                                                                                                                                                                                                                                                                                                          | `Asn1DigestAlgorithmProvider`, `DigestOperationProvider`                                                                                                                                                              |
| MACs                                          | **Yes**: identifiers, ASN.1 mapping and operation                                                                                                                                                                                                                                                                                                          | `Asn1MACAlgorithmProvider`, `MessageAuthenticationCodeOperationProvider`                                                                                                                                              |
| KDFs                                          | **Yes**: operation                                                                                                                                                                                                                                                                                                                                         | `KDFOperationProvider` (_Supreme_ registers `SupremeKDFProvider`)                                                                                                                                                     |
| Signature algorithms and formats              | **Yes**                                                                                                                                                                                                                                                                                                                                                    | `Asn1SignatureAlgorithmProvider`, `SignatureFormatProvider`, `SignatureVerifierProvider`                                                                                                                              |
| Keys (formats, derivation, in-memory signers) | **Yes**                                                                                                                                                                                                                                                                                                                                                    | `Asn1PublicKeyFormatProvider`, `Asn1PrivateKeyFormatProvider`, `EcdsaPublicKeyDerivationProvider`, `InMemoryKeysProvider`, `MlDsaPublicKeyDerivationProvider` (_Indispensable ML-DSA_)                                |
| Elliptic curves                               | **Yes**: a curve is a type of your own                                                                                                                                                                                                                                                                                                                     | None: key representation providers carry keys on your curve                                                                                                                                                           |
| _Supreme_'s signing providers                 | **Yes**                                                                                                                                                                                                                                                                                                                                                    | `AndroidKeyStoreOperationsProvider`, `IosKeychainOperationsProvider`, `JavaKeyStoreOperationsProvider`                                                                                                                |
| A `SigningProvider` of your own               | **Partly**: you can implement `SigningProviderI`, but not with configuration types of your own yet (see [Current Limitations](#current-limitations)). A key on a remote HSM needs no signing provider at all (see [Signing on a Remote HSM](#signing-on-a-remote-hsm))                                                                                     | `SigningProviderI`                                                                                                                                                                                                    |
| Platform mappings                             | **Yes**                                                                                                                                                                                                                                                                                                                                                    | `JcaMappingProvider` (JVM and Android), `IosMappingProvider` (iOS)                                                                                                                                                    |
| PKIX types                                    | **Yes**                                                                                                                                                                                                                                                                                                                                                    | `CertificateExtensionProvider`, `AttributeTypeAndValueProvider`, `AttributeTypeAndValueAsn1Provider`, `GeneralNameFormatProvider`, `OtherNameAsn1Provider`, `PolicyQualifierAsn1Provider`, `CsrAttributeAsn1Provider` |
| Certificate validation                        | **Interfaces only**: you implement them yourself, there is no built-in implementation in this release                                                                                                                                                                                                                                                      | `CertificateValidator`, `CertificateChainValidator`, `ChainConstructor`, `TrustStore`                                                                                                                                 |
| Symmetric encryption                          | **No**: no provider can add an algorithm or replace a built-in implementation. External `SymmetricEncryptionAlgorithm` and `SymmetricKey` types are possible, but they must bring their own operations. _Supreme_'s `encrypt` and `decrypt` throw `UnsupportedCryptoException` for them                                                                    | n/a                                                                                                                                                                                                                   |
| Asymmetric encryption                         | **No**: same as symmetric encryption                                                                                                                                                                                                                                                                                                                       | n/a                                                                                                                                                                                                                   |
| Key agreement: ECDH                           | **Yes**: an `InMemoryKeysProvider` whose signer implements `UsableECDHPrivateValue` is selected both for ephemeral ECDH (`KeyAgreementPrivateValue.ECDH.Ephemeral`, configured through _Supreme_'s `ec { }` option) and for agreement with an `EcdsaPrivateKey` (via `createSignerForKey`)                                                                 | `InMemoryKeysProvider` + `UsableECDHPrivateValue`                                                                                                                                                                     |
| Key agreement: other schemes                  | **No**: `KeyAgreementPrivateValue.keyAgreement` throws `UnsupportedCryptoException` for anything that is not ECDH                                                                                                                                                                                                                                          | n/a                                                                                                                                                                                                                   |
| HPKE                                          | **Yes, but without providers**: pass a KEM, KDF or AEAD of your own to `HPKE` (see [HPKE With Parts of Your Own](#hpke-with-parts-of-your-own)). The built-in X25519 and X448 KEMs throw `UnsupportedCryptoException`                                                                                                                                      | None: implement `HPKE.KEM`, `HPKE.KDF` or `HPKE.AEAD`                                                                                                                                                                 |
| JOSE (_Indispensable Josef_)                  | **JWS signature algorithms and JWKs**: identifiers and signature values, and public keys as JWKs, through providers (see [JOSE and COSE](#jose-and-cose)). MAC and JWE algorithms, JWE encryption and the JWK key types are fixed, so keys of new schemes use the generic AKP key type. Keys on external curves need a provider of yours                   | `JwsSignatureAlgorithmProvider`, `JwkPublicKeyFormatProvider`                                                                                                                                                         |
| COSE (_Indispensable Cosef_)                  | **Signature algorithms and COSE_Keys**: identifiers and signature values, and public keys as COSE_Keys, through providers (see [JOSE and COSE](#jose-and-cose)). MAC, content encryption, hash and HPKE algorithms and the COSE_Key types are fixed, so keys of new schemes use the generic AKP key type. Keys on external curves need a provider of yours | `CoseSignatureAlgorithmProvider`, `CosePublicKeyFormatProvider`                                                                                                                                                       |

## Current Limitations

!!! info "Not everything is a provider yet"
    The areas marked **No** above are closed to providers in this release. We plan to open them up, too.
    Until then, the list below marks where the boundaries are.

    When we open an area, we aim to keep the code that calls it today compiling. You may have to add an import where
    a member becomes an extension.

- **Symmetric and asymmetric encryption** have no providers at all. Nobody but _Supreme_ can run them: you cannot add an algorithm, and you cannot replace the implementation of a built-in one either, for example to run AES on an HSM. You can define your own `SymmetricEncryptionAlgorithm`, `AsymmetricEncryptionAlgorithm` or `SymmetricKey` types, but _Supreme_'s `encrypt` and `decrypt` throw `UnsupportedCryptoException` for them, so such types must bring their own operations. See [Encryption and Key Agreement](#encryption-and-key-agreement).
- **Key agreement** is extensible for ECDH only. Any other `KeyAgreementPrivateValue` makes `keyAgreement` throw `UnsupportedCryptoException`.
- **Key encapsulation** has no API of its own. A KEM of yours, ML-KEM for example, plugs into `HPKE` as an `HPKE.KEM`, and nowhere else. _Signum_ does not ship ML-KEM.
- **HPKE** asks no providers. A KEM, KDF or AEAD of your own is an object that you pass to `HPKE`. The built-in X25519 and X448 KEMs throw `UnsupportedCryptoException`.
- **A `SigningProvider` with configuration types of its own**, next to `JKSProvider`, `AndroidKeyStoreProvider` and `IosKeychainProvider`, is not possible yet: the base classes of the key and signer configurations have internal constructors. You can implement `SigningProviderI` all the same. On the JVM and Android, it can evaluate a caller's `configure` block with JKS's configuration classes, which are public. On iOS, it cannot evaluate one at all. A later release will open this up. A key on a remote HSM needs no signing provider; see [Signing on a Remote HSM](#signing-on-a-remote-hsm).
- **Attestation** knows the formats of Android, iOS and the JVM only, and `Attestation` is sealed on purpose: you cannot add a format. We are surveying industry standards and best practices, to adopt and adapt them for _Signum_. When we add a format, an exhaustive `when` over an `Attestation` stops compiling, and it should: you have to decide what a new kind of evidence is worth to you.
- **did:key** has no representation provider of its own. `Asn1PublicKeyFormatProvider` decodes it, because some key types, RSA among them, carry ASN.1 inside a did:key. It should be a representation in its own right, and we still have to sort out what that looks like.
- **Custom digests** work in ECDSA signatures with in-memory keys and Java key stores. A Java key store keeps a self-signed certificate with every key, so it also needs the ASN.1 providers of your digest and of its signature algorithm. RSA is different: its padding depends on the digest, and the platform does the padding. With in-memory RSA keys, the JVM and Android support any digest for which your `JcaMappingProvider` returns a JCA signature, and iOS supports any digest for which your `IosMappingProvider` returns a `SecKeyAlgorithm`. The Android Keystore and the iOS Keychain know the built-in digests only, for EC keys, too.
- **RSA signatures** use PKCS#1 v1.5 or PSS with MGF1. Any other padding or mask generation function takes a `SignatureAlgorithm` of your own, with its own providers.
- **KDFs** have an operation provider only. They have no ASN.1 representation, the built-in ones included, so nothing looks up a KDF by its OID.
- **Platform mappings** cover keys, signature algorithms and signatures, and on the JVM and Android also digests and curve names. The mappings of MAC and encryption algorithms are fixed.
- **Random numbers** do not come from providers. The symmetric keys and nonces _Signum_ generates draw on the platform's secure random number generator, unless you pass a `CryptoRand` of your own, which needs an opt-in to `@HazardousMaterials`.
- **JOSE and COSE** take part in provider-based extension for signature algorithms and public keys only. See [JOSE and COSE](#jose-and-cose).
    - **Signature schemes:** a custom scheme works in a JWS or a COSE structure once it brings a `JwsSignatureAlgorithmProvider` or a `CoseSignatureAlgorithmProvider`.
    - **Public keys** become JWKs and COSE_Keys once their scheme brings a `JwkPublicKeyFormatProvider` or a `CosePublicKeyFormatProvider`.
    - **Key types** are a fixed set (`JwkType`, `CoseKeyType`, `CoseKeyParams`), so keys of new schemes use the generic AKP key type of RFC 9964.
    - **Curves:** the built-in providers convert EC keys on P-256, P-384 and P-521 only. Keys on your own curves need a provider of yours.
    - **Private keys** have no JWK or COSE_Key representation at all.
    - **Other algorithms** are fixed sets: MAC, JWE, content encryption, hash and HPKE algorithms, and JWE encryption identifiers.
    - **Message types** are fixed: compact, flattened and general JWS, compact JWE without encryption or decryption, and `COSE_Sign1`, `COSE_Sign` and `COSE_Mac0`. There is no `COSE_Encrypt`, `COSE_Encrypt0` or `COSE_Mac`.
- **Custom curves** are types of your own: there is no curve registry and no lookup by OID or name. Your own verifier and key representation providers can use them. _Signum_'s built-in EC arithmetic and _Supreme_'s built-in operations support P-256, P-384 and P-521 only, so _Supreme_ cannot generate a key on a custom curve. An `InMemoryKeysProvider` or `JavaKeyStoreOperationsProvider` of yours can. A custom curve has no default digest, so callers have to name one.
- **Unknown key types and parameters** are partly lost on decoding. A JWK or COSE_Key with an unknown `kty` or `crv` keeps it as an `UNKNOWN` value, but the parameters of an unknown key type are dropped, and so are members or labels nobody models, so a key you decode and encode again is not the key you received. See [JOSE](indispensable-josef.md#unknown-members) and [COSE](indispensable-cosef.md#unknown-members).
- **Certificate validation** has interfaces only. `CertificateValidator`, `CertificateChainValidator`, `ChainConstructor` and `TrustStore` are there for you to implement, and there is no built-in validator or chain constructor in this release. `TrustStore(anchors)` wraps a fixed set of anchors. They are marked `@ExperimentalPkiApi`, so they may change in any release. `TrustAnchor` is sealed: an anchor is a certificate, or a public key with a name.
- **iOS signers:** the constructor of `IosSigner` and `IosKeychainOperationsProvider.generateOpaqueKey` require `@OptIn(SignumInternals::class)`, so providers that bring their own iOS signer class need that opt-in. Android's `supportsStrongBox` is `@SignumInternals` as well.
- **Registration is permanent.** You cannot remove a registered provider or change the order afterwards. You can only register another one, which is then tried first.

Everything marked **Yes** works through providers. The rest of this page explains how to register them and in which
order they are consulted, then walks through the areas one by one.

## Registration and Ordering

Every extension library exposes one `Signum.installXxx()` extension function that registers its providers, any
optional wire serializers and semantic attribute providers. _Signum_'s own modules follow the same convention:
`Signum.installIndispensable()`, `Signum.installPkix()`, `Signum.installJosef()`, `Signum.installCosef()` and
`Signum.installSupreme()`. Functions that register individual additions, rather than a whole extension, are named
`Signum.registerXxx()`, with `Signum.registerAsn1Serializers` as the blueprint.

Applications call the install functions at startup, before using the types and before any other thread uses _Signum_
(see [Threads and Late Registration](#threads-and-late-registration)).

Core and platform providers are registered through `ServiceLoader.register`. A provider that needs additional wire
serializers on `Signum.Der` contributes them during registration through `Signum.registerAsn1Serializers`.

Core provider installation is lazy and idempotent, and providers registered later are tried first. That combination
has a catch: if the lazy installation of the built-ins happens after you register an override, the built-ins win.
**Call `Signum.installIndispensable()` before registering overrides for its providers**, and install _Supreme_ before
overriding its operation providers.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/OperationProviderExamples.kt:ext-register-order"
```

1. Install _Supreme_ first, because it brings the built-in KDF operations. Installed after your registration, its provider would be tried first and win.
2. Registered last, so tried first.
3. Throwing `UnsupportedCryptoException` declines the request and hands it to the next provider.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/OperationProviderExamples.kt:ext-register-order-use"
```

1. The latest provider wins.
2. A value the latest provider declines falls through to the next one.

Lookups walk the providers newest first, by these rules:

- **The first non-null result wins.** A null result or a non-fatal exception lets the next provider try. If all providers decline, lookup throws `UnsupportedCryptoException` with a diagnostic for each provider and the original failures as suppressed exceptions.
- **Codecs return `null` for input they do not recognise.** If you do recognise the OID, algorithm or value type but its payload fails to decode or validate, throw.
- **Digest and MAC providers can decline until they start consuming input.** After that, a failure ends the operation, because the input may be one-shot or stream-backed.
- **Signing and verification factories are `suspend`.** `verifierFor`, `createSignerForKey` and `makeEphemeralSigner` can await asynchronous work such as a key import or a call to a remote key service. So can the functions of the key store providers that create keys and signers.
- **Verification through a selected verifier fails with `InvalidSignature` when the signature does not match.** Use `at.asitplus.signum.indispensable.sign.InvalidSignature` from _Indispensable_ so that providers without _Supreme_ can report it.
- **A result must answer the request.** A signer or verifier for another key or algorithm, and a certificate extension whose OID or criticality differs from the one decoded, count as a failure of the provider that returned them, so the next one is tried. A digest or MAC of the wrong length fails the operation.

!!! warning "Signum's checks guard against bugs, not malice"
    A registered provider is trusted code. It sees every input of its operation type: private keys, MAC keys, the data
    you sign or digest. Its answers are used as they are: what a value means, the name it decodes, the wire
    serializers it contributes.

    The checks above catch a provider that answers the wrong question by mistake. They cannot catch one that lies on
    purpose, so **register only providers you trust**.

### Cancellation

Every `CancellationException` stops the lookup and propagates unchanged. This matters more than it seems: if a
provider leaks its own cancellation, the calling coroutine can end silently, even though its job was still active.

_Signum_ tells fatal from non-fatal failures exactly as KmmResult's `nonFatalOrThrow` does:

| Platform        | Fatal                                                                                                                                                  |
|-----------------|--------------------------------------------------------------------------------------------------------------------------------------------------------|
| All             | `CancellationException`                                                                                                                                |
| JVM and Android | additionally `VirtualMachineError` (such as `OutOfMemoryError` and `StackOverflowError`), `ThreadDeath`, `InterruptedException` and `LinkageError` |

A fatal failure stops the lookup and propagates unchanged. Everything else is non-fatal, including any other `Error` such as `AssertionError`, and lets the next provider try.

Use `withTimeoutOrNull` for deadlines your provider owns, and turn an elapsed deadline into an ordinary provider
failure. If you catch a cancellation from a timeout or scope you own, translate it at the provider boundary, and let
cancellation of the calling coroutine propagate.

### Confidential Data

_Signum_ does not redact your provider's failures. Exception messages, causes and suppressed exceptions can reach
callers through lookup diagnostics, and the values your provider creates can reach logs through `toString()`.
Keeping secrets out of them is **your responsibility as a provider implementer**: never put key material, confidential
input or anything parsed from it into an exception or a `toString()`. If a library you call might do so, catch its
failure and throw your own exception with a public description instead, such as “Cannot decode private key”.

Opaque values retain their source, and build the lookup diagnostic when you first ask for it. Their `toString()` renders only type information. The registry uses the request type name when building the lookup message.

### Atomicity

Undo every change your provider made before it declines: created aliases, generated keys, imports. The registry may
hand the same request to the next provider right away, and it rolls back nothing between attempts.

### Outages

Report an outage with whatever exception your provider uses for that failure. The registry collects it in case the
lookup is exhausted. If callers use your provider directly, document which exceptions they should handle.

### Known Values

Open types have no list of all their values. A provider registered tomorrow can add a signature algorithm, a digest or
a JWS identifier, so any such list would be a snapshot that is wrong by the time you read it. Instead, ask the question
you have: decode an identifier (`SignatureAlgorithm.fromAsn1`, a JWS or COSE header), map an algorithm to its
identifier (`toJwsAlgorithm()`, `toCoseAlgorithm()`), or compare against the constants you care about.

Closed sets keep their `entries`: `WellKnownDigest.entries`, `RSAPadding.entries` and _Indispensable ML-DSA_'s
`MlDsaParameterSet.entries` list built-in values that no provider can extend. JOSE and COSE identifier types are
classes or interfaces with constants, never enums, so a `when` over them always needs an `else` branch. Most of them
have an `UNKNOWN` subclass; `JwsAlgorithm` and `JweEncryption` do not.

A later release may add a constant for a value that decodes to `UNKNOWN` today. JWK and COSE_Key types, curves and key
operations are equal if their wire values are, so a comparison such as `curve == JwkCurve.UNKNOWN("Ed448")` still holds
then. A check for `is JwkCurve.UNKNOWN` does not, so don't use one to recognize a particular curve.

### Threads and Late Registration

Perform startup configuration on one thread, before other threads use _Signum_, and never register from inside a
provider callback.

`ServiceLoader` itself tolerates concurrent use: a lookup sees each registration either completely or not at all. But
a lookup that is already running does not see a new provider, and a value decoded before its provider was registered
stays unknown. So what your program does would depend on timing. `Signum.registerAsn1Serializers` is not synchronized
at all.
Provider-only registration stays mutable, attribute names, aliases and text construction included: later providers
take precedence, and earlier lookups freeze nothing.

So yes, you can register providers after startup. Please don't. Late registration works on a best-effort basis only
and is **highly discouraged**: register everything at startup, before any business logic runs, and do not add
providers on the go.

### DER Templates

_Signum_ uses one application-wide `Signum.Der` instance. Public signing, verification, platform conversion and ASN.1
representation helpers use it automatically, and so do nested ASN.1 codecs. Its wire serializers come from the
selected awesn1 template.

On first access, _Signum_ builds its DER instance from a configuration template. By default, that is awesn1's
finalized `DER`: _Signum_ copies its settings and serializers, then applies its own registered extension serializers.
Hence `Signum.Der !== DER`, even when both produce the same bytes and enforce the same limits.

awesn1 may have encoded or decoded values long before _Signum_ starts. That is fine: its default instance remains a
valid template after the `DefaultDer` registry has sealed, and _Signum_ registers nothing into that registry.

To use a custom configuration, select it **before** installing extensions: call `Signum.setDer(DER { ... })` with
your limits (for example `maxInputLength` and `maxNestingDepth`), then `Signum.installSupreme()` if you use _Supreme_
(defaults before overrides), and then your own extension's `Signum.installXxx()` function.
_Signum_ copies all four template settings (`encodeDefaults`, `explicitNulls`, `maxInputLength` and
`maxNestingDepth`) and the template's serializers, and `Signum.Der` is distinct from a custom template, too.
Selecting a custom template neither initializes awesn1's default `DER` nor seals its `DefaultDer` registry.
_Signum_'s helpers all use the single finalized `Signum.Der`; there is no configuration per call.

### Startup Order and Serializer Precedence

The two registries have independent lifecycles:

- Configure awesn1's `DefaultDer` settings and register its serializers before the first access to
  awesn1's `DER`.
- Optionally call `Signum.setDer(...)` once, then install _Signum_ extensions and contribute serializers
  before the first access to `Signum.Der`. Earlier use of awesn1's `DER` does not close this window.
- Repeated accesses return the same _Signum_ instance. Late template selection or _Signum_ serializer
  contribution throws. _Signum_'s contributions do not modify the awesn1 instance or registry.

Any _Signum_ encoding or decoding helper may access `Signum.Der`, so finish contributing wire serializers before you
call the first one.

Serializers take precedence in this order: the selected template, then contributions in registration order, where a
later contribution replaces an earlier one for the same type. Register native open-polymorphic payload serializers
(such as custom `otherName` types) through `Signum.registerAsn1Serializers` alongside your provider installation.

## Representations and Encoding

_Signum_ separates what a value means from how it is encoded.
[Semantic Data Classes vs. Representations](indispensable.md#semantic-data-classes-vs-representations) defines the
terms (*semantic class*, *representation*, *wire model*, *platform type*) and shows how decoded values retain their
source, compare by meaning and fall back to unknown carriers. This section is the provider author's side of it.

Semantic types implement `WithSourceRepresentation`. Each instance has a backing `SourceRepresentationStorage` that
holds the model it was decoded from, if any, and the model's concrete type identifies the representation.
`sourceFormat` exposes the retained model's type name, or `<no source>` for a constructed value.

For explicit conversions, use `SignumEncodingHelpers.decodeFrom` / `encodeTo`; to dispatch through providers, use
`decodeWith` / `encodeWith`. The ASN.1 wrappers expose `.asn1.toRepresentation()`, `.asn1.toTlv()`, `.asn1.toDer()`,
and companion `fromAsn1(...)` overloads for models, TLVs, DER and streams.
All of _Signum_'s ASN.1 and PEM helpers use `Signum.Der`. Its `maxInputLength` limits DER byte input, nested byte
decoding included. It does not limit encoded output, and it does not re-check the byte size of an already-parsed TLV
element.

!!! warning "Your representation decodes untrusted input"
    Whatever your codec decodes may come from an attacker. Keep its cost linear in the input, bound what it allocates
    up front by what the input actually holds, and throw for input you recognise but cannot decode.
    [Decoding Untrusted Input](indispensable.md#decoding-untrusted-input) describes what _Signum_ itself guarantees and
    what it leaves to the application.

A decoded value retains its source wire model, and encoding it to the same model type returns that model.
Encoding to any other format is computed fresh, never cached, and leaves the retained source alone. Constructed values
have empty storage, even after encoding, and copies of a decoded value drop its source.

Public constructors take semantic values. `AttributeTypeAndValueProvider` supplies text constructors and OID/name
lookup, and `AttributeTypeAndValue.fromString(oid, text)` constructs semantic attributes without choosing an encoding.
ASN.1-specific companion factories, such as `AttributeTypeAndValue(oid, element)`, decode through providers and retain
the supplied wire model.

### Writing Your Own Representation

Since meaning is not tied to an encoding, a new representation plugs in without touching any semantic class.
Write a decoder with `decodeFrom` and an encoder with `encodeTo`, and expose them as extension members, as `.asn1` and
`fromAsn1` do. The example gives `BasicConstraints` a one-line text format, so the representation is a plain `String`.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CustomRepresentationExample.kt:ext-representation-codec"
```

1. `decodeFrom` constructs the value with your lambda, then records the decoded input as its source.
2. Only public constructors are needed. The decoder builds the semantic class, not a format-specific variant of it.
3. `encodeTo` returns the retained source if it has the requested type, and only calls your lambda otherwise.

Representation authors play by three rules:

- **Return fresh instances from decoders.** Never reuse a singleton or a shared instance for different inputs. If a decoder reuses an instance and thereby overwrites a retained source of the same type with a different one, `decodeFrom` throws an `ImplementationError`. (A decoder that accepts only one canonical encoding can opt out of source retention by making `sourceRepresentation` a getter instead of a backing field.)
- **Keep sources out of `equals` and `hashCode`.** Two values with the same meaning are equal, whatever they were decoded from.
- **Keep format tags on wire models.** Put format-specific discriminators, tags and fields in the wire model and select its serializer explicitly at the codec boundary. The semantic class stays free of them.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CustomRepresentationExample.kt:ext-representation-retain"
```

1. The decoded value hands back its retained source, the same `String` instance it was decoded from.
2. A constructed value has no source, so its text is computed fresh.

Equality works across representations:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CustomRepresentationExample.kt:ext-representation-equality"
```

1. The same extension, decoded from DER. The registered extension provider returns a `BasicConstraints`.
2. Both values encode to identical DER bytes.


## Digest, MAC, and KDF Providers

A custom digest needs two providers. `Asn1DigestAlgorithmProvider` maps an `X509AlgorithmIdentifier` to your digest
identifier in `decodeFromAsn1` and back in `encodeToAsn1`, and `DigestOperationProvider` computes the digest in
`doDigest`. The identifier itself implements `Digest`.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/OperationProviderExamples.kt:ext-digest-provider"
```

1. Digest identifiers are semantic classes, so they come with their own source storage.
2. One object can serve both roles.
3. Return `null` for digests that are not yours.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/OperationProviderExamples.kt:ext-digest-use"
```

MACs work the same way. Your identifier implements `MessageAuthenticationCode`, `Asn1MACAlgorithmProvider` maps it to
and from an `X509AlgorithmIdentifier` (`decodeFromAsn1`, `encodeToAsn1`), and `MessageAuthenticationCodeOperationProvider`
computes the MAC in `doMAC`.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/OperationProviderExamples.kt:ext-mac-provider"
```

1. Calling `digest` runs the registered digest providers using the combined key and message sequence.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/OperationProviderExamples.kt:ext-mac-use"
```

_Supreme_'s built-in HMAC uses the same nested lookup. If the digest lookup is exhausted before the message iterator
has been obtained, a later MAC provider can still compute the tag over the full message. Once the iterator has been
obtained, a decline fails with `IllegalStateException`, and the sequence stays with the current attempt. This guard
applies to digest and MAC providers alike, one-shot and stream-backed inputs included.

Digest and MAC identifiers convert through their ASN.1 providers, with `.asn1.toDer()` and `fromAsn1(...)`.

KDFs need an operation only: your identifier implements `KDF`, and `KDFOperationProvider` derives the key in
`deriveKey`.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/OperationProviderExamples.kt:ext-kdf-provider"
```

1. A KDF identifier can be as small as an object that implements `KDF`.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/OperationProviderExamples.kt:ext-kdf-use"
```

A KDF can build on another operation, as HKDF builds on a MAC. Its adapter decides whether a decline from that inner
lookup can safely reach the caller.

## Signatures

A signature scheme has two halves: data formats and operations.

For the data formats, your algorithm identifier implements `SignatureAlgorithm`, your signature class `Signature`,
your public key `PublicKey`, and your private key `PrivateKey`, most likely `PrivateKey.WithPublicKey`.
Four representation providers map them to and from ASN.1:

- `Asn1SignatureAlgorithmProvider` maps an `X509AlgorithmIdentifier` to your algorithm in `decodeFromAsn1`.
- `SignatureFormatProvider` parses `X509SignatureValue`s for a given algorithm in `parseSignature`.
- `Asn1PublicKeyFormatProvider` implements `decodeFromAsn1` and `decodeFromDidKey`. If your keys have no did:key form, return `null` from the latter.
- `Asn1PrivateKeyFormatProvider` implements `decodeFromAsn1`.

Each of the four also exposes `encodeToAsn1` for the corresponding _Signum_ type. Return `null` for values your
provider does not support; a value it recognises but cannot parse throws instead, as described in
[Registration and Ordering](#registration-and-ordering). The encoding methods default to `null`, so a decode-only
provider is perfectly valid.

The `.asn1.toRepresentation()` extensions reuse a matching retained source or ask the registered providers to construct
the wire model, and producing another format leaves the original source alone. In your provider, construct the model
directly rather than recursively calling the same base conversion.

!!! info "Metadata that not every format can carry"
    If your algorithm carries metadata that only some formats can express, override `SignatureAlgorithm.equalsCryptographically` and `cryptographicHashCode` together.
    Both default to `equals` and `hashCode`. _Signum_ uses them wherever it compares the signature algorithms of certificates, certification requests and signatures, and whenever it checks a signer or verifier against the algorithm of the data.
    `EcdsaAlgorithm` ignores `requiredCurve` this way, because X.509 identifiers do not carry it.
    The overrides must form an equivalence relation that holds whenever `equals` holds.

For the operations, implement:

- `SignatureVerifierProvider`, which hands out verifiers for your algorithm.
    - If you depend on _Supreme_, its platform verifiers make good templates: adapt `SupremeJVMVerifierProvider` and
      `SupremeCCVerifierProvider`. These templates need the [platform mapping providers](#platform-mappings), too.
- `InMemoryKeysProvider`, which creates signers:
    - `makeEphemeralSigner` creates ephemeral keys (for `Signer.Ephemeral`).
        - It needs a DSL extension property for an `EphemeralSignerConfiguration._algSpecific` option; see [DSL Extensibility](#dsl-extensibility).
    - `createSignerForKey` creates signers for existing keys, in memory or [elsewhere](#signing-on-a-remote-hsm).
        - With _Supreme_, you can once again reuse its platform classes as templates: `SupremeJVMInMemoryKeysProvider`
          and `SupremeIosInMemoryKeysProvider`. These, too, need the platform mapping providers.

A generic signature's BIT STRING does not say which algorithm produced it. Decode it as `AbstractSignature`, then
attach the algorithm with `withSignatureAlgorithm`.

### A Cursory Signature Scheme

The cursory scheme is a deliberately silly signature scheme, built only to show every moving part.
It is, as the name suggests, not secure in the slightest: one bit of key, one bit of signature, and an attacker who needs nothing more than a coin toss.
Please do not protect anything you care about with it, not even a single bit.
[Bring your own signature scheme](examples.md#bring-your-own-signature-scheme) walks through it, too, using the same regions.

The scheme's types come first: an algorithm, a signature, a public key and a private key.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-types"
```

1. The scheme implements `SignatureAlgorithm`, so that it has an identity in Signum. There is nothing to configure, so an `object` suffices.
2. Each semantic class carries its own source storage, which remembers the representation an instance was parsed from.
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
3. `sign` suspends. `SignatureResult.make` maps a user-initiated cancellation, such as `UnlockFailed`, to `SignatureResult.Failure`. If your signer dismisses a user prompt because its caller was cancelled, report cancellation instead.
4. This scheme refuses pre-hashed input: it needs the data's first bit, and a one-bit digest would have been of little help anyway.
5. **The entire signing algorithm**: XOR the message bit with the key bit. Anyone who sees one message and its signature learns the key: one bit in, one bit out, zero bits of secrecy left.
6. Exporting key material requires the `SecretExposure` opt-in, which makes such call sites easy to find. It is rather a formality here, since the secret is a single bit.
7. The verifier needs nothing but the public key, which, as discussed, is also the private key.
8. Signatures of any other scheme are rejected.
9. The verifier recomputes the expected bit and compares. It reports failure with `InvalidSignature`, and not a generic exception. A forger succeeds with a probability of one half, so the scheme offers precisely one bit of security: two attempts suffice on average.

Key generation takes options, so the scheme adds its own block to the DSL:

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
2. Return `null` for everything that is not yours, so that other providers get their turn.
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
3. Key generation: flip a coin. A fair coin toss yields one bit of entropy, which is the most that this scheme can ever hold. `kotlin.random.Random` is **not** a cryptographically secure random number generator. That is fine for a scheme without any security, and never for a real one.
4. Signers for existing keys are only created for the cursory scheme. For every other algorithm, the provider declines.
5. The right algorithm with the wrong kind of key is a programming error, so this throws instead of declining.
6. The verifier factory declines everything that is not the cursory scheme.

Registration is a plain extension function on `Signum`, called once at startup:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-register"
```

1. Every provider interface is registered separately, even though one object implements the four representation providers.
2. Providers registered later are tried first.
3. An extension function on `Signum`, named `installXxx`: the pattern to follow for any extension library, just like `Signum.installSupreme()`. The `lazy` above registers the providers on the first call only, so further calls do nothing.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-register-call"
```

1. Call it once, at startup, before any business logic. From here on, _Signum_ decodes, signs and verifies the scheme.

Now the scheme is a full citizen of the ASN.1 world:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-asn1"
```

1. Algorithm identifiers decode to your scheme. `asn1` encodes a value, and `toDer()` yields the bytes.
2. The round trip yields the scheme itself. The assertion is there because this example runs as a test; production code does not need it.
3. Public keys round trip through `SubjectPublicKeyInfo`, and equal their original.
4. A signature does not know its algorithm. The verifier supplies it.

Signing and verifying work as with any other algorithm:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-sign"
```

1. Your option block selects your provider. `bit = true` fixes the key, i.e. all of it.
2. A single byte with its top bit set: the one bit that the scheme looks at.
3. Signing returns a `SignatureResult`, and `.signature` unwraps it.
4. Verifiers are looked up through `SignatureVerifierProvider`, so the call is the same as for built-in algorithms.
5. Verification returns `SignatureVerifier.Success` or throws `InvalidSignature`.
6. Flipping the top bit changes the verdict, as it should. Flipping any of the other 7 bits does not, which is rather the problem. The assertion is there because this example runs as a test.

And because the scheme implements `SignatureAlgorithm`, `PublicKey` and `Signature`, it even makes it into X.509 certificates:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursorySignatureExample.kt:ext-cursory-certificate"
```

1. A throwaway key for the scheme. Of the two keys that exist, this is the other one. Both are equally secure.
2. The same name is used as issuer and as subject, so the certificate is self-signed.
3. A fixed instant keeps the example deterministic.
4. The to-be-signed part of the certificate. The named arguments speak for themselves.
5. The certificate names the scheme as its signature algorithm. This works because the scheme is registered as an `Asn1SignatureAlgorithmProvider`.
6. The certificate is signed with the new scheme. A DER `SEQUENCE` always starts with the byte `0x30`, so the one bit that is signed is always zero. Every certificate signed with the same key therefore carries the same signature.
7. A DER round trip, which parses the certificate through the scheme's representation providers.
8. The parsed certificate equals the original. The assertion is there because this example runs as a test.
9. The parsed certificate verifies against its own key.

Give the scheme JOSE and COSE identifiers, and it works in JWS and COSE, too; see [JOSE and COSE](#jose-and-cose).

### Signum on the Web with cryptography-kotlin

_Signum_ does not have to implement every operation itself. A provider can delegate to another crypto library, and
[Signum on the web with cryptography-kotlin](examples.md#signum-on-the-web-with-cryptography-kotlin) does exactly that:
about 90 lines of `SignatureVerifierProvider` and `InMemoryKeysProvider` on top of cryptography-kotlin's WebCrypto
backend, and _Signum_'s ECDSA signing and verification run on the web.
**Not a single line of _Signum_ changes**: the public provider API has everything it takes.

Three details are worth knowing, because they apply to any provider that wraps an asynchronous library:

- The factory (`createSignerForKey`) only wraps the key, and the asynchronous key import happens on the first `sign`.
- The provider brings its own `ec { }` block, via the same `defaultOption` hook as in [DSL Extensibility](#dsl-extensibility).
  Two providers that each define an `ec` block do not share configuration vocabulary.
- WebCrypto cannot sign pre-hashed input, so the signer rejects it. The typed `EcdsaAlgorithm.signerFor` casts to `ECDSASigner`, which that signer is not, so the example uses `SignatureAlgorithm.signerFor`.

### Signing on a Remote HSM

A key on a remote HSM or in a cloud KMS needs no new semantic types. The algorithm, the public key and the signature
are the built-in ones; only the private key is out of reach. What changes is where the signing happens, and that is the
job of an operation provider.

The signer hashes locally and sends the HSM only the digest. Its `sign` computes the digest with
`SignatureInput.convertTo(digest)`, makes the network call and turns the reply into a `Signature`. `sign` suspends,
so it can wait for the reply. For schemes that hash as part of signing, such as EdDSA and ML-DSA, the HSM usually
needs the message itself. Verification needs nothing but the public key, so it stays local.

Such a `Signer`, handed out by a function of yours, already works with everything that takes a `Signer`, JWS and COSE
included. For `signerFor` to find it, you need one small type: `createSignerForKey` claims private keys, so the HSM key
gets a `PrivateKey.WithPublicKey` of its own that holds a handle instead of key material. An `InMemoryKeysProvider`
then claims that type and declines everything else. Its signers are `Signer.WithExportableKey`, and exporting returns
the handle, which reveals nothing. Despite the provider's name, nothing requires the key to be in memory. Call
`SignatureAlgorithm.signerFor`, because the typed `EcdsaAlgorithm.signerFor` only takes an `EcdsaPrivateKey`.

Network failures are ordinary provider failures: [Cancellation](#cancellation) and [Outages](#outages) say how to
report them.

MAC keys are the exception. A `MessageAuthenticationCodeOperationProvider` receives the key as bytes, so a MAC key that
never leaves the HSM does not fit.

### App Attest Client Data

`IosHomebrewAttestation.ClientData` encodes RSA keys and EC keys on the built-in curves in the original JSON form.
For any other key, it emits an integer `version` of `2` and encodes and decodes the key as a base64url DER
SubjectPublicKeyInfo through the registered public-key representation provider, so install that provider before preparing or
parsing client data. App Attest binds the exact `clientDataJSON` bytes to the App Attest key. That proves nothing
about possession of the key inside them, so use a separate proof of possession for it, like signing an `IosHomebrewAttestation`
with the key it is supposed to attest.

## JOSE and COSE

_Indispensable Josef_ and _Indispensable Cosef_ ask providers three things about signature algorithms:

1. Which identifiers exist
2. Which identifier the signers of an algorithm emit
3. Wow signature values are parsed and encoded

Implement `JwsSignatureAlgorithmProvider` for JWS and `CoseSignatureAlgorithmProvider` for COSE. Everything else about your
scheme (signers, verifiers, ASN.1 formats) stays with the core providers from [Signatures](#signatures), except its
public keys as JWKs and COSE_Keys, which have providers of their own
([Keys as JWK and COSE_Key](#keys-as-jwk-and-cose_key)).

- `decodeFromJws(identifier)` and `decodeFromCose(value)` decode your identifiers to values you create as
  `JwsAlgorithm.Signature(identifier, algorithm)` and `CoseAlgorithm.Signature(coseValue, algorithm)`, and return `null`
  for any other identifier. They are the JOSE and COSE counterparts of `decodeFromAsn1`.
  Algorithm values are compared by identity: create each value once, keep it in your provider, and hand out that instance.
- `encodeToJws(SignatureAlgorithm)` and `encodeToCose(SignatureAlgorithm)` claim the identifier that signers of an algorithm
  emit: return one of your decodable values for your algorithms and `null` for any other. They default to `null`, so an
  identifier that is only decoded decodes, but no signer emits it.
- `parseJwsSignature` and `parseCoseSignature` receive the `SignatureAlgorithm` and the signature value (`JwsSignatureValue`,
  `CoseSignatureValue`). Return `null` for algorithms that are not yours, and throw if the bytes are malformed for yours.
  Construct a fresh `Signature` directly from the bytes and check their length. Do not go through `X509SignatureValue`, whose
  content is DER for ECDSA: JOSE and COSE require the IEEE P1363 form.
  For the same reason, an ECDSA signer of yours has to return an `EcdsaSignature.DefiniteLength`. A signature parsed from
  DER does not know the size of its curve until you tell it with `withCurve`.
- `encodeToJws(Signature)` and `encodeToCose(Signature)` encode your signature values and return `null` for any other
  signature. They default to `null`.

A signature decoded from a JWS or COSE structure retains its `JwsSignatureValue` or `CoseSignatureValue` as source, so
`joseBytes` and `coseBytes` reproduce the received bytes exactly. Any other format is computed by the providers.

Here is the scheme from [A Cursory Signature Scheme](#a-cursory-signature-scheme) with a JWS and a COSE identifier of its own:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursoryJoseCoseExample.kt:ext-cursory-jose-cose-formats"
```

1. One object implements the JWS and the COSE provider. The member names do not clash, so it can implement the core ASN.1 representation providers as well (delegated to the `CursoryFormats` from above).
2. A JWS `alg` value of your own. Use a collision-resistant name, or one registered with IANA, for a real scheme.
3. A COSE algorithm identifier from the private-use range (below -65536).
4. Your identifiers decode to your values, and every other identifier is declined with `null`. Return the same instances every time.
5. Claiming the scheme makes its signers emit these identifiers: `toJwsAlgorithm()` and `toCoseAlgorithm()` ask the newest provider first. Any other algorithm is declined with `null`.
6. Parsing is keyed on the `SignatureAlgorithm`, so the JWS and COSE parsers can share the code.
7. Encoding a signature value returns `null` for signatures of other schemes, so that other providers get their turn.
8. Anything that is not the cursory scheme is declined.
9. A cursory signature value is exactly one byte. Anything else is malformed, and throwing reports it.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursoryJoseCoseExample.kt:ext-cursory-jose-cose-register"
```

1. Install the built-in JWS and COSE providers first, so that yours are registered after them and take precedence.
2. Each provider interface is registered separately. `CursoryKeyFormats` makes the scheme's public keys JWKs and COSE_Keys; see [Keys as JWK and COSE_Key](#keys-as-jwk-and-cose_key).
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
4. The header decodes to the registered instance. The assertion is there because this example runs as a test.
5. Verification is the same as for any other algorithm.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursoryJoseCoseExample.kt:ext-cursory-cose"
```

1. `toCoseAlgorithm()` yields the registered COSE identifier, -65600. `CursoryCoseHeader` is a minimal `CoseHeader` with only `alg`.
2. Decoding parses the signature through `parseCoseSignature`.
3. Verification is the same as for any other algorithm.

### Identifiers, Shadowing and Signer Selection

Decoding an identifier yields the value of the newest provider whose `decodeFromJws` or `decodeFromCose` returns one,
following [Registration and Ordering](#registration-and-ordering). Identifiers of the families that are not
provider-based (MAC, JWE, symmetric, hash and HPKE algorithms) are decoded before any signature provider is asked, so a
signature provider cannot hijack them. An identifier that no provider decodes fails to decode in a JWS or COSE header with a
`SerializationException`; as the `alg` of a `JsonWebKey`, it decodes to `JsonWebAlgorithm.UNKNOWN`, and as the `alg`
of a `CoseKey`, to `CoseAlgorithm.UNKNOWN`.

The way back, `toJwsAlgorithm()` and `toCoseAlgorithm()`, follows [Registration and Ordering](#registration-and-ordering)
as well: the newest provider whose `encodeToJws` or `encodeToCose` claims the `SignatureAlgorithm` decides the
identifier. The built-ins claim their own values, and JOSE claims curveless ECDSA as `ES256`, `ES384` or `ES512` by
digest (RFC 7518 Section 3.4).

Decoding an identifier and claiming an algorithm are separate on purpose. A provider that adds another identifier for an
existing algorithm (say, a private name that some deployment uses for `ES256`) decodes it but does not claim the
algorithm, so the `alg` that existing signers emit stays the same. Claiming the algorithm switches its signers to the
new identifier.

The value returned is what decoding the claimed identifier yields, so encoding and decoding agree. It must be
cryptographically equal to the algorithm and admit its required curve; otherwise, the mapping throws
`UnsupportedCryptoException` instead of asking older providers.

A provider registered after the built-ins can **shadow** a built-in identifier, such as `ES256` or `-7`. This follows
the same trust model as overriding OIDs and verifiers in _Indispensable_, and it has consequences:

!!! warning "A shadow redefines what a received identifier means"
    * Only register providers you trust. A shadow decides what a received `ES256` means.
    * A JWS or COSE structure signed with the built-in constant (e.g. `JwsAlgorithm.Signature.ES256`) decodes to the shadow, which is not the constant (`!==`). Compare algorithms by identifier, or with `equalsCryptographically`, rather than by identity.
    * A shadow of `ES256` that is not bound to P-256 removes the curve binding of RFC 7518 Section 3.4 for signing and for verification.
    * Signers are selected for what the header's identifier decodes to. With `ES256` shadowed on a curve other than P-256, a header holding the built-in `ES256` constant selects a signer on the shadow's curve, not a P-256 signer, and the result decodes to the shadow and verifies.
    * `JwsSigner` maps every signer's algorithm when it is constructed. With `ES256` shadowed on a curve other than P-256, constructing a `JwsSigner` for a P-256-bound signer fails. `CoseSigner` also accepts an ECDSA signer whose algorithm maps only without its required curve, so the same signer is accepted.

`JwsSigner` and `CoseSigner` accept a header algorithm only if a registered provider decodes its identifier to that very
value (so that the result can be decoded again). They match signers against what decoding the header's identifier yields, since only the identifier goes on the wire: the
algorithm must be cryptographically equal to the signer's, an ECDSA key must be on a curve both algorithms admit, and an RSA key must
meet the algorithm's minimum size.

### Keys as JWK and COSE_Key

A public key becomes a JWK through `jsonWebKey` and a COSE_Key through `coseKey`, and `toPublicKey()` brings either
back. All of these ask representation providers: `JwkPublicKeyFormatProvider` for JWKs and
`CosePublicKeyFormatProvider` for COSE_Keys. The built-ins handle EC keys on P-256, P-384 and P-521 and RSA keys, and
everything else is up for grabs.

A key type of your own is not: `JwkType` and `CoseKeyType` are fixed. New schemes use AKP instead, the generic key
type of [RFC 9964 Section 3](https://www.rfc-editor.org/rfc/rfc9964#section-3), which carries the raw public key in
`pub` and always names its algorithm in `alg`. So for AKP keys, `alg` decides whose key it is.

Keys on a curve of your own do have a key type, EC or EC2. Your provider names the curve in `crv` with
`JwkCurve.UNKNOWN` and `CoseEllipticCurve.UNKNOWN`, and recognizes it by comparing with the same value.

Providers play by these rules:

- **Claim your own keys, decline the rest.** Return `null` for keys, JWKs and COSE_Keys that are not yours: by `kty`, and for AKP keys by the `SignatureAlgorithm` their `alg` decodes to. Providers are asked newest first, as in [Registration and Ordering](#registration-and-ordering).
- **Throw for your own malformed keys.** A `pub` of the wrong length is a broken key of your scheme, not someone else's key. The exception is collected, and if no other provider decodes the key, it ends up in the `UnsupportedCryptoException` that the caller sees.
- **Encode the key, not its metadata.** Return `kty`, the key parameters and, for AKP, `alg`. The `kid`, `use` and key operations belong to whoever publishes the key, who adds them with `copy`.
- **Return fresh instances from decoders.** The caller makes the received JWK or COSE_Key the key's source representation and copies its `kid` to `jwkId` or `coseKid`, as in [Writing Your Own Representation](#writing-your-own-representation).

Here is the cursory scheme with AKP keys of its own:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursoryJoseCoseExample.kt:ext-cursory-key-formats"
```

1. One object serves both formats. The two interfaces are registered separately, next to the signature providers, in `Signum.installCursoryJoseCose()` above.
2. AKP requires an `alg`, and the keys name the scheme's own identifiers from above.
3. Decoding claims AKP keys whose `alg` stands for the cursory scheme and declines everything else with `null`.
4. A cursory public key is one byte. Anything else is a malformed cursory key, and throwing reports it.

From then on, cursory keys travel like any other:

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CursoryJoseCoseExample.kt:ext-cursory-akp"
```

1. `{"alg":"X-CURSORY","kty":"AKP","pub":"AQ"}`: the smallest JWK you will ever see.
2. `{1: 7, 3: -65600, -1: h'01'}`: AKP, the scheme's private-use COSE identifier, and the key byte.
3. Both convert back through `CursoryKeyFormats`. Thumbprints need no extra work: JWK and COSE Key Thumbprints of AKP keys hash `kty`, `alg` and `pub` ([RFC 9964 Section 6](https://www.rfc-editor.org/rfc/rfc9964#section-6)).

The ML-DSA bridges `josef-mldsa` and `cosef-mldsa` are built this way, for algorithms and keys alike; see
[ML-DSA](mldsa.md#using-it-in-your-projects).

## Curves

`ECCurve` holds named curve parameters. For an external curve over a prime field, implement `PrimeFieldWeierstrassCurve`:
`EcdsaPublicKey` holds a `PrimeFieldWeierstrassCurve.Point`, and _Signum_'s EC arithmetic works on prime fields only, so
ECDSA over binary fields is not supported. External curves can bring their own key formats and sign through the
existing providers.
To construct an `EcdsaPrivateKey.WithPublicKey` on an external curve, register an `EcdsaPublicKeyDerivationProvider`;
_Signum_ also uses the derived point to validate supplied public keys.

```kotlin
--8<-- "at/asitplus/signum/examples/ext/CurveProviderExamples.kt:ext-curve"
```

1. Your curve implements `ECCurve`. That is all a curve needs: it is a type, not a provider.

There is no curve registry. Your curve reaches _Signum_ through the key representation provider that decodes a key on
it (an `Asn1PublicKeyFormatProvider` that recognizes its OID) and hands out your curve instance. _Signum_ has no
lookup by OID or name, so nothing can shadow a built-in curve: the `ECCurve.SECP_*_R_1` constants, the built-in key
parsers and the JOSE and COSE curve mappings always use the built-in instances.

_Signum_'s built-in EC arithmetic and _Supreme_'s built-in operations support P-256, P-384 and P-521. JOSE and COSE
map only those to a JWK or COSE_Key `crv`. Curves are not kotlinx-serializable.

A `PrimeFieldWeierstrassCurve` also decides which points belong to it. An `ECCurve` describes domain parameters: a curve
with a prime-order subgroup of order `order`, and every `PrimeFieldWeierstrassCurve.Point` lies in that subgroup.
Constructing a point checks the curve equation, then asks your curve's `isInSubgroupAssumingOnCurve`. For a cofactor
of 1, return `true`. For a larger cofactor, your curve provides the check itself, with its own arithmetic. This
rejects points of small order, which prevents small-subgroup attacks, e.g. in ECDH.

On the JVM, expose aliases of curve enum constants through getters, for example
`val BP256: PrimeFieldWeierstrassCurve get() = FoobarCurve.BRAINPOOL_P256R1`. A stored alias works as long as class
initialization is acyclic. If an initialization cycle reads the enum constant before it is assigned, a stored alias
captures `null`, permanently. Read the getter only once the enum is initialized.

## Encryption and Key Agreement

_Supreme_'s encryption and decryption are **closed** to providers. HPKE takes parts of your own without any, and ECDH
key agreement is open.

### What Does Not Plug In

You can define your own `SymmetricEncryptionAlgorithm`, supplying `requiredNonceSize` and `authenticationTagSize`
where they apply. For an encrypt-then-MAC construction, implement `SymmetricEncryptionAlgorithmEncryptThenMac` to
supply the inner cipher, the MAC, the preferred MAC key length and the transformations. The standard `SealedBox`
factories use this metadata to check nonce and tag lengths. An OID is not required, because not every algorithm has one. `isBlockCipher` and `isStreamCipher` are independent
classifications, and an external `SymmetricKey` can keep its key material opaque.

But these are **data types only**. _Supreme_'s `encrypt` and `decrypt` do not know them and throw
`UnsupportedCryptoException`. The same goes for external `AsymmetricEncryptionAlgorithm` implementations and for any
`KeyAgreementPrivateValue` that is not ECDH: whoever brings such a type brings its operations, too.
An agreement public value that also implements `PublicKey` can use its registered public-key representation provider for SPKI
encoding.

### HPKE With Parts of Your Own

`HPKE` takes its KEM, KDF and AEAD as objects. Implement `HPKE.KEM`, `HPKE.KDF` or `HPKE.AEAD` and pass your object to
`HPKE`, next to built-in ones or without them. There is nothing to register, and nothing looks a suite up by its
identifiers. The built-in X25519 and X448 KEMs throw `UnsupportedCryptoException`.

### ECDH Through a Provider

ECDH is the exception. _Signum_ selects an `InMemoryKeysProvider` whose signer implements `UsableECDHPrivateValue` in two places:

- for **ephemeral** ECDH (`KeyAgreementPrivateValue.ECDH.Ephemeral`), configured through _Supreme_'s `ec { }` option, which your provider has to read (see [DSL Extensibility](#dsl-extensibility)), and
- for **agreement with an `EcdsaPrivateKey`**: _Signum_ asks the registered `InMemoryKeysProvider`s through `createSignerForKey` for an `EcdsaAlgorithm.withSHA256` signer and uses the first one that implements `UsableECDHPrivateValue`. A provider that declines that algorithm for a key is never used for ECDH with it.

So a provider backed by another crypto library can run _Signum_'s ECDH entry points, as long as its signers implement `UsableECDHPrivateValue`. Ephemeral ECDH lives in _Supreme_; without it, only agreement with an `EcdsaPrivateKey` is there.

## Extending Supreme's Signing Providers

_Supreme_ comes with three signing providers: `JKSProvider` on the JVM and Android, `AndroidKeyStoreProvider` and
`IosKeychainProvider`. Each keeps its keys under aliases and interprets its own DSL. For key generation and for the
signers of stored keys, each asks operation providers of its own, newest first. Register one to add a key type that a
signing provider does not know, or to watch what it does. The tabs below show how.

A key on a remote HSM needs none of this; see [Signing on a Remote HSM](#signing-on-a-remote-hsm).

=== "JVM and Android JKS"

    Implement the suspending `JavaKeyStoreOperationsProvider.createKeyPair` and `getJKSSigner`, and return `null` for configurations or stored key types your adapter does not support. In both functions, a null result or a non-fatal failure lets the next operations provider try. JKS takes the public key from the stored certificate and publishes an alias only after both key creation and signer resolution have succeeded.

    The example decorates _Supreme_'s own provider, which is the easiest way in: it only watches what the keystore does.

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

=== "Android Keystore"

    Implement `AndroidKeyStoreOperationsProvider`. `initKeyGenSpec` receives the resolved configuration and returns the JCA algorithm and a builder for the supplied alias, or `null` to decline. The default `generateKeyPair` then applies _Supreme_'s certificate, attestation, authentication and backing policy to the builder.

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

    After `Signum.installSupreme()`, register your provider with `ServiceLoader.register<AndroidKeyStoreOperationsProvider>(...)`. Null results and non-fatal generation failures let the next operations provider try. If key creation fails, _Supreme_ removes any Android Keystore entry that the call created for the alias.

    `AndroidKeystoreSigner` supplies the authenticated signing flow: pass the JCA signature name Android Keystore accepts, and override `parseSignatureFromJca` to map native signature bytes.

    Override `supportsStrongBox(algorithm)` (it requires `@OptIn(SignumInternals::class)`) to return `false` for a TEE-only algorithm. With `strongBox = PREFERRED`, _Supreme_ then skips StrongBox for that algorithm, and `REQUIRED` fails before generation. To require hardware backing, set `hardware { backing = REQUIRED }`.

=== "iOS Keychain"

    Implement `IosKeychainOperationsProvider.getOperationsBundle` to supply the native key type, size, purposes and
    algorithm metadata. _Supreme_ adds the alias tags and access control, generates and stores the keys, and performs
    the configured App Attest binding. Return `null` for configurations that are not yours.

    Implement `makeIosSigner` to recognize the stored algorithm metadata and construct an `IosSigner` subclass. Its
    protected constructor and `secKeyType` hook require `@OptIn(SignumInternals::class)`, which is why the example
    decorates _Supreme_'s own provider instead of bringing a signer class.
    A provider that does bring its own signer supplies the signature algorithm and implements `bytesToSignature` with
    the existing `IosMappingProvider` signature parser. The superclass takes care of private-key retrieval,
    authentication prompts and their reuse, signing permission, native signing and unlock errors.

    Your signer must also implement `isSecureEnclaveBacked()`. Only you know how to ask about your key type, so there is
    no default. For a key that is a Keychain `SecKey`, return `isSecKeySecureEnclaveBacked()`, which asks the Keychain. Find
    out from the key on every call rather than recording the answer when you create it, and never prompt the user.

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

    Register the operations and mapping providers after `Signum.installSupreme()`, and use the existing `IosKeychainProvider` alias methods.

    **Keys outside the Keychain (CryptoKit).** Some native keys cannot be held as a `SecKey`. CryptoKit's Secure Enclave
    ML-DSA keys are one example: they are restored from their `dataRepresentation`. For these, implement
    `IosKeychainOperationsProvider.generateOpaqueKey` (it requires `@OptIn(SignumInternals::class)`). _Supreme_ passes
    the `SecAccessControl` built from the requested protection. It includes `privateKeyUsage` unless
    `backing = DISCOURAGED`, so reject backings you cannot honour. Return an `IosOpaqueKey` holding the public key, the
    bytes that restore the native key, whether the Secure Enclave was used, and the algorithm metadata. For
    configurations that are not yours, return `null`, without side effects.

    _Supreme_ stores these bytes, the public key and the key metadata in one Keychain record under the alias, with the
    requested availability and backup policy. It runs the App Attest binding, rejects duplicate aliases, rolls back
    failed creations, and deletes the record even if the adapter is not installed.
    `makeIosSigner` selects the signer from the stored algorithm metadata, as above.

    The signer overrides `signNative`. It reads its bytes with `loadOpaqueKeyBlob()` and performs the native operation
    inside `withUnlockContext`, which supplies the `LAContext` the native key must use (`null` if no unlock is needed)
    and records the authentication for timed reuse only after the operation succeeds. The signer must check that the
    restored key matches `publicKey`, and it must throw `UnlockFailed` for cancelled or failed authentication.
    For `isSecureEnclaveBacked()`, ask the framework that restores the key: our ML-DSA signer checks whether CryptoKit loads
    the stored bytes as a Secure Enclave key.
    Opaque signers never take the Keychain `SecKey` path; if one does, it fails with `UnsupportedCryptoException`. For keys with a reuse timeout, `trySetupUninterruptedSigning` evaluates the
    device-owner authentication policy on the context through `preAuthenticateOpaque`. Override `preAuthenticateOpaque`
    (or `trySetupUninterruptedSigning`) to perform an authenticated native operation instead.

Define one DSL extension property on `PlatformSigningKeyConfigurationBase<*>._algSpecific` for your algorithm (see
[DSL Extensibility](#dsl-extensibility)) and use it across all platform providers, so that common code selects the same
algorithm on every platform. Add a signer-option extension only if the signer needs extra configuration.

## Platform Mappings

Sometimes you need to talk to the platform directly. _Indispensable_ converts _Signum_ types to and from JCA and iOS
Security framework types, and your algorithms can join in. Some of _Supreme_'s platform providers (JKS, Android
Keystore, iOS Keychain) rely on these conversions, too. Platform types are converted on demand and keep no source.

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

A custom extension implements `CertificateExtension`, with its OID, critical flag and source storage.
A `CertificateExtensionProvider` converts between that semantic type and `X509CertificateExtension`. Register it with
`ServiceLoader.register<CertificateExtensionProvider>(MyExtensionProvider)`, return `null` for types or OIDs that are
not yours, and throw when the body of a recognised OID is malformed.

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

`Name.fromString` hands each `type=value` pair to `decodeATV`. The type arrives as a `StringAlias` in upper case, or
as an `OID` if it is written in dotted form. The value arrives as a `StringValue`, or as a `ByteArrayValue` holding
the BER encoding if it is written as `#` and hex. Return `null` for pairs that are not yours, and the next provider
gets the same input. `encodeATV` goes the other way for RFC 4514 output and should prefer a `StringAlias` over an
`OID`. `wellKnownAttributeOidForAlias` looks up the core alias table.

The core provider supplies standard names, aliases and generic text attributes; text construction does not initialize
`Signum.Der`. Provider-only registration also works after earlier name lookups or DER use. Unknown dotted OIDs with
supplied text become generic `TextAttributeTypeAndValue` values with empty source storage. RFC 4514 `#` hex values
remain explicitly encoded ASN.1 and go through ASN.1 decoding.

The built-in PKIX adapters return `null` for unrecognised OIDs and name choices. A known OID or name with a malformed
body throws, so that another codec can try it. Where a codec supports unknown values, an exhausted lookup produces a
generic ATV instance that retains the source representation. To retry a previously unknown value after adding a
provider, decode its retained source representation again.

RDN construction checks only the structure, so names and certificates can retain attributes nobody interprets.
Semantic constructors perform basic checks; certificate-path validation is the job of separate validators.

Encoding back to the source format preserves its representation, invalid payloads included. Converting to another
format requires a provider that supports it. Certificate serial-number parsing is lenient; programmatic serial-number
construction is strict.

`PolicyQualifierAsn1Provider` and `CsrAttributeAsn1Provider` extend policy qualifiers and certification request
attributes the same way. Certificate validation is another story: it has [interfaces only](#current-limitations).

## DSL Extensibility

Most of _Signum_'s configuration is written in a DSL, for example `Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }`.
Under the hood, it is built on our DSL data structures; [`ConfigurationDSL.kt`](https://github.com/a-sit-plus/signum/blob/main/indispensable/src/commonMain/kotlin/at/asitplus/signum/dsl/ConfigurationDSL.kt)
has the details, if you are curious.

The DSL grows through extension properties, which is how a module adds blocks of its own. Some extension points ask
you to define algorithm-specific options:

- To **define a new mutually exclusive option**, define an extension property on the DSL structure using the `option(...)` member of the given generic:
  `_algSpecific.option("at.mypackage.mylibrary.foobar", ::FoobarAlgSpecificConfiguration)`.
  The string key must differ from every other option of this generic, or behaviour is undefined, so pick a key that is
  unmistakably yours.
  The configuration class extends `DSL.Data`, or an indicator subclass where the generic holder specifies one, such as `EphemeralSignerConfiguration.AlgorithmSpecific` here.
  In your provider (for example in `InMemoryKeysProvider::makeEphemeralSigner`), read `.v` on the accessor to find out whether your algorithm was selected; it is `null` if not.
- To **apply defaults when nothing was configured**, use `defaultOption(...)` instead of `option(...)`. It applies your defaults if no option was chosen at all, and yields `null` if a *different* provider's option was chosen, so that your provider declines.
  Read it with `DSL.options(config.yourBlock)`.
  This is how a general-purpose provider can claim the unconfigured `Signer.Ephemeral()`. _Supreme_'s `ec` is such an option, with P-256 as its default. A provider registered after _Supreme_ is asked first, so register such a provider deliberately: it captures every unconfigured call.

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

Two providers that each define their own `ec { }` block do not share configuration vocabulary, so name your blocks
with care.

- To **integrate a DSL property** that does not interact with existing ones, define an extension property on the DSL structure using its `childOrDefault`, `childOrNull` (and so on) methods.
  Again, the string key must differ from all other DSL properties of this type, or behaviour is undefined.
  The nested configuration class extends `DSL.Data`, and may have nested DSL data structures of its own.
  Nothing but convention makes this an extension property: you could place the same property, with or without a
  backing field, inside the DSL class itself.
  The classes returned from `childOrNull` and friends are only accessors into the generic storage of `DSL.Data`.
  Only generic accessors (the objects you call `.option` on) hold their own storage and need backing fields.
  Refer to [`ConfigurationDSL.kt`](https://github.com/a-sit-plus/signum/blob/main/indispensable/src/commonMain/kotlin/at/asitplus/signum/dsl/ConfigurationDSL.kt) and the [`DSLInheritanceDemonstration`](https://github.com/a-sit-plus/signum/blob/main/supreme/src/commonTest/kotlin/at/asitplus/signum/supreme/dsl/DSLInheritanceDemonstration.kt)/[`DSLVarianceDemonstration`](https://github.com/a-sit-plus/signum/blob/main/supreme/src/commonTest/kotlin/at/asitplus/signum/supreme/dsl/DSLVarianceDemonstration.kt) test sources to customize your DSL data structures fully.
  Retrieve the configured structure with `.v` on the accessor, for example inside `JavaKeyStoreOperationsProvider.getJKSSigner`, to select the `SignatureAlgorithm` based on the key and the configuration.

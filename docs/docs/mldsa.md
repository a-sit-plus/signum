![ML-DSA](assets/mldsa.png){ .sg-logo-centered }

# ML-DSA Add-on

Quantum computers capable of breaking ECDSA and RSA are not here yet, but signatures made today may have to hold up
once they are. The ML-DSA add-on brings the post-quantum signature algorithms ML-DSA-65 and ML-DSA-87 to every layer of
_Signum_, from data types to hardware-backed keys.

ML-DSA is standardized in [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881)
defines its X.509 algorithm identifiers and key formats, and [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964) its use
in JOSE and COSE. The add-on consists of four modules, each a provider in the sense of the
[Terminology](extensibility.md#terminology):

<div class="sg-nowrap-code" markdown>

| Module | Provides | Coordinates |
|--------|----------|-------------|
| `indispensable-mldsa` | Semantic types and representations: algorithms, keys, signatures and their ASN.1 formats, on all _Indispensable_ targets | `at.asitplus.signum:indispensable-mldsa`<br>[![indispensable-mldsa version](https://img.shields.io/maven-central/v/at.asitplus.signum/indispensable-mldsa?label=&logo=apachemaven&logoColor=white&labelColor=141c23&color=005b79){ .sg-version }](https://central.sonatype.com/artifact/at.asitplus.signum/indispensable-mldsa) |
| `supreme-mldsa` | Operations and platform mappings: key generation, signing and verification on the JVM, Android and iOS | `at.asitplus.signum:supreme-mldsa`<br>[![supreme-mldsa version](https://img.shields.io/maven-central/v/at.asitplus.signum/supreme-mldsa?label=&logo=apachemaven&logoColor=white&labelColor=141c23&color=005b79){ .sg-version }](https://central.sonatype.com/artifact/at.asitplus.signum/supreme-mldsa) |
| `josef-mldsa` | ML-DSA in JWS, and ML-DSA keys as JWKs ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)) | `at.asitplus.signum:josef-mldsa`<br>[![josef-mldsa version](https://img.shields.io/maven-central/v/at.asitplus.signum/josef-mldsa?label=&logo=apachemaven&logoColor=white&labelColor=141c23&color=005b79){ .sg-version }](https://central.sonatype.com/artifact/at.asitplus.signum/josef-mldsa) |
| `cosef-mldsa` | ML-DSA in COSE, and ML-DSA keys as COSE_Keys ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)) | `at.asitplus.signum:cosef-mldsa`<br>[![cosef-mldsa version](https://img.shields.io/maven-central/v/at.asitplus.signum/cosef-mldsa?label=&logo=apachemaven&logoColor=white&labelColor=141c23&color=005b79){ .sg-version }](https://central.sonatype.com/artifact/at.asitplus.signum/cosef-mldsa) |

</div>

!!! info "ML-DSA-44 is not supported"
    ML-DSA-44 is standardized in FIPS 204 and not known to be broken, but it targets NIST security category 2, a
    smaller security margin than we are comfortable with. ML-DSA-65 and ML-DSA-87 target categories 3 and 5.
    _Signum_ does not recognize the ML-DSA-44 OID, so ML-DSA-44 keys and signatures decode like those of any other
    unsupported algorithm.

## Using it in your Projects

The four ML-DSA modules share a version of their own, separate from _Indispensable_ and _Supreme_. Their API is
experimental: the add-on works, but we reserve the right to change its API. Each ML-DSA release depends on the
_Indispensable_ and _Supreme_ releases it was built against. What you declare depends on what you need:

* **Data types and formats only:** `at.asitplus.signum:indispensable-mldsa:<mldsaVersion>`, on all _Indispensable_
  targets.
* **Signing and verification:** `at.asitplus.signum:supreme-mldsa:<mldsaVersion>`. It brings `indispensable-mldsa`
  and _Supreme_ with it. _Supreme_ runs on the JVM, Android and iOS only, so if your project also targets JS, Wasm or
  the like, declare it in a source set that covers only those three.
* **JWS and COSE:** `indispensable-josef` or `indispensable-cosef` as usual, plus the matching bridge, `josef-mldsa`
  or `cosef-mldsa`.

!!! tip "Bridges come along by themselves with modulator"
    `josef-mldsa` and `cosef-mldsa` are bridges, built with [modulator](https://github.com/a-sit-plus/modulator).
    `josef-mldsa` connects `indispensable-josef` with `indispensable-mldsa`; `cosef-mldsa` connects
    `indispensable-cosef` with `indispensable-mldsa`. Apply the modulator Gradle plugin
    (`at.asitplus.gradle.modulator`), and you never declare a bridge yourself: the moment you depend on both modules it
    connects, modulator adds it for you. Without the plugin, declare the bridge like any other dependency.

Nothing installs itself. Call the install function of every module you use once at startup, even in applications that
only verify:

<div class="sg-nowrap-code" markdown>

| Module | Install call | Installs |
|--------|--------------|----------|
| `indispensable-mldsa` | `Signum.installIndispensableMlDsa()` | ASN.1 formats and `did:key` |
| `supreme-mldsa` | `Signum.installSupremeMlDsa()` | Formats and operations (no need to install `indispensable-mldsa` as well) |
| `josef-mldsa` | `Signum.installJosefMlDsa()` | JWS algorithms `ML-DSA-65` and `ML-DSA-87` and AKP JWKs, see [ML-DSA in JOSE](indispensable-josef.md#ml-dsa) |
| `cosef-mldsa` | `Signum.installCosefMlDsa()` | COSE algorithms `-49` and `-50` and AKP COSE_Keys, see [ML-DSA in COSE](indispensable-cosef.md#ml-dsa) |

</div>

For signing and verification, that boils down to:

```kotlin
--8<-- "at/asitplus/signum/examples/mldsa/MlDsaExamples.kt:mldsa-install"
```

## Signing and Verification

Post-quantum or not, an ML-DSA key is created like any other key. Ask for `mlDsa { }` (package
`at.asitplus.signum.dsl`) and pick a parameter set:

```kotlin
--8<-- "at/asitplus/signum/examples/mldsa/MlDsaExamples.kt:mldsa-sign"
```

1. `Signer.Ephemeral` creates a software key, on the JVM, Android and iOS alike.
2. `MlDsaSignatureAlgorithm.ML_DSA_87` hands out a verifier for the public key.
3. As for every other algorithm, `verify` returns `SignatureVerifier.Success` or throws `InvalidSignature`.

### Hardware-Backed Keys

Platform keys take the same `mlDsa { }` block, handed to the platform's signing provider. ML-DSA in secure hardware
is new on both platforms, so both examples prefer hardware and accept a software key where the device offers none.

=== "Android"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/mldsa/MlDsaAndroidExamples.kt:mldsa-keystore-android"
    ```

    1. `AndroidKeyStoreProvider` creates the key inside the Android Keystore. For ML-DSA, the Keystore needs API 37
       and KeyMint 5.
    2. `PREFERRED` asks for secure hardware and settles for a software-backed Keystore key otherwise. Few devices run
       ML-DSA in secure hardware yet, so expect software backing for now. No device documents ML-DSA in StrongBox, so
       _Supreme_ never asks for it, and the key goes to the TEE at best. `REQUIRED` fails instead of falling back.
    3. `isInsideSecureHardware` tells you which one you got.

=== "iOS"

    ```kotlin
    --8<-- "at/asitplus/signum/examples/mldsa/MlDsaIosExamples.kt:mldsa-keychain-ios"
    ```

    1. `IosKeychainProvider` creates the key and stores it in the Keychain. ML-DSA needs iOS 26 or later.
    2. `PREFERRED` puts the key into the Secure Enclave where there is one, and creates a CryptoKit software key
       otherwise. Access control (`protection { }`) works inside the Secure Enclave only, so creating a protected key
       fails without one.
    3. `isSecureEnclaveBacked()` tells you which one you got. We do not take our own word for it: every call asks
       CryptoKit about the stored key. It never prompts the user.

    !!! warning "The simulator's Secure Enclave is an emulation"
        The simulator behaves as if it had a Secure Enclave: `REQUIRED` succeeds and `isSecureEnclaveBacked()` returns
        `true`. That is what you want for tests, but the emulated keys carry the private key in plaintext. Only a real
        device protects them.

The [Apple migration guide](migration-apple.md#example-se-key-protected-by-biometrics) creates a Secure Enclave key
guarded by biometrics. [Key Generation](supreme.md#key-generation) lists all options.

### Platform Support

| | Software keys | Verification | Hardware-backed keys |
|---|---|---|---|
| JVM | Bouncy Castle | JDK 24 or later natively, otherwise Bouncy Castle | – |
| Android | Bouncy Castle | Android 17 or later natively, otherwise Bouncy Castle | Android Keystore, API 37 or later with KeyMint 5 |
| iOS | CryptoKit, iOS 26 or later | CryptoKit, iOS 26 or later | Secure Enclave, iOS 26 or later |

* **Bouncy Castle** works behind the scenes on the JVM and Android, so software keys behave the same on every
  version. We never register it as a global JCA provider, so it stays out of your way. It also imports PKCS#8 keys and
  derives their public keys.
* **Android Keystore keys** are always signed by the Android Keystore, never by Bouncy Castle.
* **JVM key stores:** to keep ML-DSA keys in a `JKSProvider`, select a PKCS#12 provider that supports ML-DSA key
  recovery, such as Bouncy Castle.

## Keys and Encodings

_Indispensable ML-DSA_ brings `MlDsaPublicKey`, `MlDsaPrivateKey` and `MlDsaSignature`, the algorithm identifiers of
RFC 9881, and `did:key` encoding for public keys.

### Public Keys

Public keys use the X.509 `SubjectPublicKeyInfo` structure of RFC 9881, so they decode, encode and convert like every
other public key:

```kotlin
--8<-- "at/asitplus/signum/examples/mldsa/MlDsaExamples.kt:mldsa-public-key"
```

1. PEM and DER work as for every other key. Decoding picks up the parameter set from the algorithm identifier.
2. [`did:key`](https://w3c-ccg.github.io/did-key-spec/) uses the multicodecs `mldsa-65-pub` and `mldsa-87-pub` from
   the [multicodec table](https://github.com/multiformats/multicodec/blob/master/table.csv).

JOSE and COSE have no ML-DSA key type of their own. RFC 9964 uses the generic AKP key type instead, which carries the
raw public key and names its algorithm. With the bridges installed, ML-DSA public keys convert to and from AKP JWKs
([ML-DSA in JOSE](indispensable-josef.md#ml-dsa)) and AKP COSE_Keys ([ML-DSA in COSE](indispensable-cosef.md#ml-dsa)),
thumbprints included. Private keys stay out of both.

Install the bridges before you decode keys, not only before you convert them. A JWK or COSE_Key decoded earlier keeps
its ML-DSA `alg` as an unknown algorithm (`JsonWebAlgorithm.UNKNOWN` or `CoseAlgorithm.UNKNOWN`) after installation, and
`toPublicKey()` refuses it with an `UnsupportedCryptoException`. Decoding it again after installation fixes that, but
installing at startup means you never have to.

### Private Keys

[RFC 9881, Section 6](https://www.rfc-editor.org/rfc/rfc9881#section-6) defines three forms of an ML-DSA private key in
PKCS#8, and `MlDsaPrivateKey` handles all three:

* `seed`: the 32-byte seed from which the key is generated,
* `expandedKey`: the expanded private key of FIPS 204,
* `both`: seed and expanded key together.

PKCS#8 does not carry the public key, so a decoded key is an `MlDsaPrivateKey.WithoutPublicKey`. Signers need the
public key, and _Supreme ML-DSA_ derives it for you:

```kotlin
--8<-- "at/asitplus/signum/examples/mldsa/MlDsaExamples.kt:mldsa-private-key"
```

1. The PKCS#8 document decodes into a private key without its public key.
2. `withPublicKey()` derives the public key. If you already know it, pass it as `withPublicKey(publicKey)`.
3. `signerFor` imports the key into a signer.

!!! warning "iOS wants the seed"
    CryptoKit restores private keys from their seed only. On iOS, `signerFor` and public key derivation
    therefore accept the `seed` and `both` forms (ignoring the expanded key in the latter), but reject keys that hold
    only the expanded key. If you need a key on iOS later, keep its seed. Ephemeral keys on iOS export with their seed.

!!! note "NULL parameters"
    RFC 9881 requires the algorithm parameters to be absent. Not every implementation out there got the memo, so when
    decoding public keys, private keys and signature algorithms, we accept an explicit ASN.1 `NULL` as well and treat
    it like absent parameters. Decoded values re-encode to the bytes they were decoded from, while newly
    constructed values leave the parameters out.

## Examples

Moving to post-quantum signatures does not have to mean betting everything on ML-DSA.
[Dual-Signed JWS](examples.md#dual-signed-jws-es384-plus-ml-dsa-65) signs a firmware release with ES384 and
ML-DSA-65 together, publishes both keys in one JWKS, and shows the verification policy that makes the pair worth more
than either signature alone.

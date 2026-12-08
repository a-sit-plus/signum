![Signum 4](assets/signum-4-dark.png#only-light)
![Signum 4](assets/signum-4.png#only-dark)

# Signum 4 Is Here

_Signum_ 4 is the largest release we have ever shipped. We rebuilt it around providers, which makes it crypto-agile,
and we added post-quantum signature support. The first release went out
as an alpha at the end of 2026, ready for production use from day one, and _Signum_ 4 will keep evolving.
{ .sg-lead }

[Go to the current _Signum_ documentation](https://a-sit-plus.github.io/signum/){ .md-button .md-button--primary }

!!! warning "Signum 3.x gets no more updates"
    You are reading the documentation of _Signum_ 3.x. _Signum_ 4 is the only supported release, and all fixes,
    security hardening included, go into _Signum_ 4 only. The
    [migration guide](https://a-sit-plus.github.io/signum/latest/migration/) gets you there.

## What Changed

### Crypto-Agility and Providers All the Way Down

In _Signum_ 3, the algorithms, key types and encodings were a fixed set. In _Signum_ 4, providers define all of them:
algorithms, encodings, operations and platform integration, _Signum_'s own included. Algorithms, curves and digests
are open types, and keys of algorithms nobody has registered decode as `PublicKey.Unknown` and `PrivateKey.Unknown`
instead of failing.

_Signum_ also separates what a value means from how it is encoded. A public key is a public key, whether it arrived as
X.509 DER, a JWK or a COSE_Key, and decoded values re-encode to the bytes they came from. What a third-party library
adds, from a custom signature scheme to an entire crypto backend, works with the rest of _Signum_ like the built-ins do.  
This also means new targets like JS using SubtleCrypto can be easily added.

### Post-Quantum Signatures with ML-DSA

The ML-DSA add-on brings ML-DSA-65 and ML-DSA-87 (FIPS 204) to every layer: keys, signatures and their X.509 and PKCS#8
encodings, signing and verification on the JVM, Android and iOS, hardware-backed keys in the Android Keystore and the
Secure Enclave, and ML-DSA in JWS and COSE. It plugs into _Signum_ through providers, the same way your own algorithms
would.

### Hardened ASN.1, Rebuilt JOSE and COSE

_Signum_'s ASN.1 engine moved into a library of its own, [awesn1](https://a-sit-plus.github.io/awesn1/), which is
fuzzed and hardened against hostile input and maps `@Serializable` classes straight to DER. _Indispensable Josef_ and
_Indispensable Cosef_ now follow the same design: raw messages keep the received bytes, typed views decode on top, and
signature algorithms and keys are provider-based in both.

### Everything Else

* _Indispensable PKIX_: typed certificate extensions, general names, X.500 attributes, trust anchors and trust stores.
* No API returns a `KmmResult` anymore. Functions return values and throw on failure.
* Signer and verifier lookup is `suspend`, so that providers can be backed by remote or asynchronous services.
* Stricter decoding and verification throughout.

## Why Upgrade

Replacing an algorithm in a deployed system takes years, and most of that time goes into making the system able to
change algorithms at all. That ability is what _Signum_ 4 is built for. The pressure is real: Chrome stops trusting
certificate chains with P-256 CA keys from 15 March 2027, and P-256 is the curve behind most ECDSA keys, the only EC
curve of the Secure Enclave and the only one every StrongBox supports. With _Signum_ 4, moving to ML-DSA, or to
whatever comes after it, is a dependency and a few lines of code.

_Signum_ 4 breaks a lot of API, but much of the migration is renaming types, fixing imports and deleting
`getOrThrow()` calls. The [migration guide](https://a-sit-plus.github.io/signum/latest/migration/) walks through every
change, with old and new code side by side, and is written so that you and your coding assistant can both work from it.

![Signum 4](assets/signum-4.png)

# Signum 4.0 Alpha Release Notice

_Signum_ 4 is the largest release we have ever shipped. We rebuilt it around providers, which makes it crypto-agile,
and we added post-quantum signatures from the data types all the way down to the hardware. It ships as an alpha, but **it
is ready for production**: The architecture behind Signum 4 is done, solid, passed millions of tests and was evaluated
in practice, on real hardware and in real services. We wholeheartedly recommend an upgrade to everyone.
{ .sg-lead }

!!! warning "Signum 3.x gets no more updates"
    From now on, _Signum_ 4 is the only supported release,
    and all fixes, security hardening included, go into _Signum_ 4 only.
    The [migration guide](migration.md) gets you there.

## What Alpha Means Here

Alpha does not mean experimental. _Signum_ 4 is ready for production use.

We spent months on the new [provider architecture](extensibility.md): revising it, reviewing it, integrating it, and we are dogfooding it as we always were.
The rewrite is finished, it is solid, and it also brings better documentation than ever: The CI runs the tests on every target, and every code
snippet in this manual is one of those tests. With its ASN.1 engine fuzzed and hardened in
[awesn1](#asn1-hardened-in-awesn1), _Signum_ 4 is more secure than _Signum_ 3 ever was.

So why the alpha label? It is about API stability, not about quality. We expect the public API to hold in general,
but  before the final 4.0 release, an occasional small API break may still happen. Some
implementations, like the JOSE and COSE rewrites, are expected show a kink or two as more people run them in more places,
and fixing one properly may take a small change to the API.

Not every area is fully providerized yet. [What Is Not There Yet](#what-is-not-there-yet) lists the gaps. Most of them
concern what third parties can plug into, not what _Signum_ does out of the box.

Our recommendation is clear: **upgrade now**. You get crypto-agility and post-quantum signatures today, on a foundation
we stand behind.

!!! tip "Found a kink? Tell us"
    Open an [issue on GitHub](https://github.com/a-sit-plus/signum/issues). The more people run _Signum_ 4 in
    practice, the sooner we drop the alpha label.

## Why You Should Not Wait

The NSA's advisory urging an immediate move to post-quantum cryptography has stirred up the field. Filippo Valsorda
reads it as a sign that 256-bit elliptic curves, P-256 and Ed25519 among them, are broken or a good deal weaker than we
thought (see [What to Make of the NSA Advisory](https://words.filippo.io/nsa-advisory/)). That is his reading, and the
advisory itself does not say so outright. However, we would not bet our keys against it.

Chrome does not bet on it either. From 15 March 2027, it will stop trusting any certificate chain with a P-256 CA key
([Chrome will soon block certificate chains that include P-256 CA keys](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o)).
That means certification authorities have to stop issuing from CAs with P-256 keys before 15 December 2026: a 90-day
certificate issued from one on or after that date stops working in Chrome before it expires. The CAs concerned issued about a
quarter of the TLS certificates Chrome trusts. P-256 leaf keys are not affected, for now.

P-256 is not some corner case. It is the curve behind most ECDSA keys, and the only EC curve the Secure Enclave
offers and the only one every StrongBox supports. _Signum_ 4 gives you ways off it: ML-DSA, in software and in hardware
(the Android Keystore on Android 17 and later, the Secure Enclave on iOS 26 and later), and P-384 or RSA with at least
3072 bits, the replacements Chrome names, as stopgaps where ML-DSA is not an option yet.

Replacing an algorithm in a deployed system takes years, not weeks, and most of that time goes into making the system
able to change algorithms at all. **This very ability is what _Signum_ 4 is built for**. Migrate now, and the step to ML-DSA, or
to whatever comes after it, becomes a dependency and a few lines of code.

This is why we did not hold _Signum_ 4 back any longer, even if we know some implementation details still need improvement.
Crypto-agility and post-quantum readiness are needed now, not
once the last rough edge is polished, because the foundation that provides both is ready and the migration guide
is written in a way that is also understood by agents. This allows you to offload most of the coding, **while providing
all the context needed for a manual, thorough review.**

## What's New

### Crypto-Agility and Providers All the Way Down

In _Signum_ 3, the algorithms, key types and encodings were a fixed set. In _Signum_ 4, providers define all of them:
algorithms, encodings, operations and platform integration, _Signum_'s own included. The idea is borrowed
from the JCA, then taken a good deal further thanks to Kotlin's type system and language characteristics.

This is what makes _Signum_ crypto-agile. Algorithms, curves and digests are open types, and their `entries` list what
the registered providers contribute, not a closed enum. Code that decodes a key or a signature does not need to know in
advance which algorithms exist. Keys of algorithms nobody has registered decode as `PublicKey.Unknown` and
`PrivateKey.Unknown` instead of failing, so you can pass them along unchanged.

_Signum_ also separates what a value means from how it is encoded. A public key is a public key, whether it arrived as
X.509 DER, a JWK or a COSE_Key, and decoded values re-encode to the bytes they came from.
[Semantic Data Classes vs. Representations](indispensable.md#semantic-data-classes-vs-representations) explains the
model.

What a third-party library adds works with the rest of _Signum_ like the built-ins do. A custom signature scheme can
bring its ASN.1 encoding, its JWS and COSE identifiers, its DSL options, and certificates, CSRs and signers pick it up
without a change to _Signum_. The dedicated [Extensibility](extensibility.md) Page lays out the contract for library authors.
[Bring your own signature scheme](examples.md#bring-your-own-signature-scheme) builds one step by step, and
[Signum on the web with cryptography-kotlin](examples.md#signum-on-the-web-with-cryptography-kotlin) plugs an entire
third-party crypto library into _Signum_.

### Post-Quantum Signatures with ML-DSA

The [ML-DSA add-on](mldsa.md) brings ML-DSA-65 and ML-DSA-87 (FIPS 204) to every layer of _Signum_:

* Keys, signatures and their X.509 and PKCS#8 encodings (RFC 9881), and `did:key`, on every _Indispensable_ target.
* Key generation, signing and verification on the JVM, Android and iOS.
* Persistent keys in the Android Keystore (Android 17 and later) and in the Secure Enclave (iOS 26 and later).
* ML-DSA in JWS and COSE, and ML-DSA keys as JWKs and COSE_Keys (RFC 9964).

The add-on plugs into _Signum_ through providers, the same way your own algorithms would. We left out
ML-DSA-44 on purpose, because its security margin is smaller than we are comfortable with.

### ASN.1 Hardened, in awesn1

_Signum_'s ASN.1 engine moved out into a library of its own,
[Awesome Syntax Notation One (awesn1)](https://a-sit-plus.github.io/awesn1/). As a project of its own, it is easier to maintain
and quicker to ship fixes. awesn1 is [fuzzed and hardened](https://a-sit-plus.github.io/awesn1/hardening/) against hostile input, and it maps
and brings `@Serializable` classes straight to DER through kotlinx.serialization, doing away with the need to manually construct and parse
ASN.1 structures.

Together with stricter decoding and verification throughout, this makes _Signum_ 4 more secure than _Signum_ 3 ever
was. Verifiers reject zero-padded ECDSA signatures and RSA signatures of the wrong length, key generation refuses RSA
public exponents of 3 or less, and COSE decoding rejects out-of-range integers instead of wrapping them.

### JOSE and COSE, Rebuilt

_Indispensable Josef_ and _Indispensable Cosef_ follow the same design now. Raw messages keep the received bytes, typed
views decode headers and payloads on top, and the header models are yours to define. `JwsSigner` and `CoseSigner` sign
with any _Signum_ `Signer`, check critical parameters, and pick signers by algorithm and key ID. Signature algorithms
and public keys are provider-based in both, which is how ML-DSA reaches JWS and COSE.

COSE got the larger share of the work: `CborRaw` for CBOR of unknown structure, and `coseCompliantSerializer`, a format
of its own that keeps embedded raw values byte-exact. The [JOSE](indispensable-josef.md) and
[COSE](indispensable-cosef.md) pages have the details.

### Everything Else

* _Indispensable PKIX_ is new: typed certificate extensions, general names, X.500 attributes, trust anchors and trust
  stores.
* No API returns a `KmmResult` anymore. Functions return values and throw on failure, and Kotlin's return value
  checker flags results you drop.
* Signer and verifier lookup is `suspend`, so that providers can be backed by remote or asynchronous services.
  Cancelling a signing operation dismisses an open biometric prompt on Android and iOS.
* `JKSProvider` works on Android, too.

## What Is Not There Yet

Some things did not make the cut for the alpha. We will address them in the coming releases.

* **Not everything is a provider.** Symmetric and asymmetric encryption, key agreement other than ECDH, and HPKE are
  closed to third-party providers. Some others might also have slipped through the cracks.
* **JOSE and COSE have extensibility limits.** MAC, JWE, content encryption, hash and HPKE algorithms are fixed sets, and
  so are the JWK and COSE_Key types; keys of new schemes use the generic AKP key type. Parameters of unknown keys are
  lost on decoding. 
  We are working closely with kotlinx.serialization upstream to address remaining shortcomings in the CBOR format required to close these gaps on our end.
* **Multiplatform Certificate validation has interfaces only.** You implement `CertificateValidator` and its siblings yourself; there
  is no built-in implementation yet, but we have one on the backburner.
* **Hardening is an ongoing effort.** We have performed automated analyses of Signum 4's codebase and fixed what we found.
  AI is _great_ at finding vulnerabilities and _suggesting_ fixes (looking at you, [Flawrence](https://github.com/mschwarzl/flawrence))
  but thoroughly reviewing still consumes resources. Hence, expect ongoing hardening across upcoming releases.

[Current Limitations](extensibility.md#current-limitations) has the complete list.

## Upgrading

_Signum_ 3.x no longer receives updates, so plan the move now. _Signum_ 4 breaks a lot of API, and we did not hold
back where an old API stood in the way. However, **much of the migration is
renaming types, fixing imports and deleting `getOrThrow()` calls**.

The [migration guide](migration.md) walks through every change, with the old and the new code side by side. It is
written for you and for the coding assistant you may hand the migration to. We really mean your coding assistant **and** you.
Migration should work in an automated fashion using a coding agent without any hiccups, and if we did your job right
you should be able to manually review such a migration rather smoothly after reading the migration guide.

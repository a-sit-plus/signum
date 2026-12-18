![Signum 4](assets/signum-4.png)

# Signum 4.0 Alpha Release Notice

_Signum_ 4 is the largest release we have ever shipped. We rebuilt it around providers, which makes it crypto-agile,
and we added post-quantum signatures from the data types all the way down to hardware integration. Signum 4 currently ships
as an alpha, but **it is ready for production**: the architecture behind _Signum_ 4 is done and solid, has passed millions of tests, and
has been evaluated in practice, on real hardware and in real services. We wholeheartedly recommend that everyone
upgrade.
{ .sg-lead }

!!! warning "Signum 3.x gets no more updates"
    From now on, _Signum_ 4 is the only supported release, and all fixes, security hardening included, go into
    _Signum_ 4 only. The [migration guide](migration.md) gets you there.

## What Alpha Means Here

Alpha does not mean experimental. _Signum_ 4 is ready for production use.

We reworked the new [provider architecture](extensibility.md) several times and, as always, we dogfood it to see if it holds up. The
rewrite is finished and solid. It also brings better documentation than ever: CI runs the tests on every target, and
every code snippet in this manual is one of those tests. With its ASN.1 engine fuzzed and hardened in
[awesn1](#asn1-hardened-in-awesn1), _Signum_ 4 is more secure than _Signum_ 3 ever was.

So why the alpha label? It is about API stability, not about quality. We expect the public API to hold in general, but
an occasional small API break may still happen before the final 4.0 release. Some implementations, such as the JOSE and
COSE rewrites, are expected to show a kink or two as more people run them in more places, and fixing one properly may
take a small change to the API.

Not every area is fully providerized yet. [What Is Not There Yet](#what-is-not-there-yet) lists the gaps. Most of them
concern what third parties can plug in, not what _Signum_ does out of the box.

Our recommendation is clear: **upgrade now**. You get crypto-agility and post-quantum signatures today, on a foundation
we stand behind.

!!! tip "Found a kink? Tell us"
    Open an [issue on GitHub](https://github.com/a-sit-plus/signum/issues). The more people run _Signum_ 4 in
    practice, the sooner we drop the alpha label.

## Why You Should Not Wait

The NSA's advisory urging an immediate move to post-quantum cryptography has stirred up the field. Filippo Valsorda
reads it as a sign that 256-bit elliptic curves, P-256 and Ed25519 among them, are likely broken or a good deal weaker
than we thought (see [What to Make of the NSA Advisory](https://words.filippo.io/nsa-advisory/)). That is his reading,
and the advisory itself does not say so outright. However, we would not bet our keys against it.

Chrome does not bet on it either. From 15 March 2027, [it will block TLS server certificates that chain to a root in the
Chrome Root Store through a P-256 CA key](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o).
Which is why **Chrome has told the certification authorities concerned to stop issuing from P-256 CAs now**: a 90-day certificate
issued from one on or after 15 December 2026 stops working in Chrome before it expires. These CAs account for about a
quarter of the unexpired TLS certificates Chrome trusts. P-256 leaf keys are not affected, for now.

P-256 is not some corner case. It is the curve behind most ECDSA keys, the only EC curve the Secure Enclave offers, and
the only one every StrongBox supports. _Signum_ 4 gives you ways off it. ML-DSA works in software and in hardware (the
Android Keystore on Android 17 and later, the Secure Enclave on iOS 26 and later). Where ML-DSA is not an option yet,
P-384 or RSA with at least 3072 bits, the replacements Chrome names, serve as stopgaps. The Secure Enclave does not
support RSA at all, and P-384 not officially, so for keys in there, ML-DSA is the way off P-256.

Replacing an algorithm in a deployed system takes years, not weeks, and most of that time goes into making the system
able to change algorithms at all. **This very ability is what _Signum_ 4 is built for.** Migrate now, and the step to
ML-DSA, or to whatever comes after it, becomes a dependency and a few lines of code.

This is why we did not hold _Signum_ 4 back any longer, even though some implementation details still need
improvement. Crypto-agility and post-quantum readiness are needed now, not once the last rough edge is polished. The
foundation that provides both is ready, and the migration guide is written so that coding agents understand it, too.
This allows you to offload most of the coding, **while the guide provides all the context needed for a thorough manual
review.**

## What's New

### Crypto-Agility and Providers All the Way Down

In _Signum_ 3, the algorithms, key types and encodings were a fixed set. In _Signum_ 4, almost everything comes from
providers: algorithms, encodings, operations and platform integration, _Signum_'s own included. The idea is borrowed
from the JCA, then taken a good deal further thanks to Kotlin's type system and language features.

This is what makes _Signum_ crypto-agile. Algorithms, curves and digests are open types, not closed enums, and the
registered providers decide which algorithm identifiers decode. Code that decodes a key or a signature does not need to
know in advance which algorithms exist. ASN.1-encoded keys of algorithms nobody has registered decode as
`PublicKey.Unknown` and `PrivateKey.Unknown` instead of failing, so you can pass them along unchanged.

_Signum_ also separates what a value means from how it is encoded. A public key is a public key, whether it arrived as
X.509 DER, a JWK or a COSE_Key. Values decoded from ASN.1 re-encode to the bytes they came from, and JOSE and COSE
messages keep the signed bytes as received.
[Semantic Data Classes vs. Representations](indispensable.md#semantic-data-classes-vs-representations) explains the
model.

What a third-party library adds works with the rest of _Signum_ much like the built-ins do. A custom signature scheme can
bring its ASN.1 encoding, its JWS and COSE identifiers and its DSL options, and certificates, CSRs and signers pick it up
without a change to _Signum_. The [Extensibility](extensibility.md) page lays out the contract for library authors.
[Bring your own signature scheme](examples.md#bring-your-own-signature-scheme) builds one step by step, and
[Signum on the web with cryptography-kotlin](examples.md#signum-on-the-web-with-cryptography-kotlin) plugs a
third-party crypto library into _Signum_.

### Post-Quantum Signatures with ML-DSA

The [ML-DSA add-on](mldsa.md) brings ML-DSA-65 and ML-DSA-87 (FIPS 204) to every layer of _Signum_:

* Keys, signatures and their X.509 and PKCS#8 encodings (RFC 9881), and `did:key`, on every _Indispensable_ target.
* Key generation, signing and verification on the JVM, Android and iOS.
* Persistent keys in the Android Keystore (Android 17 and later) and in the Secure Enclave (iOS 26 and later).
* ML-DSA in JWS and COSE, and ML-DSA keys as JWKs and COSE_Keys (RFC 9964).

The add-on plugs into _Signum_ through providers, the same way your own algorithms would. We left out ML-DSA-44 on
purpose, because its security margin is smaller than we are comfortable with.

### ASN.1 Hardened, in awesn1

_Signum_'s ASN.1 engine moved out into a library of its own,
[Awesome Syntax Notation One (awesn1)](https://a-sit-plus.github.io/awesn1/). As a project of its own, it is easier to
maintain and ships fixes faster. awesn1 is [fuzzed and hardened](https://a-sit-plus.github.io/awesn1/hardening/)
against hostile input. It maps `@Serializable` classes straight to DER through kotlinx.serialization, so you no longer
need to construct and parse ASN.1 structures by hand.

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
  closed to third-party providers.
* **JOSE and COSE have extensibility limits.** MAC, JWE, content encryption, hash and HPKE algorithms are fixed sets, and
  so are the JWK and COSE_Key types; keys of new schemes use the generic AKP key type. Parameters of unknown keys are
  lost on decoding. We are working closely with kotlinx.serialization upstream on the remaining shortcomings of its
  CBOR format, which we need resolved to close these gaps on our end.
* **The API of the ML-DSA add-on is experimental.** The add-on itself works, in software and in hardware where supported
  (Android with KeyMint 5, iOS 26 and later), and integrators need it _now_. But we reserve the right to change its API,
  which is why it carries a version of its own, 0.1.0. On Android, expect integration hiccups, too: the device landscape
  is diverse and OEMs have a long history of messing up.
* **Multiplatform certificate validation has interfaces only.** You implement `CertificateValidator` and its siblings
  yourself; there is no built-in implementation yet, but we have one on the back burner.
* **Hardening is an ongoing effort.** We have run automated analyses of _Signum_ 4's codebase and fixed what we found.
  AI is _great_ at finding vulnerabilities and _suggesting_ fixes (looking at you,
  [Flawrence](https://github.com/mschwarzl/flawrence)), but reviewing them thoroughly still takes time and effort.
  Hence, expect hardening to continue across the upcoming releases.

[Current Limitations](extensibility.md#current-limitations) has the complete list of what third parties cannot extend
yet.

## Upgrading

_Signum_ 3.x no longer receives updates, so plan the move now. _Signum_ 4 breaks a lot of API, and we did not hold
back where an old API stood in the way. However, **much of the migration is renaming types, fixing imports and deleting
`getOrThrow()` calls**.

If your app keeps keys in the iOS Keychain, **plan to re-create or roll over these keys**. _Supreme_ 0.x stored their
public keys so that signers cannot be retrieved while the device is locked. _Supreme_ 1 creates keys correctly, but it
leaves existing ones as they are. The [migration guide](migration.md#ios) explains the roll-over.

The [migration guide](migration.md) walks through every change, with the old and the new code side by side. It is
written for you and for the coding assistant you may hand the migration to. We really mean your coding assistant
**and** you. A coding agent should be able to carry out the migration without any hiccups, and if we did our job right,
reading the migration guide prepares you to review such a migration by hand rather smoothly.

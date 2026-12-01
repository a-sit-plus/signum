<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/docs/assets/signum-light-large.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/docs/assets/signum-dark-large.png">
  <img alt="Signum – Kotlin Multiplatform Crypto/PKI Library" src="docs/docs/assets/signum-dark-large.png">
</picture>


# Signum – Kotlin Multiplatform Crypto/PKI Library

[![A-SIT Plus Official](https://raw.githubusercontent.com/a-sit-plus/a-sit-plus.github.io/709e802b3e00cb57916cbb254ca5e1a5756ad2a8/A-SIT%20Plus_%20official_opt.svg)](https://plus.a-sit.at/open-source.html)
[![GitHub licence](https://img.shields.io/badge/license-Apache%20License%202.0-brightgreen.svg?style=flat)](http://www.apache.org/licenses/LICENSE-2.0)
[![Kotlin](https://img.shields.io/badge/kotlin-multiplatform-orange.svg?logo=kotlin)](http://kotlinlang.org)
[![Kotlin](https://img.shields.io/badge/kotlin-2.3.20-blue.svg?logo=kotlin)](http://kotlinlang.org)
[![Java](https://img.shields.io/badge/java-17+-blue.svg?logo=OPENJDK)](https://www.oracle.com/java/technologies/downloads/#java17)
[![iOS](https://img.shields.io/badge/iOS-15-white?logo=apple)](https://support.apple.com/en-gb/108051)

| [![Android](https://img.shields.io/badge/Android_(indispensable)-SDK--26-37AA55?logo=android)](https://developer.android.com/tools/releases/platforms#8.0) |  [![Maven Central (indispensable)](https://img.shields.io/maven-central/v/at.asitplus.signum/indispensable?label=maven-central%20%28indispensable%29)](https://mvnrepository.com/artifact/at.asitplus.signum/)  |  [![Maven SNAPSHOT (indispensable)](https://img.shields.io/nexus/snapshots/https/s01.oss.sonatype.org/at.asitplus.signum/indispensable?label=SNAPSHOT%20%28indispensable%29)](https://s01.oss.sonatype.org/content/repositories/snapshots/at/asitplus/signum/indispensable/)  |
|:----------------------------------------------------------------------------------------------------------------------------------------------------------:|:---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------:|:-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------:|
|    [![Android](https://img.shields.io/badge/Android_(Supreme)-SDK--30-37AA55?logo=android)](https://developer.android.com/tools/releases/platforms#11)     |       [![Maven Central (Supreme)](https://img.shields.io/maven-central/v/at.asitplus.signum/supreme?label=maven-central%20%28Supreme%29)](https://mvnrepository.com/artifact/at.asitplus.signum/supreme)        |              [![Maven SNAPSHOT (Supreme)](https://img.shields.io/nexus/snapshots/https/s01.oss.sonatype.org/at.asitplus.signum/supreme?label=SNAPSHOT%20%28Supreme%29)](https://s01.oss.sonatype.org/content/repositories/snapshots/at/asitplus/signum/supreme/)              |


</div>

**Cryptographic data types and platform-native crypto for Kotlin Multiplatform.**

</div>

Signum is a [Kotlin Multiplatform](https://kotlinlang.org/docs/multiplatform.html) library providing platform-independent
data types and platform-native functionality for crypto and PKI applications: keys, signatures, certificates, CSRs,
JOSE and COSE structures, and a crypto provider (_Supreme_) that signs, verifies, encrypts and derives keys on the JVM,
Android and iOS, using platform-native crypto hardware where available.

## Why Signum

* **Multiplatform, platform-native crypto** &rarr; hardware-backed keys, attestation and biometric authentication on
  Android and iOS, without callbacks or activity passing
* **Extensible by design** &rarr; any algorithm, any provider, any platform: plug in your own signature schemes,
  digests, curves, key stores, encodings and crypto providers
* **Semantic data types first** &rarr; keys, signatures, algorithm identifiers, certificates, certification requests,
  typed extensions and names, independent of how they are encoded
* **JOSE and COSE** &rarr; JWS, JWK, JWT, COSE_Sign1, COSE_Mac0 and CWT, built on kotlinx.serialization and mapped to
  the core types
* **Arbitrary encodings, retaining what you received** &rarr; ASN.1 ships through awesn1, new encodings can be added
  without touching the semantic classes, and decoded values round-trip byte-exact
* **Minimal dependencies** &rarr; use the data modules without pulling in a crypto provider

## Pick your module

| Module                                                                                    | Coordinates                                        | Use it when you need...                                                                     |
|-------------------------------------------------------------------------------------------|----------------------------------------------------|---------------------------------------------------------------------------------------------|
| [Indispensable](https://a-sit-plus.github.io/signum/indispensable/)                       | `at.asitplus.signum:indispensable:4.0.0`           | keys, signatures, algorithm identifiers, X.509 certificates and CSRs                        |
| [Indispensable PKIX](https://a-sit-plus.github.io/signum/indispensable-pkix/)             | `at.asitplus.signum:indispensable-pkix:4.0.0`      | typed certificate extensions, general names, distinguished names and trust anchors          |
| [Indispensable Josef](https://a-sit-plus.github.io/signum/indispensable-josef/)           | `at.asitplus.signum:indispensable-josef:4.0.0`     | JWS, JWK, JWT and JWE data structures                                                       |
| [Indispensable Cosef](https://a-sit-plus.github.io/signum/indispensable-cosef/)           | `at.asitplus.signum:indispensable-cosef:4.0.0`     | COSE_Sign1, COSE_Mac0, COSE_Key and CWT data structures                                     |
| [Supreme](https://a-sit-plus.github.io/signum/supreme/)                                   | `at.asitplus.signum:supreme:1.0.0`                 | signing, verification, encryption, key agreement, HPKE and platform key stores (JVM, Android, iOS) |

ASN.1 is handled by [awesn1](https://a-sit-plus.github.io/awesn1/); see the [ASN.1 page](https://a-sit-plus.github.io/signum/indispensable-asn1/)
for how it fits together with Signum.

## Get started

Add the module(s) you need as a dependency, using the coordinates above. For example, _Supreme_ brings the data types
along; it is all you need to create and verify signatures.

Create a signer, sign, and verify:

<!-- readme-slice:start -->
```kotlin
val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }
val data = "Hello, Signum!".encodeToByteArray()

val signature = signer.sign(data).signature

val verifier = signer.makeVerifier()
val result = verifier.verify(data, signature) // throws InvalidSignature if it does not match
```
<!-- readme-slice:end -->

## What Next

The full manual has separate pages for each module, real-world examples, a feature matrix and the complete API docs:

- [Overview](https://a-sit-plus.github.io/signum/)
- [Examples](https://a-sit-plus.github.io/signum/examples/)
- [Extensibility](https://a-sit-plus.github.io/signum/extensibility/)
- [Feature Matrix](https://a-sit-plus.github.io/signum/features/)
- [Indispensable](https://a-sit-plus.github.io/signum/indispensable/), [PKIX](https://a-sit-plus.github.io/signum/indispensable-pkix/), [Josef](https://a-sit-plus.github.io/signum/indispensable-josef/), [Cosef](https://a-sit-plus.github.io/signum/indispensable-cosef/), [Supreme](https://a-sit-plus.github.io/signum/supreme/)
- [Showcase App](https://a-sit-plus.github.io/signum/app/)
- [API Docs](https://a-sit-plus.github.io/signum/dokka/)

## Contributing
External contributions are greatly appreciated! Be sure to observe the contribution guidelines (see [CONTRIBUTING.md](CONTRIBUTING.md)).
In particular, external contributions to this project are subject to the A-SIT Plus Contributor License Agreement (see also [CONTRIBUTING.md](CONTRIBUTING.md)).


---

| ![eu.svg](docs/docs/assets/eu.svg) <br> Co&#8209;Funded&nbsp;by&nbsp;the<br>European&nbsp;Union |   This work was supported by the European Union's Horizon Europe research and innovation programme under <a href="https://cordis.europa.eu/project/id/101225797">grant agreement No 101225797 (POSEIDON)</a>.  |
|:-----------------------------------------------------------------------------------------------:|:-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|

| ![eu.svg](docs/docs/assets/eu.svg) <br> Co&#8209;Funded&nbsp;by&nbsp;the<br>European&nbsp;Union |   This project has received funding from the European Union’s <a href="https://digital-strategy.ec.europa.eu/en/activities/digital-programme">Digital Europe Programme (DIGITAL)</a>, Project 101102655 — POTENTIAL.   |
|:-----------------------------------------------------------------------------------------------:|:-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|


---

<p align="center">
The Apache License does not apply to the logos, (including the A-SIT logo) and the project/module name(s), as these are the sole property of
A-SIT/A-SIT Plus GmbH and may not be used in derivative works without explicit permission!
</p>

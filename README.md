<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/docs/assets/signum-light-large.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/docs/assets/signum-dark-large.png">
  <img alt="Signum – Kotlin Multiplatform Crypto/PKI Library" src="docs/docs/assets/signum-dark-large.png">
</picture>


# Signum – Kotlin Multiplatform Cryptography and PKI


**Crypto-Agile and Cryptocalypse-Ready**

[![A-SIT Plus Official](https://raw.githubusercontent.com/a-sit-plus/a-sit-plus.github.io/709e802b3e00cb57916cbb254ca5e1a5756ad2a8/A-SIT%20Plus_%20official_opt.svg)](https://plus.a-sit.at/open-source.html)
[![GitHub licence](https://img.shields.io/badge/license-Apache%20License%202.0-brightgreen.svg?style=flat)](http://www.apache.org/licenses/LICENSE-2.0)
[![Kotlin](https://img.shields.io/badge/kotlin-multiplatform-orange.svg?logo=kotlin)](http://kotlinlang.org)
[![Kotlin](https://img.shields.io/badge/kotlin-2.4.21-blue.svg?logo=kotlin)](http://kotlinlang.org)

</div>

Signum is a [Kotlin Multiplatform](https://kotlinlang.org/docs/multiplatform.html) library for cryptography and PKI.
It gives you one set of types for keys, signatures, certificates, CSRs, JOSE and COSE on every target, and one API
that signs, verifies, encrypts and agrees on keys with whatever the platform offers: the JCA on the JVM, the Android
Keystore, and the Secure Enclave and Keychain on iOS.

## Why Signum

* **Hardware keys without the ceremony** &rarr; hardware-backed keys, attestation and biometric authentication on
  Android and iOS, from common code, without callbacks or activity passing
* **Crypto-agile by design** &rarr; signature schemes, digests, curves and encodings are all pluggable,
  and the post-quantum ML-DSA add-on is built on the same extension points
* **Meaning first, bytes second** &rarr; keys, signatures, algorithm identifiers, certificates, CSRs, typed extensions
  and names are semantic classes, independent of how they are encoded, and decoded values round-trip to equal values
* **JOSE and COSE** &rarr; JWS, JWE, JWK, JWT, COSE_Sign, COSE_Sign1, COSE_Mac0, COSE_Key and CWT, built on
  kotlinx.serialization and mapped to the core types
* **ASN.1 done right** &rarr; through [awesn1](https://a-sit-plus.github.io/awesn1/), with PKCS#1, PKCS#8, SEC1,
  SPKI and PEM as ready-made representations
* **Pay only for what you use** &rarr; the data modules work without _Supreme_, so a service that only parses
  certificates pulls in no operation provider at all

## Pick your module

| Module                                                                                    | Coordinates                                        | Use it when you need...                                                                     |
|-------------------------------------------------------------------------------------------|----------------------------------------------------|---------------------------------------------------------------------------------------------|
| [Indispensable](https://a-sit-plus.github.io/signum/indispensable/)                       | `at.asitplus.signum:indispensable`<br>[![indispensable version](https://img.shields.io/maven-central/v/at.asitplus.signum/indispensable?label=&logo=apachemaven&logoColor=white&labelColor=141c23&color=005b79)](https://central.sonatype.com/artifact/at.asitplus.signum/indispensable) [![Java 17+](https://img.shields.io/badge/-17%2B-ED8B00?logo=openjdk&logoColor=white&labelColor=141c23)](https://www.oracle.com/java/technologies/downloads/#java17) [![Android API 26+](https://img.shields.io/badge/-API_26%2B-37AA55?logo=android&logoColor=white&labelColor=141c23)](https://developer.android.com/tools/releases/platforms) [![iOS 15+](https://img.shields.io/badge/-15%2B-white?logo=apple&logoColor=white&labelColor=141c23)](https://support.apple.com/en-gb/108051) | keys, signatures, algorithm identifiers, X.509 certificates and CSRs                        |
| [Indispensable PKIX](https://a-sit-plus.github.io/signum/indispensable-pkix/)             | `at.asitplus.signum:indispensable-pkix`<br>[![indispensable-pkix version](https://img.shields.io/maven-central/v/at.asitplus.signum/indispensable-pkix?label=&logo=apachemaven&logoColor=white&labelColor=141c23&color=005b79)](https://central.sonatype.com/artifact/at.asitplus.signum/indispensable-pkix) [![Java 17+](https://img.shields.io/badge/-17%2B-ED8B00?logo=openjdk&logoColor=white&labelColor=141c23)](https://www.oracle.com/java/technologies/downloads/#java17) [![Android API 26+](https://img.shields.io/badge/-API_26%2B-37AA55?logo=android&logoColor=white&labelColor=141c23)](https://developer.android.com/tools/releases/platforms) [![iOS 15+](https://img.shields.io/badge/-15%2B-white?logo=apple&logoColor=white&labelColor=141c23)](https://support.apple.com/en-gb/108051) | typed certificate extensions, general names, distinguished names and trust anchors          |
| [Indispensable Josef](https://a-sit-plus.github.io/signum/indispensable-josef/)           | `at.asitplus.signum:indispensable-josef`<br>[![indispensable-josef version](https://img.shields.io/maven-central/v/at.asitplus.signum/indispensable-josef?label=&logo=apachemaven&logoColor=white&labelColor=141c23&color=005b79)](https://central.sonatype.com/artifact/at.asitplus.signum/indispensable-josef) [![Java 17+](https://img.shields.io/badge/-17%2B-ED8B00?logo=openjdk&logoColor=white&labelColor=141c23)](https://www.oracle.com/java/technologies/downloads/#java17) [![Android API 26+](https://img.shields.io/badge/-API_26%2B-37AA55?logo=android&logoColor=white&labelColor=141c23)](https://developer.android.com/tools/releases/platforms) [![iOS 15+](https://img.shields.io/badge/-15%2B-white?logo=apple&logoColor=white&labelColor=141c23)](https://support.apple.com/en-gb/108051) | JWS, JWK, JWT and JWE data structures                                                       |
| [Indispensable Cosef](https://a-sit-plus.github.io/signum/indispensable-cosef/)           | `at.asitplus.signum:indispensable-cosef`<br>[![indispensable-cosef version](https://img.shields.io/maven-central/v/at.asitplus.signum/indispensable-cosef?label=&logo=apachemaven&logoColor=white&labelColor=141c23&color=005b79)](https://central.sonatype.com/artifact/at.asitplus.signum/indispensable-cosef) [![Java 17+](https://img.shields.io/badge/-17%2B-ED8B00?logo=openjdk&logoColor=white&labelColor=141c23)](https://www.oracle.com/java/technologies/downloads/#java17) [![Android API 26+](https://img.shields.io/badge/-API_26%2B-37AA55?logo=android&logoColor=white&labelColor=141c23)](https://developer.android.com/tools/releases/platforms) [![iOS 15+](https://img.shields.io/badge/-15%2B-white?logo=apple&logoColor=white&labelColor=141c23)](https://support.apple.com/en-gb/108051) | COSE_Sign, COSE_Sign1, COSE_Mac0, COSE_Key and CWT data structures                          |
| [Supreme](https://a-sit-plus.github.io/signum/supreme/)                                   | `at.asitplus.signum:supreme`<br>[![supreme version](https://img.shields.io/maven-central/v/at.asitplus.signum/supreme?label=&logo=apachemaven&logoColor=white&labelColor=141c23&color=005b79)](https://central.sonatype.com/artifact/at.asitplus.signum/supreme) [![Java 17+](https://img.shields.io/badge/-17%2B-ED8B00?logo=openjdk&logoColor=white&labelColor=141c23)](https://www.oracle.com/java/technologies/downloads/#java17) [![Android API 30+](https://img.shields.io/badge/-API_30%2B-37AA55?logo=android&logoColor=white&labelColor=141c23)](https://developer.android.com/tools/releases/platforms) [![iOS 15+](https://img.shields.io/badge/-15%2B-white?logo=apple&logoColor=white&labelColor=141c23)](https://support.apple.com/en-gb/108051) | signing, verification, encryption, key agreement, HPKE and platform key stores (JVM, Android, iOS) |

Post-quantum signatures come as an add-on: `at.asitplus.signum:indispensable-mldsa` and
`at.asitplus.signum:supreme-mldsa` bring ML-DSA to the data modules and to _Supreme_, and `josef-mldsa` and
`cosef-mldsa` connect it to JOSE and COSE. The [ML-DSA page](https://a-sit-plus.github.io/signum/mldsa/) explains
what runs where.

ASN.1 lives in [awesn1](https://a-sit-plus.github.io/awesn1/). If you come from Signum 3.x, the
[migration guide](https://a-sit-plus.github.io/signum/migration/#asn1-and-awesn1) shows what moved where.

## Get started

Add the modules you need, using the coordinates above. _Supreme_ brings _Indispensable_ along, so it is all you need
to create a key, sign with it and verify the result:

<!-- readme-slice:start -->
```kotlin
Signum.installSupreme()

val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
val data = "Hello, Signum!".encodeToByteArray()

val signature = signer.sign(data).signature

val verifier = signer.makeVerifier()
val result = verifier.verify(data, signature) // throws InvalidSignature if it does not match
```
<!-- readme-slice:end -->

## What Next

The [manual](https://a-sit-plus.github.io/signum/) has a page for each module, worked examples, a feature matrix and
the complete API docs:

- [Overview](https://a-sit-plus.github.io/signum/overview/)
- [Examples](https://a-sit-plus.github.io/signum/examples/)
- [Extensibility](https://a-sit-plus.github.io/signum/extensibility/)
- [Feature Matrix](https://a-sit-plus.github.io/signum/features/)
- [Indispensable](https://a-sit-plus.github.io/signum/indispensable/), [PKIX](https://a-sit-plus.github.io/signum/indispensable-pkix/), [Josef](https://a-sit-plus.github.io/signum/indispensable-josef/), [Cosef](https://a-sit-plus.github.io/signum/indispensable-cosef/), [Supreme](https://a-sit-plus.github.io/signum/supreme/)
- [ML-DSA](https://a-sit-plus.github.io/signum/mldsa/) (post-quantum signatures add-on)
- [Migrating from Signum 3.x](https://a-sit-plus.github.io/signum/migration/)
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

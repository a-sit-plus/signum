# Migration from Signum 3.x / Supreme 0.x

## Overview

Signum 4.0 and Supreme 1.0 open Signum to third-party extensions for algorithms, providers and platforms, with breaking changes to existing APIs. Most changes are mechanical: rename types, update imports and remove `KmmResult` handling. JOSE, certificates and PKIX, and ASN.1 have been reworked. The ASN.1 engine is now awesn1.

| 3.x / 0.x | 4 / 1 | Note |
| --- | --- | --- |
| `at.asitplus.signum:indispensable` | `at.asitplus.signum:indispensable` | Exposes awesn1 `crypto`, `oids` and `kxs-io` as API dependencies. |
| `at.asitplus.signum:indispensable-asn1` | `at.asitplus.awesn1:crypto`, `at.asitplus.awesn1:oids`, `at.asitplus.awesn1:kxs-io` | The old artefact is no longer published. _Indispensable_ brings the replacements as API dependencies. |
| `at.asitplus.signum:indispensable-oids` | `at.asitplus.awesn1:oids` | The old artefact is no longer published. |
| `at.asitplus.signum:indispensable-josef` | `at.asitplus.signum:indispensable-josef` | The old JWT and attestation payload models are removed. |
| `at.asitplus.signum:indispensable-cosef` | `at.asitplus.signum:indispensable-cosef` | The coordinates are unchanged. |
| None | `at.asitplus.signum:indispensable-pkix` | Adds typed extensions, names, attributes, trust anchors and validation interfaces. |
| `at.asitplus.signum:supreme` | `at.asitplus.signum:supreme` | `JKSProvider` is also available on Android. |

Signum 4.0 and Supreme 1.0 are built with Kotlin 2.4.21. See the [changelog](CHANGELOG.md) for the complete list of changes.

!!! tip
    Deprecated typealiases keep many old names compiling. Follow the IDE's replacement suggestions first; this guide covers everything they cannot.

<!-- migration:core:start -->

## Startup

## No More KmmResult

## Renamed Types

## Moved Packages

## Keys, Signers and Verifiers

### Ephemeral Signers

### Signing and Verifying

### Signers from Private Keys

### Exporting Private Keys

### Platform Key Stores

#### JVM

#### Android

#### iOS

### EphemeralKey

### Verifier Configuration

### DSL Imports

### Suspending Operations

## Algorithms, Curves and Entries

## Encryption, MACs, Digests and Key Derivation

### Symmetric Encryption

### Digests

### MACs

### Key Derivation

### Asymmetric Encryption

### Key Agreement

<!-- migration:core:end -->

<!-- migration:asn1pkix:start -->

## ASN.1 and awesn1

### Keys: DER, PEM and TLV

### Algorithm Identifiers

### Embedding in ASN.1 Structures

### Certificates

## Certificates, CSRs and PKIX

### Creating Certificates

### Certification Requests

### Extensions

### Names

<!-- migration:asn1pkix:end -->

<!-- migration:jc:start -->

## JOSE (Indispensable Josef)

### Headers

### Signing

### Parsing

### JWT Claims

### JSON Web Keys

## COSE (Indispensable Cosef)

### Creating COSE_Sign1

### Verifying COSE_Sign1

### Header Parameters

### COSE Keys

<!-- migration:jc:end -->

<!-- migration:core:start -->

## Serialization Details

## Platform Notes

## Dependency Updates

<!-- migration:core:end -->

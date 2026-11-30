# Orchestrator snapshot 024: G1 review and web example module

Branch / commit: `docs/overhaul` @ `de77e4a31` (+ this snapshot)

Phase / gate: G1 met, Phase 2 begins.

Completed: Merged the eight Phase 1 inventories, checked their cited evidence and resolved the feasibility questions. Added the unpublished `examples-cryptography-kotlin` module for E14 with JS/Node as its docs target.

Verified by: `git diff --check aa8667a5d..HEAD` — PASS. Spot-checked the inventories against the sources below. The test-only Supreme dependency passed its platform and JS checks in snapshots 021 and 022. The E14 module's test execution awaits the ported example sources.

| Inventory | Evidence checked |
|---|---|
| A-asn1 | Pinned 0.10.1 `SubjectPublicKeyInfo.kt`, `Asn1Encoding.kt`, the TLV builder overload, published Low-Level anchors, source inventory and all 2,759 generated OID values. |
| S-core | `Encodable.kt:29–32,62–76,114–121`, `X509Representations.kt:86–98,191–224,368–373`, `SignatureVerifier.kt:55–73,85–96`, `PrivateKeyFormats.kt:108–121,139–189`. |
| S-pkix | `SignumPkix.kt:7–21`, `BasicConstraints.kt:14–26`, `Signer.kt:105–121`, `CertificateValidator.kt:20–49`, common `SignumDerTest.kt:25–45`, opaque critical extension in `xf-unknown-critical-ext.chain.pem`. |
| S-josef | `JsonWebKeySet.kt:11–28`, `JsonWebKey.kt:196–206,404–429`, `JwsSigner.kt:23–24,35–120,128–150`, typed conversions and protected-header verification tests. |
| S-cosef | `CoseBytes.kt:37–56,69–80,94–112`, `CoseMac.kt:32`, `CoseSigned.kt:42`, protected-header verification and header serialization tests. |
| S-sup | `KDF.kt:15–35,73–95`, `WellKnownKDFs.kt:58–75`, `encrypt.kt:29–47`, symmetric AAD and tampering tests, official NIST and OWASP E9 sources. |
| S-plat | `SigningProviderDSL.kt:97–176`, `AndroidKeyStoreProvider.kt:106–153,327–361,487–505`, `IosKeychainProvider.kt:836–886`, `IosNativeExtensions.kt:93–125`. |
| S-ext | `NotQuiteSweetSpi.kt:10–22`, `Digest.kt:39–53`, `KDF.kt:16–30`, `JKSProvider.kt:59`, `JcaExtensions.kt:59`, `X509Representations.kt:450–453`, E11 certificate test and E14 spike. |

State of plan: [x] G0 [x] G1 [ ] G2 examples [ ] G3 module pages [ ] G4 front pages [ ] G5 KDoc [ ] G6 integration.

Next step: Implement the settled examples and check their executions on each declared target.

Decisions made: Covered the S-ext direct-test gaps with Phase 2 assertions. Use the existing foreign PKIX PEM chain as a portable fixture outside snippet regions. The approved iOS attestation snippet asserts simulator unavailability. The ASN.1 notice retains historical context for ASN.1 and OIDs. Phase 1 PSI inventory files are scratch evidence, with the source grouping and rename results retained in the worker log.

Pending on others: Example implementations and S-plat blocks. Showcase port continues independently.

Gotchas: F-front owns `examples.md` and `features.md`, including the ASN.1 removal requests. E14 needs `jsTest`, package `at.asitplus.signum.examples.ck`, and the test-only module is omitted from the published Dokka navigation.

Resume reading list: `DOCS_MIGRATION_PLAN.md` §5.2, the worker snapshots, and `examples-cryptography-kotlin/build.gradle.kts`.

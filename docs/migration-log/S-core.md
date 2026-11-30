# S-core: Indispensable core and E10

## Status

Phase 1 in progress at the requested Luna handoff. Source discovery and initial checks are recorded below. The capability inventory, stale-claim audit, semantic table, and catalogue checks still need to be completed before G1.

## Files touched

- `docs/migration-log/S-core.md` records the handoff at branch `docs/overhaul-S-core`, starting HEAD `aa8667a5d`.

## Commands run

- `git status --short --branch && git rev-parse --show-toplevel` confirmed the clean assigned branch in the attached worktree.
- `git log -4 --oneline` reported starting HEAD `aa8667a5d`.
- `git diff --stat 8ab652651 -- indispensable indispensable-pkix josef cosef supreme` showed only the existing core infrastructure probe added under the specified paths.
- `rg --files indispensable/src -g '*.kt' | rg 'Test/' | sort` located `commonTest`, `jvmTest`, `iosTest`, and the Wasm dummy test. Equivalent `Main/` search located the public API sources.
- Read the assigned brief, STYLE_GUIDE, referenced plan sections, and numbered current page. Phase 1 evidence comes from static inspection. No Gradle or device commands ran.

## API facts

Paths ending in `.kt` below name files beneath the given module and source set. The branch sources determine the release behaviour.

- **S6 needs a gate flag for the literal DER/PEM guarantee.** In `indispensable/commonMain`, `X509Representations.kt:196–206,220–224` parses DER/PEM/TLV before handing the wire model to the semantic converter. `Encodable.kt:62–76,114–121` retains and returns that wire model. `X509Representations.kt:90–98` serializes the returned model again. This supports same-model reuse, and specific tests can establish byte-exact serialization of particular fixtures. It does not establish preservation of arbitrary accepted DER or PEM spelling, whitespace, or wrapping. Check `indispensable-pkix/commonTest/PkixEncodingTest.kt:67–75` and the core encoding regressions before writing the exact S6 and catalogue verdicts.
- **S4 needs precise wording.** `X509Representations.kt:90–98,196–224` uses `Signum.Der` for serialization and parsing. The overload that already receives a wire model invokes the converter directly. `toRepresentation()` also invokes a converter directly.
- **S9 has direct evidence.** `indispensable/commonMain/Encodable.kt:29–32` returns the stored model's class simple name, `<no source>`, or `<anonymous>`.
- **S16 has a narrower guard than the outline suggests.** `indispensable/commonMain/Encodable.kt:65–75` documents the fresh-instance rule and throws `ImplementationError` when an instance already holds an unequal source of the same runtime type. Equal sources and nested calls replacing the source with another type are not rejected by this check.
- **Extensible ECDSA public-key derivation is source-confirmed.** `indispensable/commonMain/sign/PrivateKeyFormats.kt:108–121,139–158,176–189` uses built-in scalar multiplication for built-in curves and provider dispatch for external curves.
- **Platform targets on the old page are stale.** `indispensable/build.gradle.kts:64–75` and `buildlogic/src/main/kotlin/at/asitplus/gradle/SignumConventionsPlugin.kt:294–332` show JVM, Android configuration, Apple targets, JS/Wasm, Linux and MinGW. Native Android and Apple targets have configuration conditions. The listed watch targets exclude `watchosDeviceArm64`.

## Catalogue

These are initial findings for the next worker to verify before assigning final verdicts.

- `core-cert-signature-check`: `indispensable/commonMain/sign/SignatureVerifier.kt:55–58,85–96` verifies the TBS DER and signature, and `Certificate.verifier()` selects the certificate subject key. Use a fixed self-signed fixture if keeping the settled helper. Issuer-signed certificates need the issuer key for this operation. Confirm provider installation for all three targets. `indispensable/build.gradle.kts:91–97` has no `:supreme` test dependency, and Supreme registers the verifier in `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/Init.kt:17` with platform registrations in `androidJvmMain/Init.androidjvm.kt:17` and `iosMain/Init.ios.kt:16`. Existing use of the settled helper is at `extensibility-test/src/jvmTest/kotlin/at/asitplus/signum/supreme/sign/ExternalCertificateTest.kt:229`.
- `core-pubkey-derive`: take the fixture/assertion lead from JVM `KeyTest` and the built-in derivation path above. Check the exact assertions and a common fixture.
- E10: distinguish fixed-width raw signature data from the DER ECDSA pair and from a semantic signature carrying an algorithm. Start with `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/Signature.kt`, `sign/SignatureFormats.kt`, `sign/SignatureParametersX509.kt`, common `CryptoSignatureTest` and JVM `SignatureCodecTest`. Check fixed vectors and round trips before assigning a verdict.
- The two `core-ios-*` rows belong to S-plat. `IosNativeExtensions.kt:99–125` and `indispensable/src/iosTest/kotlin/Test.kt` are the evidence leads for the Phase 1 handoff.

## Requests

- Present the exact S6 scope and S16 guard at G1. Confirm S6 with the existing fixtures before making a gate recommendation.
- Confirm a test-only `:supreme` dependency is needed for `core-cert-signature-check` after checking test providers. The orchestrator owns the build change.
- The central snippets configuration currently includes only the Indispensable common test root. See `docs/mkdocs.yml:75–79`. Request JVM/iOS roots through the orchestrator when the gate authorizes the platform regions.

## Open questions

- **Precise restart point.** In this worktree, finish Phase 1 step 1 by reading each discovered `indispensable/src/*Test` Kotlin file and mapping it to the corresponding public `*Main` capability and target in this log. Start with `AlgorithmPublicKeyEncodingTest.kt`, `CryptoSignatureTest.kt`, and `SignatureCodecTest.kt`. Then snapshot the completed inventory and continue brief §5 in order.
- Verify the representation table and S1–S17 against the branch (including the PKIX and JOSE/COSE evidence named by the brief). Give each owned catalogue row a specific source, fixture, source set and asserted outcome or an evidenced infeasibility flag. Phase 2 and page editing await G1.

## Phase 1 findings (2026-11-30)

### Capability inventory

Targets below mean source-set coverage, not that tests were executed in this phase. `matrixSuite` in commonTest covers JVM, iOS simulator, and Android device through the project source-set tree; JVM-only suites cover JVM only. Test sources under the package `at.asitplus.signum.indispensable` or its `pki` subpackage unless otherwise stated.

| Public capability | Evidence in tests | Targets |
|---|---|---|
| Digest and signature-algorithm identifiers, ASN.1 conversion, unknown OIDs | `AlgorithmPublicKeyEncodingTest`, `WellKnownDigestConversionsTest`, `UnknownOidTest`, `X509SignatureAlgorithmTest` | common matrix; latter JVM |
| Public/private key ASN.1, PEM, PKCS#1, PKCS#8, SEC1 and JCA conversion | `AlgorithmPublicKeyEncodingTest`, `PemTest`, `PemKeyRegressionTest`, `KeyTest` | common matrix; JVM |
| ECDSA/RSA signature semantics, P1363/JCA/DER codecs | `CryptoSignatureTest`, `SignatureCodecTest` | common matrix; JVM |
| EC curves, points, arithmetic | `ECCurveTest`, `ECPointTest`, `ECMathTest` | JVM |
| KDF definitions, symmetric algorithm contracts and RSA padding mapping | `KdfTest`, `SymmetricEncryptionTest`, `SymmetricAlgorithmExtensionTest`, `RsaPaddingConversionsTest` | common matrix |
| Signature input chunking | `SignatureInputTest` | common matrix |
| X.509 certificates, TBS, extensions and encoding | `CertificateEncodingTest`, `TbsCertificateEncodingTest`, `CertificateExtensionEncodingTest`, `X509CertificateJvmTest`, `X509CertParserTest` | common matrix; JVM |
| PKCS#10 requests | `Pkcs10CertificationRequestJvmTest` | JVM |
| Source representation lifecycle and DER registration | `EncodingRegressionTest`, `SourceRepresentationIsolationTest`, `DefaultDerRegistrationTest`, `DerLifecycleRegressionTest` | common matrix; JVM |
| OID and X.500 attribute provider fallback | `UnknownOidTest`, `X500AttributeProviderTest`, `X500AttributeProviderIsolationTest` | common matrix; JVM |
| Attestation client-data wire models | `AttestationClientDataTest` | JVM |
| iOS platform conversion surface | `indispensable/src/iosTest/kotlin/Test.kt`; implementations in `indispensable/src/iosMain/kotlin/at/asitplus/signum/indispensable/IosNativeExtensions.kt` | iOS simulator |
| General encodings, utility/data structures and dependency interop | `EncodingTest`, `EncodingRegressionTest`, `Asn1AddonsTest`, `BitLengthTest`, `BitSetIteratorTest`, `RandomAsn1IntTest`, `RemainingEncodingTest`, `UtilTest`, `CurveConstantInitializationTest`, `EntriesInitializationTest`, `JcaCurveMappingTest`, `RelativeDistinguishedNameParsingTest` | common matrix and/or JVM as dictated by source set |

The enumerated test sweep in plan §5.1 omits several present tests discovered by `rg --files`: `Asn1AddonsTest`, `EncodingRegressionTest`, `EncodingTest`, `RandomAsn1IntTest`, `RemainingEncodingTest`, `UtilTest`, `CurveConstantInitializationTest`, `DerLifecycleRegressionTest`, `EntriesInitializationTest`, `JcaCurveMappingTest`, `X509SignatureAlgorithmTest`, `RelativeDistinguishedNameParsingTest`, `X500AttributeProviderIsolationTest`, and dependency tests. These are included in the inventory above; plan's “non-exhaustive” instruction permits the sweep.

### Semantic types ↔ representations

| Semantic type | Representation(s) verified in this module | Retains source? |
|---|---|---|
| `PublicKey` | awesn1 `SubjectPublicKeyInfo` DER/TLV/PEM; DID key codec; PKIX `Name` certificate structures; JCA `PublicKey`; iOS `SecKey`/iOS encoded bytes | ASN.1 input yes; JCA/SecKey conversions are on-demand |
| `PrivateKey` | awesn1 PKCS#8 DER/PEM; PKCS#1 RSA and SEC1 EC encodings; JCA `PrivateKey`; iOS `SecKey` | ASN.1 input yes; platform conversions no |
| `Signature` / `SignatureAlgorithm` | awesn1 X.509 AlgorithmIdentifier and ECDSA DER signature; P1363 raw `r‖s`; JCA-native signature bytes; X.509 enum mappings | ASN.1-decoded semantic value yes; JCA/P1363 conversion APIs do not populate source slot |
| `Digest`, `MessageAuthenticationCode` | awesn1 X.509 AlgorithmIdentifier (including unknown OID carrier) | ASN.1 input yes |
| `Certificate`, `TbsCertificate`, `CertificationRequest`, `TbsCertificationRequest` | awesn1 X.509/PKCS#10 structures; DER/TLV/PEM as exposed by their ASN.1 accessors | ASN.1 input yes |
| `CertificateExtension`, `CsrAttribute`, `GeneralName`, `AttributeTypeAndValue`, `RelativeDistinguishedName`, `Name` | awesn1 extension/attribute/name wire types and DER/TLV | ASN.1 input yes; PKIX extension classes are implemented in `indispensable-pkix` |
| `ECCurve`, `ECPoint`, KDF and symmetric algorithm definitions | Kotlin semantic values; JCA curve names/platform mappings where provided | No source-representation contract asserted for these types |

Evidence: `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/X509Representations.kt:67-98,106-159,191-224`; `PublicKey.kt:19`, `PrivateKey.kt:14`, `Signature.kt:19,80-99`, `digest/Digest.kt:12`, `mac/MessageAuthenticationCode.kt:14`, `pki/{Certificate,TbsCertificate,CertificationRequest,CertificateExtension,CsrAttribute,GeneralName,RelativeDistinguishedName,Name}.kt`; JCA extensions in `indispensable/src/androidJvmMain/kotlin/at/asitplus/signum/indispensable/JcaExtensions.kt`; iOS extensions in `indispensable/src/iosMain/kotlin/at/asitplus/signum/indispensable/IosNativeExtensions.kt`. PKIX class declarations are in `indispensable-pkix/src/commonMain/kotlin/at/asitplus/signum/indispensable/pki/**`.

### Semantic outline evidence audit (S1–S17)

S1–S5 and S9–S11, S13, S15, S17 match current declarations/conversion code, with two scope notes: `TbsCertificationRequest` also implements `WithSourceRepresentation`; platform conversion evidence is platform-source-specific. S12 is demonstrated by `indispensable-pkix/src/commonTest/kotlin/UnknownPkixValueTest.kt` and `EncodingRegressionTest.kt`, including malformed/unsupported values retained inside enclosing structures. S14 is supported by the named JOSE/COSE verifier tests in their modules; that test sweep is owned by those agents, so cross-module confirmation remains pending.

S6 needs narrower documentation: retained source objects are returned for their matching decoded format, but this alone does not mean the original textual PEM spelling, whitespace, line wrapping or arbitrary malformed/noncanonical wire bytes survive decode/re-encode. `PkixEncodingTest` has exact equality tests for selected inputs. Say byte-exact for the tested/retained encoded representation and cite the fixture, rather than claim arbitrary accepted DER/PEM spelling. S7 and S8 are supported by `PkixEncodingTest` cases “A different source representation converts through the ASN.1 provider without being replaced”, “Copying a decoded extension encodes the new fields instead of the original source”, and “Copying a decoded subtree constructs semantics without retaining its old source”.

S16 wording must describe the actual guard: `Encodable.kt:65-75` creates fresh instances for decoders and throws `ImplementationError` when a reused instance already has a different source representation of the same runtime type. It does not reject an equal source or every nested source replacement. Provider extension point evidence is `Encodable.kt:65-75,114-121`; no guarantee beyond that guard. S3's “no contextual serializer registration” should be corroborated against current `extensibility.md` during page authoring.

### Stale claims (current `docs/docs/indispensable.md`)

| Page lines | Verdict | Evidence / correction for later page work |
|---|---|---|
| 30, 37-38 | Outdated | `indispensable/build.gradle.kts:73-75` delegates to `indispensableTargets()`; `buildlogic/src/main/kotlin/at/asitplus/gradle/SignumConventionsPlugin.kt:294-332` configures JVM, Android, Apple, JS/Wasm, Linux and MinGW targets with platform conditions. Replace the “JVM, Android and iOS” list with an accurate platform family list after target configuration check; `watchosDeviceArm64` is specifically absent per earlier handoff inspection. |
| 42-44 | Stale fence under D-2 | The dependency snippet is literal fenced code. Must become prose/table coordinate or a real included region. |
| 57-58, 63-68, 73-103 | Mixed outdated / wrong identifiers | `CryptoSignatre` (66), `Pcs10CertificateRequestAttributes` (102) are misspelled/stale API names; current types include `Signature`, `CertificationRequest`/`CsrAttribute`. Claims “NIST curves” and enum-only algorithm wording need checking against extensible provider-backed APIs (`ECCurve.kt`, `SignatureAlgorithm*`). Current `KeyAgreementPrivateValue` API is declared separately and implementation support is not “only ... a single subinterface” without mentioning providers. |
| 69-72 | Outdated | Attestation type names and release-specific iOS description are historical. `Attestation.kt` is current API; platform-specific attestation semantics belong to Supreme. Remove unsupported “WIP” judgement and correct the current names on page pass. |
| 78-83 | Wrong API names / outdated implementation statement | Current names are `MessageAuthenticationCode` (not `MAC`) and `KDF` definitions/providers. Supreme supplies operations, but the exact supported symmetric algorithms and current provider limitations must follow D-18 matrix, not broad claims. |
| 84-92 | Stale or inaccurate prose | `BlockCipher`, `WithIV` and nested `Ciphertext` types require API cross-check; current docs' “dedicated MAC” descriptions have awkward/inaccurate duplication. Re-audit from declarations before rewrite. |
| 97-102 | Stale naming and incomplete package ownership | Current `Certificate`, `TbsCertificate`, `CertificationRequest`, `CsrAttribute`; `AlternativeNames`, `RelativeDistinguishedName` and most typed PKIX names come from `indispensable-pkix`. |
| 104-178 | Partial/inaccurate API inventory | Current JCA extensions reside under `androidJvmMain`; iOS conversions under `iosMain`. Line 126-130 place iOS-specific curve accessors under JVM/Android. Line 156-157 old `X509Certificate`/`toKmpCertificate` names require current source check; line 173 repeats `SpecializedSignatureAlgorithm.secKeyAlgorithm`. Rebuild from current extension declarations. |
| 180-206 | Wrong dependency/API premise | Awesn1 is exposed directly; old “Signum ASN.1 engine addons” framing is stale (verify actual import declarations in `X509Representations.kt` and `Asn1Addons.kt`). Lines describing `Asn1Encodable`/`Asn1Decodable` and `PemEncodable`/`PemDecodable` are obsolete abstractions under current API. |
| 200-206 | Stale library attribution | These BigInteger helpers are Signum source declarations in `indispensable/.../asn1/Asn1Addons.kt`, not grounds to describe an ASN.1 engine addon framework. |
| 209-215 | Needs current evidence | OID module, included-by-default status, source catalogue and framework-size claim are unverified in this Phase 1 core source sweep; do not carry the size number forward without current evidence. |

Source line references in this table refer to the existing page line numbers at Phase 1 start; preserve the list until the page is rewritten.

### Catalogue checks (settled S-core rows)

| Entry | Phase 1 verdict | Evidence / test source set for deriving region |
|---|---|---|
| E10 Signature format interop | Feasible, API confirmed | `Signature.kt:39-47,80-98`; `SignatureFormats.kt` P1363/raw and ASN.1 conversions; `SignatureCodecTest.kt:27-60` (JVM) asserts JCA raw bytes ↔ DER verification for ECDSA; `CryptoSignatureTest.kt:72-86` asserts fixed P1363 values and parsing (commonTest). Prefer deterministic fixed vector rather than randomness. RSA assertions in `SignatureCodecTest.kt:63-106` are not needed for the settled ECDSA topic. |
| `core-semantic-decode-retains-source` | Feasible with caveat | `X509Representations.kt:191-224`; source lifecycle in `Encodable.kt`; `PkixEncodingTest.kt:67-75` and `EncodingRegressionTest.kt:54-73`. Derive fixture from a decoded supported ASN.1 representation and assert same-format bytes, with scope stated precisely. |
| `core-semantic-construct-no-source` | Feasible | `Encodable.kt:29-32,65-75`; PKIX copy/construction assertions in `PkixEncodingTest.kt:76-88`; common tests. |
| `core-semantic-equality` | Feasible | `AlternativeNamesTest.kt:51-57` (“Provider-decoded and constructed names agree on equality and hash codes”); common PKIX test. |
| `core-semantic-explicit-vs-provider-conversion` | Feasible | `X509Representations.kt:90-98,106-159,191-224`; `PkixEncodingTest.kt:67-75`; provider-vs-explicit conversion test is common PKIX. |
| `core-pubkey-pem-der` | Feasible | `PublicKey.kt`, `PublicKeyX509.kt`, `X509Representations.kt`; `PemTest.kt`, `AlgorithmPublicKeyEncodingTest.kt` (commonTest). |
| `core-privkey-pkcs8-sec1` | Feasible | `PrivateKey.kt`, `PrivateKeyFormats.kt`, `X509Representations.kt`; `PemTest.kt:150-190`, `PemKeyRegressionTest.kt` (JVM and common PEM coverage). |
| `core-pubkey-derive` | Feasible; provider dependency caveat | `PrivateKeyFormats.kt:108-121,139-189`; `KeyTest.kt` tests key public-component derivation on JVM. Built-in curve scalar multiplication available; external curves dispatch through `EcdsaPublicKeyDerivationProvider`. |
| `core-signature-types` | Feasible | `Signature.kt`, `SignatureFormats.kt`, `CryptoSignatureTest.kt:14-65` (commonTest). |
| `core-algid-x509` | Feasible | `SignatureAlgorithmX509.kt`, `X509Representations.kt`; `AlgorithmPublicKeyEncodingTest.kt`, `X509SignatureAlgorithmTest.kt` (common/JVM). |
| `core-cert-parse` | Feasible | `Certificate.kt`, `X509Representations.kt`; `X509CertParserTest.kt`, `CertificateEncodingTest.kt` (JVM/common). |
| `core-cert-signature-check` | **Request a test dependency/provider resolution before G1 approval** | `SignatureVerifier.kt:55-58,85-96` offers single-certificate signature verification. `indispensable/build.gradle.kts:91-97` has no `:supreme` dependency; verifier implementations/registration are in `supreme/.../Init.kt` and platform init files. Core test sources inspected here do not install a provider. The source API exists, but runnable example feasibility across JVM/iOS/Android is unconfirmed without provider setup; orchestrator must resolve test-only dependency or an existing provider. This is not yet a settled “not feasible” flag. |
| `core-csr-parse` | Feasible | `CertificationRequest.kt`; `Pkcs10CertificationRequestJvmTest.kt` covers CSR generation/parse and signature-related cases (JVM). Keep parsing snippet separate from verification. |
| `core-ecpoint` | Feasible | `ECPoint.kt`; `ECPointTest.kt`, `ECMathTest.kt` (JVM). |
| `core-jca-pubkey`, `core-jca-privkey`, `core-jca-signature`, `core-jca-certificate` | Feasible, JVM-only source set | `JcaExtensions.kt`; `KeyTest.kt`, `SignatureCodecTest.kt`, `X509CertificateJvmTest.kt`, `X509CertParserTest.kt` (JVM). Test dependencies and platform tab inclusion require snippet-base-path config. |
| `core-ios-seckey`, `core-ios-signature` | S-plat owns verification and regions | `IosNativeExtensions.kt:99-125` plus `indispensable/src/iosTest/kotlin/Test.kt`; hand off to S-plat. |

### Representation and provider catalogue facts

| Semantic type | Module representations | Retains decoded source? |
|---|---|---|
| `PublicKey` / `PrivateKey` | Indispensable ASN.1 DER/TLV/PEM; Josef JWK; Cosef COSE_Key; JCA `PublicKey`/`PrivateKey`; iOS `SecKey` | ASN.1 yes; Josef/Cosef wire models keep their own values, not semantic slot (cross-module test confirmation pending); platform objects no |
| `Signature`, `SignatureAlgorithm`, `Digest`, `MessageAuthenticationCode` | Indispensable ASN.1; Josef JWS/JWK algorithms; Cosef COSE structures; JCA signature bytes; iOS signatures | ASN.1 yes; Josef/Cosef slot isolation and platform conversions must be sourced from owning module tests |
| `Certificate`, `TbsCertificate`, `CertificationRequest`, `CertificateExtension`, names and attributes | Indispensable/PKIX ASN.1 DER/TLV/PEM; JCA certificates; PKIX typed extension/name wire structures | ASN.1 yes in `indispensable`/`indispensable-pkix`; JCA no |

The D-18 extension matrix is source-confirmed at the named interface locations in the brief for digests, MAC, KDF, signature algorithms/formats/verifiers, keys/derivation/signers, curves and platform mappings. Encryption operations are not providerized in Supreme; key agreement extensibility is ECDH-only via `InMemoryKeysProvider` plus `UsableECDHPrivateValue`; other key-agreement schemes and HPKE suites are fixed/unsupported. This is a cross-module source audit; no example regions are created in Phase 1.

### Requests / gate blockers

1. **To orchestrator, G1:** resolve `core-cert-signature-check` test execution/provider registration. `Certificate.verifier()` is a settled general snippet, while the owning module lacks `:supreme` as a test dependency. Inspect whether the target-specific verifier providers are brought in transitively or add the test-only dependency and central snippet paths as orchestrator-owned changes. No build files were edited.
2. **To orchestrator, G1:** `core-jca-*` regions live in `jvmTest`, while `docs/mkdocs.yml:75-79` currently configures only the common test include root. Add JVM root; S-plat must arrange iOS root for their regions. No configuration files were edited.
3. **S6 wording:** avoid a global claim for arbitrary original DER/PEM byte spelling. State source-model reuse and cite a concrete fixture. **S16 wording:** document only the fresh-instance rule and exact `ImplementationError` guard, not a blanket rejection of reuse.
4. No item is currently flagged definitively `not feasible`; E10 and the listed S-core snippets are source-backed. The certificate verifier item remains pending dependency/provider resolution rather than being labelled infeasible.

### Next phase boundary

Phase 1 inventory, stale-claim audit, semantic mapping, and owned catalogue checks are recorded. Stop here for G1 review. No example source or page was edited and no Gradle/device build or tests ran.

## Phase 2: examples (2026-11-30)

### Status (Phase 2)
Regions implemented and green on JVM and iOS simulator (pixelAVD result recorded below). Phase 3 not started.

### Files touched (Phase 2)
- `indispensable/src/commonTest/kotlin/at/asitplus/signum/examples/core/CoreExampleFixtures.kt` (OpenSSL-generated P-256 key, cert, CSR, DER signature; not a suite)
- `.../core/SemanticRepresentationExamples.kt`, `KeyExamples.kt`, `SignatureExamples.kt`, `CertificateExamples.kt`, `EcMathExamples.kt`, `SignatureFormatInteropExample.kt` (commonTest)
- `indispensable/src/jvmTest/kotlin/at/asitplus/signum/examples/core/JcaConversionExamples.kt`
- `InfraProbeExample.kt` untouched (orchestrator removes at G2).

### Region inventory
| id | file | source set | asserted outcome |
|---|---|---|---|
| core-semantic-decode-retains-source | SemanticRepresentationExamples.kt | commonTest | `sourceFormat == "SubjectPublicKeyInfo"`; re-encoded DER and PEM equal received |
| core-semantic-construct-no-source | same | commonTest | `<no source>` before and after encoding; encoding differs from decoded (compressed) |
| core-semantic-equality | same | commonTest | uncompressed vs compressed decoded keys equal, same hashCode, different DER |
| core-semantic-explicit-vs-provider-conversion | same | commonTest | `EcdsaPublicKey.fromAsn1` == `PublicKey.fromAsn1`; wire model and TLV round trip |
| core-pubkey-pem-der | KeyExamples.kt | commonTest | P-256 EcdsaPublicKey, DER round trip, PEM identical |
| core-privkey-pkcs8-sec1 | same | commonTest | PKCS#8 == SEC1 key; both PEMs reproduced |
| core-pubkey-derive | same | commonTest | derived public key equals fixture public key |
| core-signature-types | SignatureExamples.kt | commonTest | r/s preserved, p1363 64 bytes, RsaSignature equality |
| core-algid-x509 | same | commonTest | OID ecdsaWithSHA256, round trip |
| core-cert-parse | CertificateExamples.kt | commonTest | subject `CN=Signum Docs Example`, validity, key, alg, self-issued |
| core-cert-signature-check | same | commonTest (Supreme test-only) | `Success` (single signature, not a chain) |
| core-csr-parse | same | commonTest | subject, key, alg; `csr.verify()` Success outside region |
| core-ecpoint | EcMathExamples.kt | commonTest | 2G x/y equal the P-256 test vector; `2*g == g+g` |
| core-e10-signature-interop (E10) | SignatureFormatInteropExample.kt | commonTest | DER -> raw r‖s (64 B) -> DER byte-identical; verifies via Supreme |
| core-jca-pubkey / privkey / signature / certificate | JcaConversionExamples.kt | jvmTest | round trips equal; JCA verify true; JCA bytes equal DER |

Used on page: not yet (Phase 3). `core-ios-*` belong to S-plat.

### Commands run
- `./gradlew :indispensable:docsExamplesJvmTest ...` -> PASS (19 tests incl. probe: Certificate 3, EcMath 1, Infra 1, Jca 4, Key 3, Semantic 4, Signature 2, Interop 1; XML in `indispensable/build/test-results/jvmTest/`)
- `./gradlew :indispensable:docsExamplesIosSimulatorArm64Test ...` (device lock held) -> PASS, 15 tests, 0 failures (same suites minus JCA)
- pixelAVD: see below.

### Wording / defects
- No library defects found. Note: example regions call `Signum.installSupreme()` for verification; core tests have no Supreme otherwise.
- Fixture note: `Name.toString()` is a debug string; examples use `toRfc2253String()`.
- `./gradlew :indispensable:docsExamplesPixelAVDAndroidDeviceTest ...` (device lock held) -> PASS, 15 tests, 0 failures (`indispensable/build/outputs/androidTest-results/managedDevice/androidmain/pixelAVD/TEST-pixelAVD-_indispensable-.xml`)
- `./gradlew :indispensable:jvmTest ...` (separate invocation) -> PASS, 4141 tests, 0 failures

### Requests (Phase 2)
- Orchestrator: add `indispensable/src/jvmTest/kotlin` to `pymdownx.snippets.base_path` for `core-jca-*` (commonTest root already present). Remove `InfraProbeExample.kt` at G2.
- Note for S-plat/S-ext: shared fixtures are `CoreExampleFixtures` (internal, package `at.asitplus.signum.examples.core`).

## Phase 3: page `indispensable.md` (2026-12-01)

### Sections
Overview, Using it in your Projects (coordinates inline, extensibility admonition), Semantic Data Classes vs. Representations (S1-S17, table with "retains its source?"), Structure and Class Overview (Package Organization; Keys, Signatures and Algorithm Identifiers, PKI-Related Data Structures incl. cert/CSR snippets, EC Math), Conversion from/to Platform Types (JVM/Android tab from `core-jca-*`, iOS tab = S-plat block B1 verbatim), ASN.1 Engine Addons (patterns, PEM only for labelled types, low-level addons), Notes on Object Identifiers, Examples.

### Stale claims fixed
Target list; `CryptoSignatre`/`Pcs10CertificateRequestAttributes`/`Pkcs10CertificateRequest` names; `MAC`->`MessageAuthenticationCode`; symmetric/Ciphertext type list; removed nonexistent iOS curve-length helpers and internal `Digest.jcaPSSParams`/`jcaName`; `Asn1Encodable`/`PemEncodable` pattern replaced by `.asn1`/`fromAsn1`; `indispensable-oids` module claim -> awesn1 OID addon; PKI bullets replaced by pointer to `indispensable-pkix.md` (S-pkix request); "WIP" on SelfAttestation dropped.

### Wording changes beyond polish
- Platform/class overview: package list reworded where names changed (see above); OID size note: dropped "a couple of megabytes" (no evidence).
- New section text for Semantic Data Classes vs. Representations (brief-mandated). Shared sentences copied from S-ext's `extensibility.md#representations-and-encoding`.
- Retention sentence: orchestrator says S-ext's "byte for byte, even if not canonical" overclaims; provisional S6 wording used here, to be matched word for word to S-ext's corrected text.

### Reconciliation / requests
- Anchors `examples.md#signature-format-interop`, `#bring-your-own-signature-scheme`, `extensibility.md#current-limitations` don't exist yet (INFO only): F-front / S-ext to provide.
- Unused regions flagged by checker belong to A-asn1 (`asn1-seam-*`) and F-front (`core-e10-signature-interop` in examples.md).
- Strict build: only A-asn1's two dokka links warn.

### Agreed wording with S-ext (final)
Retention sentence copied word for word from S-ext's corrected `extensibility.md` (docs/overhaul-S-ext): "A decoded value retains its source wire model, and encoding it to the same model type returns that model. DER and PEM are serialized from the retained model; for the tested fixtures, this reproduces the received bytes." Other shared sentences (terms, scope paragraph, ASN.1/PEM paragraph, `.asn1` accessors, `Signum.Der`, encode-to-other-format, equality, unknown carriers, JWK/COSE/platform conversions, C509) copied verbatim.

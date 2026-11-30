# S-ext: extensibility.md, E11, E13 feasibility, E14 port plan

## Status

Phase 1 inventory complete; G1 review requested. No examples, page edits, Gradle tasks, or device builds performed.

## Files touched

- `docs/migration-log/S-ext.md` → Phase 1 capability inventory, page audit, catalogue verdicts, and requests.
- `docs/migration-log/snapshots/S-ext/` → Phase 1 checkpoints.

## Commands run

- `git status --short` → PASS; clean at start and before snapshot commits.
- `git log -1 --oneline` → PASS; `aa8667a5d adapt plan`.
- `rg --files extensibility-test` → PASS; enumerated all ext-test source sets.
- `git show 16d823962:<spike paths>` → PASS; read E14 provider and tests.
- `rg`, `nl`, `sed`, `cat` over the sources cited below → PASS; source inspection only.
- No Gradle or device command run (Phase 1 restriction).

## Region inventory

Phase 1 only; no regions created. Intended shared E11 source is `extensibility-test/src/commonTest/kotlin/at/asitplus/signum/supreme/sign/ExtensibilityTest.kt`.

## API facts

| Capability | Public API evidence | Test evidence / targets | Phase 1 result |
|---|---|---|---|
| Registration and reverse precedence | `ServiceLoader public API (referenced by `ExtensibilityTest.kt:100-107`; implementation source path not in this checkout)` (`register`, `load`); E11 registration at `extensibility-test/src/commonTest/kotlin/at/asitplus/signum/supreme/sign/ExtensibilityTest.kt:100-107`; provider callback coverage at `:129-182` | `ExtensibilityTest` common matrix, configured JVM, iOS simulator and Android device targets in `extensibility-test/build.gradle.kts:8-22`; no targets run | API/test pattern present; custom ordering assertion is absent and should be covered in Phase 2 snippet test |
| Digest identifiers / ASN.1 mapping | `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/digest/Digest.kt:39-45`; dispatch `:53`; ASN.1 dispatch `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/X509Representations.kt:357-360` | No custom digest provider in `extensibility-test/**`; standard KDF/digest behavior elsewhere does not exercise a custom provider | Public API confirmed; no ext-test-derived custom provider behavior test |
| MAC identifiers / ASN.1 mapping | `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/mac/MessageAuthenticationCode.kt:65-72`; operation dispatch `:52`; ASN.1 dispatch `X509Representations.kt:363-366` | No custom MAC provider in `extensibility-test/**` | Public API confirmed; no ext-test-derived custom provider behavior test |
| KDF operation | `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/kdf/KDF.kt:16-30`; Supreme registration `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/Init.kt:17-19` | `supreme/src/commonTest/kotlin/at/asitplus/signum/supreme/kdf/KDFTest.kt:195-211` exercises standard KDF behavior only; no custom KDF in ext-test | Public API confirmed; no custom provider test |
| Signature algorithms, signature/key formats, signer and verifier | Hooks are implemented together in `ExtensibilityTest.kt:95-182`; entries at `:187-204`; signing at `:206-213` | `ExtensibilityTest` common matrix; no target reports run | Direct custom-provider coverage, including DER resolution and sign/verify |
| Certificate use of custom signature | `ExtensibilityTest.kt:216-261` builds, DER-encodes, parses, and verifies a certificate signed with the custom scheme | `ExtensibilityTest` common matrix | Direct test evidence for E11 X.509 scope |
| Elliptic curves | `ECCurveProvider` public API and entry dispatch: `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/ECCurve.kt:45-55` | `ExternalCurveInitializationTest.kt:135-143` provider registration; `ExternalCurveSelectionTest.kt:59-93` custom point/model, external verifier selection, and unsupported built-in arithmetic; `ProviderReviewRegressionTest.kt:201-213, 280-300` typed SPKI and provider failure fallback. JVM/common matrix | Covered; note an arbitrary `ECCurve` model does not imply built-in ECDSA arithmetic or ephemeral-key support |
| JVM JKS provider hooks | `supreme/src/androidJvmMain/kotlin/at/asitplus/signum/supreme/os/JKSProvider.kt:59` (`JavaKeyStoreOperationsProvider`) | `ExternalCertificateTest.kt` has JKS fixture coverage; Phase 1 catalog asks for an *external JKS provider* snippet. No distinct custom-provider suite found in ext-test | Hook exists, but requested custom JKS demonstration lacks a direct test; inspect `ExternalCertificateTest` before implementation |
| Android KeyStore provider | `supreme/src/androidMain/kotlin/at/asitplus/signum/supreme/os/AndroidKeyStoreProvider.kt` (`AndroidKeyStoreOperationsProvider`) | `extensibility-test/src/androidDeviceTest/kotlin/at/asitplus/signum/extensibility/test/AndroidProviderReuseTests.kt:31-78, 80-107, 109-190` covers extension config, external generation, lookup/sign, failure propagation/rollback and authentication policy. Android device target | Direct custom-provider behavior evidence; test not run |
| iOS Keychain provider and mappings | `supreme/src/iosMain/kotlin/at/asitplus/signum/supreme/os/IosKeychainProvider.kt:425-488`; mapping interface in `indispensable/src/iosMain/kotlin/at/asitplus/signum/indispensable/IosNativeExtensions.kt` | `ExternalIosAliasTest.kt:37-109, 217-260` custom SHA-224 signer/mapping and alias lifecycle; `:111-190` opaque key example. iOS simulator target | Direct custom-provider behavior evidence; test requires internal opt-in and is not itself a public-only sample |
| JCA mapping | Public hook in Supreme JVM/Android source `indispensable/src/androidJvmMain/kotlin/at/asitplus/signum/indispensable/JcaExtensions.kt` | `ExternalCertificateTest.kt` uses JCA conversion; `ProviderReviewRegressionTest.kt:121-128, 192-199` tests declining-provider fallback. JVM | Hook and fallback evidence; no focused custom mapping demonstration found |
| iOS mapping | `ExternalIosAliasTest.kt:62-109` implements `IosMappingProvider` conversion/parsing hooks | iOS simulator target | Direct behavior evidence, but sample uses platform/internal APIs |
| PKIX certificate extensions | `CertificateExtensionProvider`: `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/pki/CertificateExtension.kt:14` and `X509Representations.kt:450-453` | No custom `CertificateExtensionProvider` in `extensibility-test/**`; built-in PKIX tests do not prove consumer extension registration | Public API confirmed; custom snippet test absent |
| PKIX X.500 attributes | `AttributeTypeAndValueProvider`: `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/pki/AttributeTypeAndValueProvider.kt:12`; ASN.1 hooks in `AttributeAsn1Providers.kt:14-22` | No custom attribute provider in ext-test; built-in PKIX tests are not a custom extension demonstration | Public API confirmed; custom snippet test absent |
| PKIX OtherName | `OtherNameAsn1Provider` dispatch in `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/pki/OtherNameAsn1.kt`; conversion helpers in `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/pki/x500/OtherName.kt:15-39` | `extensibility-test/src/commonTest/kotlin/at/asitplus/signum/indispensable/pki/OtherNameConversionTest.kt:22-56`; common matrix | Custom conversion/source retention tested. Test file opts into internals for its opaque unknown branch; basic `CustomName` path uses public helpers |
| DSL extensibility | Public generic DSL hooks used in E11 at `ExtensibilityTest.kt:87-93, 129-133`; platform implementations at Android test `:31-40`, iOS test `ExternalIosAliasTest.kt:41-49` | E11 and platform tests above | Demonstrated; test targets vary by source set |
| Certificate validator interfaces only | Public interfaces named in plan; sources `indispensable-pkix/src/commonMain/kotlin/at/asitplus/signum/indispensable/pki/validate/` and `pki/TrustStore.kt` | No built-in validator implementation on this branch per source inventory | Interface-only status; this page should say the application supplies implementation |

Target coverage means configured source-set availability, not executed evidence. The requested JVM, iOS simulator, and pixelAVD runs are Phase 2 only.

## Stale claims

Page audited: `docs/docs/extensibility.md` at `aa8667a5d` (560 lines).

| Page location | Verdict | Evidence / correction needed |
|---|---|---|
| `extensibility.md:178-189` “Encryption and key agreement” | **outdated / materially misleading** | Symmetric support is closed to Supreme built-ins (`supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/symmetric/Encryptor.kt:104-116`); asymmetric operation dispatch is built-in RSA only (`supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/asymmetric/Encryptor.kt:55-65`, `Decryptor.kt:66-75`). ECDH is the exception: `InMemoryKeysProvider` plus `UsableECDHPrivateValue`, see `ProviderReviewRegressionTest.kt` and plan §2.1. The current prose wrongly groups arbitrary agreement implementations with usable extension points. Reword as required by D-18.
| `extensibility.md:56-58` custom curves and built-in mappings | **needs qualification** | `ExternalCurveSelectionTest.kt:59-93` and `ProviderReviewRegressionTest.kt:201-213` establish that external curve instances can be listed/used by external verifier and format providers, while built-in point math, ephemeral signing and iOS size mapping reject them. JOSE/COSE closed curve mapping also remains. This should align with the exact limitations matrix.
| `extensibility.md:191-218` curve/signature prose | **mixed; verify line by line during rewrite** | External algorithm/key formats and verifier providers exist (`ExtensibilityTest.kt:95-182`); built-in EC operations do not imply arbitrary curves (`ExternalCurveSelectionTest.kt:78-93`). Lines 205-206 correctly constrain built-in operations and JOSE curve mapping, but the section currently lacks the full current capability/limitation matrix.
| `extensibility.md:268-389` Android, iOS and JKS claims | **partly correct; source-specific update needed** | Android custom operation hook coverage: `AndroidProviderReuseTests.kt:31-190`; iOS provider coverage `ExternalIosAliasTest.kt:37-190`. iOS test requires `@SignumInternals` (`:1`), so it cannot be the proposed public-only snippet verbatim. JKS custom provider evidence not found in ext-test; JVM/Android providers also share the `androidJvmMain` API source.
| `extensibility.md:391-442` PKIX provider claims | **partly evidenced / audit gaps** | The listed public interfaces and dispatch exist (`CertificateExtension.kt:14`, `GeneralName.kt:21`, `AttributeTypeAndValueProvider.kt:12`, `AttributeAsn1Providers.kt:14-22`, `X509Representations.kt:450-532`). Only custom OtherName has a dedicated S-ext test (`OtherNameConversionTest.kt:22-56`). The broad fallback/unknown claims at `:427-435` need source review during page rewrite; no S-ext-specific test confirms all of them.
| `extensibility.md:444-450` App Attest client data | **out of §2.1 scope; verify against current source before retaining** | No App Attest client-data extension test exists in S-ext files; do not carry it into the new extensibility capability matrix without separate evidence. This inventory did not certify the detailed behavior.
| `extensibility.md:452-474` platform conversions | **correct in concept, evidence is incomplete for every listed direction** | JCA interface source `indispensable/src/androidJvmMain/kotlin/at/asitplus/signum/indispensable/JcaExtensions.kt`; iOS mapping source `indispensable/src/iosMain/kotlin/at/asitplus/signum/indispensable/IosNativeExtensions.kt`; iOS adapter test `ExternalIosAliasTest.kt:62-109`. The general statement is supported; each conversion bullet needs API-source check at rewrite.
| `extensibility.md:477-559` DSL extensibility | **mostly correct; examples are illustrative uncompiled fences and stale for this migration** | Public usage exists in `ExtensibilityTest.kt:87-93, 129-133` and Android/iOS extension options. D-2 requires replaced fences to be test includes; avoid asserting all shown APIs compile as a single example.
| Remaining registration/encoding/signature/DER passages `extensibility.md:6-177, 191-267` | **not yet certified as a complete claim set** | Several current claims have direct API support (e.g. E11 tests `ExtensibilityTest.kt:100-182, 187-261`), but the page predates the D-18 exact matrix and includes uncompiled example fences. Full rewrite must reconcile every claim with §2.1 and current sources; no blanket “correct” verdict assigned.

## Catalogue

Every requested entry has a verdict. Findings below distinguish API feasibility from direct existing custom-provider test coverage. Source sets and target availability are specified in `extensibility-test/build.gradle.kts:8-22`; no execution occurred.

### General documentation snippet catalogue (§5.1.1)

| Entry | Verdict and evidence |
|---|---|
| `ext-register-order` | API and E11 install path confirmed (`ExtensibilityTest.kt:100-107`); reverse precedence claim is in `ServiceLoader` source and page `:20-22`. No dedicated order assertion in ext-test. Implementable, but add an assertion in Phase 2 so the region is actually tested. |
| `ext-digest-provider` | `DigestOperationProvider` and algorithm/ASN.1 provider APIs confirmed (`Digest.kt:39-53`; `X509Representations.kt:357-360`). No custom digest implementation/test in `extensibility-test/**`. **G1 evidence gap/request:** add coverage with the example before treating behavior as verified. |
| `ext-mac-provider` | APIs confirmed (`MessageAuthenticationCode.kt:52,65-74`; `X509Representations.kt:363-366`). No custom MAC implementation/test in ext-test. **G1 evidence gap/request.** |
| `ext-kdf-provider` | API confirmed (`kdf/KDF.kt:16-30`); built-in provider registration `supreme/Init.kt:17-19`. `KDFTest.kt:195-211` only proves built-in behavior; no custom operation. **G1 evidence gap/request.** |
| Shared E11 cursory signature regions | Feasible and directly tested in common source. Provider hooks and registration `ExtensibilityTest.kt:95-182`; entries/DER/sign/verify `:185-213`; X.509 build/parse/verify `:216-261`. X.509/ASN.1 only; no JOSE/COSE, consistent with D-18. |
| `ext-curve-provider` | Public provider source `ECCurve.kt:45-55`; custom provider and external selection tests `ExternalCurveInitializationTest.kt:135-143`, `ExternalCurveSelectionTest.kt:59-93`. Explain unsupported built-in arithmetic/ephemeral operations to avoid implying every registered curve is operational. |
| `ext-keystore-jks` | Hook exists in `supreme/.../os/JKSProvider.kt:59`; inspect `ExternalCertificateTest.kt` for existing fixture use. No dedicated custom-JKS-provider test found. **G1 evidence gap/request** for custom provider behavior. |
| `ext-keystore-android` | Direct test at `AndroidProviderReuseTests.kt:31-190`; device source set. Public sample must be reduced to public API and avoid internal opt-ins visible in the test. |
| `ext-keystore-ios` | Direct provider test at `ExternalIosAliasTest.kt:37-109,217-260`; iOS source set. Existing test file opts into internals at line 1; use only public supported surface for sample. |
| `ext-mapping-jca` | API source `JcaExtensions.kt`; provider fallback regression `ProviderReviewRegressionTest.kt:121-128,192-199`; JKS tests also rely on mapping. A focused custom mapping assertion is not present. Add/derive from existing JVM test only after confirming its exact mapped methods. |
| `ext-mapping-ios` | API source `IosMappingProvider.kt`; custom algorithm mappings/parser `ExternalIosAliasTest.kt:62-109`; iOS source set. |
| `ext-pkix-extension` | API/dispatch confirmed (`CertificateExtension.kt:14`, `X509Representations.kt:450-453`); no custom extension provider in S-ext tests. **G1 evidence gap/request.** |
| `ext-pkix-attribute` | API confirmed (`AttributeTypeAndValueProvider.kt:12`, `AttributeAsn1Providers.kt:14-22`); no custom attribute provider in S-ext tests. **G1 evidence gap/request.** |
| `ext-pkix-othername` | Direct test `OtherNameConversionTest.kt:22-56`; public custom conversion, retained-source and fresh-encode behavior `:32-44`. Existing opaque path uses `UnknownShim`; keep it out of public-only snippet. |
| `ext-dsl` | Public hook APIs evidenced by E11 `ExtensibilityTest.kt:87-93,129-133` and platform configuration extensions (`AndroidProviderReuseTests.kt:31-40`; `ExternalIosAliasTest.kt:41-49`). Use E11/simple custom option as the source region. |
| Matrix / current limitations prose | Plan §2.1 requires the full table. Key source/test checks include unsupported encryption dispatch (`Encryptor.kt:104-116`, asymmetric `Encryptor.kt:55-65`, `Decryptor.kt:66-75`), ECDH test evidence `ProviderReviewRegressionTest.kt`, and closed JOSE/COSE sources cited in plan §2.1. |

### Example catalogue (§5.1)

| Entry | Verdict and evidence |
|---|---|
| E11 Bring your own signature scheme | **Feasible.** One common test source supports algorithm registration, formats, custom signer/verifier, ASN.1 and certificate signature round-trip: `ExtensibilityTest.kt:95-182,185-213,216-261`. D-18 limits it to X.509/ASN.1; add the required sentence pointing to limitations. |
| E13 Custom representation | **Feasible against stated hard limits; optional.** Public APIs: `Encodable.kt:14-27,58-76,111-121`. A minimal one-class custom representation can implement `WithSourceRepresentation` using public `SourceRepresentationStorage`, with decode retention and encode reuse. J509's internal unknown carriers are at `J509.kt:65-77,88-100,191-205`; omit them. Existing behavior precedent is `OtherNameConversionTest.kt:22-44`. The under-100-LoC limit appears attainable for one simple semantic class and format; verify actual count in Phase 2. `commonTest` gives all configured targets from `extensibility-test/build.gradle.kts:8-22`; no cross-target run yet. |
| E14 Signum on web with cryptography-kotlin | **Spike supports port; no source-change blocker found.** Spike `ck-provider-spike/src/commonMain/kotlin/at/asitplus/signum/ckspike/CryptographyKotlinProvider.kt`: provider implements `SignatureVerifierProvider` + `InMemoryKeysProvider`, provider-owned `ec {}` option, WebCrypto access and DER key conversion; `install()` registers both. Existing-key factory is synchronous and defers WebCrypto import to suspending sign at provider `createSignerForKey` / `CkSigner.key()`. Spike tests `ck-provider-spike/src/commonTest/kotlin/at/asitplus/signum/ckspike/CkProviderSpikeTest.kt`: ephemeral sign/verify and `InvalidSignature` tamper rejection, custom P-384 block, existing-key export/sign, X.509 certificate verification. Port plan: move provider/test to package `at.asitplus.signum.examples.ck` in requested JS-only example module; replace spike package names and keep JS/WebCrypto as declared target; retain test assertions for `InvalidSignature`, exportable key, and certificate signature; split code into named includes totaling roughly requested 90 lines and add page/features references during Phase 3. No Wasm assumption. |

## Wording changes beyond polish

None; page not edited.

## Defects found

None asserted. No test failures were run.

## Requests

1. **G1 review needed:** approve/resolve direct custom-provider test coverage gaps for `ext-digest-provider`, `ext-mac-provider`, `ext-kdf-provider`, `ext-keystore-jks`, `ext-mapping-jca`, `ext-pkix-extension`, and `ext-pkix-attribute`. The public hooks exist, but current S-ext tests do not exercise those custom behaviors. Exact evidence is in Catalogue above. These entries are settled; this request asks for evidence/coverage, not redesign.
2. No contradiction found between plan §2.1/§5.1/§5.1.1 and the inspected source sufficient to change a settled entry. Existing page text at lines 178-189 conflicts with the required matrix and must be reworded under the already-settled D-18 instruction.
3. E14 module creation is orchestrator-owned; when Phase 2 reaches E14, add the module and grant S-ext the test-source ownership described in the brief.

## Open questions

- G1: confirm whether the orchestrator wants the seven catalogue evidence gaps covered by dedicated assertions in the corresponding example regions before approving Phase 2.
- Phase 2 must count E13 against the strict <100-LoC bound after the concrete source exists; Phase 1 feasibility is based on the public API shape, not a committed implementation.

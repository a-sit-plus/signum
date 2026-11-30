# S-pkix: PKIX manual and examples

## Status

Phase 1 in progress at `docs/overhaul-S-pkix` @ `aa8667a5dcb2f2f7eaa8067f847fdaf7cf92b55e`. The orchestrator requested a worker handoff before the capability inventory was complete. This log is the in-progress checkpoint. G1 is pending.

## Files touched

- `docs/migration-log/S-pkix.md` records the findings available at handoff.

## Commands run

- `git status --short --branch --untracked-files=no` and `git rev-parse HEAD` passed. The assigned branch had a clean tracked tree at the commit above.
- `git ls-files 'indispensable-pkix/src/*Test/**' | xargs wc -l` passed. It listed 15 test files, including `SignumDerIsolationTest.kt` and the common test session configuration.
- `git ls-files 'indispensable-pkix/src/commonMain/**' | xargs wc -l` passed. It listed 38 main Kotlin files.
- `rg -n '^-----BEGIN CERTIFICATE-----' indispensable/src/jvmTest/resources/certs/{ok-ext-subject-altname,xf-ext-constraints-path-nonca,xf-unknown-critical-ext}.chain.pem` passed. It found two PEM blocks in each file, at lines 1 and 40, 1 and 26, and 1 and 22 respectively.
- Read the assigned brief, the style guide and the relevant plan sections. The broad source and test reads returned truncated output. Complete the sweep in smaller batches before signing off the inventory. No Gradle or device invocations.

## API facts

- `Signum.installPkix()` registers built-in policy qualifier, OtherName, extension, GeneralName and both X.500 attribute provider hooks. Register custom providers afterward. The built-ins do not register contextual serializers. See `indispensable-pkix/src/commonMain/kotlin/at/asitplus/signum/indispensable/pki/SignumPkix.kt:7` and `:17`. The common test session already installs PKIX at `indispensable-pkix/src/commonTest/kotlin/TestSessionConfig.kt:5`, so use fresh-process JVM test evidence for a before/after comparison.
- `CertificateValidator.validate` iterates the supplied path, applies the custom `check`, returns processed critical OIDs by certificate and annotates a thrown `CertificateException` with a path index. The chain constructor contract accepts an explicit anchor and defines reversed path traversal for the leaf-first input. See `indispensable-pkix/src/commonMain/kotlin/at/asitplus/signum/indispensable/pki/validate/CertificateValidator.kt:27` and `:32`, and `indispensable-pkix/src/commonMain/kotlin/at/asitplus/signum/indispensable/pki/validate/ChainConstructor.kt:8` and `:15`. The similarly named JVM `DefaultValidationTest` covers EDI, OtherName and X.400, so it supplies no path-validation evidence.
- `TrustAnchor.Certificate` supplies a public key, subject and optional typed name constraints. `TrustAnchor.PublicKey` can take a named principal. `matchesCertificate` compares the certificate itself for certificate-form anchors or the key and subject for named key-form anchors. `TrustStore(anchors)` wraps a supplied set. See `indispensable-pkix/src/commonMain/kotlin/at/asitplus/signum/indispensable/pki/TrustAnchor.kt:29` and `:50`, and `indispensable-pkix/src/commonMain/kotlin/at/asitplus/signum/indispensable/pki/TrustStore.kt:3`. Existing test coverage still needs checking.

## Stale claims

- Preliminary for S-core. `docs/docs/indispensable.md:97` is correct about the signed `Certificate` and its `TbsCertificate`. Lines 99–102 blur core versus PKIX and use old CSR names. The current declarations are `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/pki/CertificationRequest.kt:86` and `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/pki/CsrAttribute.kt:11`. The typed SAN and IAN live at `indispensable-pkix/src/commonMain/kotlin/at/asitplus/signum/indispensable/pki/AlternativeNames.kt:8`.
- Preliminary for F-front. `docs/docs/features.md:96` and `:100` are outdated about the lack of predefined extensions and CSR attributes. See `indispensable-pkix/src/commonMain/kotlin/at/asitplus/signum/indispensable/pki/PkixAsn1Provider.kt:21` and `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/pki/CsrAttribute.kt:29`. `docs/docs/examples.md:253`–346 is the binding-certificate walkthrough scheduled for deletion by D-7. Complete the statement-by-statement checks and requests later in Phase 1.

## Catalogue

- E1 and E2 are blocked on the current build wiring for the three-target requirement. `indispensable-pkix/build.gradle.kts:30`–35 declares `:supreme` in `jvmTest` only. `buildlogic/src/main/kotlin/at/asitplus/gradle/DocsExamples.kt:24`–33 declares the JVM, iOS simulator and pixelAVD defaults. The brief's note about Supreme applies to JVM tests only. The parent owns the dependency change.
- E1 source leads. `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/sign/Signer.kt:105` declares certificate signing. Common `indispensable-pkix/src/commonTest/kotlin/PkixEncodingTest.kt:76` and `:93` exercise path length and all requested extension constructors. JVM `indispensable-pkix/src/jvmTest/kotlin/at/asitplus/signum/indispensable/pki/X509CertificateExtensionParsingTest.kt:137` explicitly checks construction with a CA path length. Still trace Supreme signer, SKI/AKI values and PEM assertions.
- E2 source leads. `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/sign/Signer.kt:115` signs a CSR and `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/sign/SignatureVerifier.kt:69` declares the signed-request verification overload. `indispensable/src/jvmTest/kotlin/at/asitplus/signum/indispensable/pki/Pkcs10CertificationRequestJvmTest.kt:177` supplies an extension-request interoperability test. Common `indispensable-pkix/src/commonTest/kotlin/UnknownPkixValueTest.kt:48` covers extension-request decoding. Still trace the verification and issuance tests before final classification.
- E3 has existing foreign fixture candidates under `indispensable/src/jvmTest/resources/certs/`. See the exact PEM block locations above. Determine how to provide selected fixture bytes to a common test after G1. Common `indispensable-pkix/src/commonTest/kotlin/SignumDerTest.kt:25` directly asserts malformed extension payload fallback and exact DER re-encoding. Common `indispensable-pkix/src/commonTest/kotlin/GeneralNameDecodingTest.kt:47` has a PEM typed-SAN fixture. Confirm how to parse the bundle and whether its selected certificates reproduce both fallbacks and exact DER.
- `pkix-ext-build` has a common starting point in `indispensable-pkix/src/commonTest/kotlin/PkixEncodingTest.kt:93` and `:134`. `pkix-unknown-retained` has common evidence in `indispensable-pkix/src/commonTest/kotlin/SignumDerTest.kt:25` and `indispensable-pkix/src/commonTest/kotlin/UnknownPkixValueTest.kt:29`. These are leads for the final catalogue, which remains open.

## Requests

- Orchestrator, pending review. Expose `:supreme` to `indispensable-pkix` `commonTest` for E1/E2 and keep `:internals-test` JVM-only. See `indispensable-pkix/build.gradle.kts:30`–35. The custom validator test also needs this if its in-test certificate construction uses Supreme signers.

## Open questions

- Next action for the replacement worker. Finish the Phase 1 capability inventory and its first committed snapshot. Resume by reading `docs/migration-log/briefs/S-pkix.md` §5 Phase 1 and §7, then read `indispensable-pkix/src/commonTest/kotlin/GeneralNameDecodingTest.kt`, `J509.kt` and the remaining tests in small batches to avoid truncation. Map all public main sources to test paths and target source sets, recording explicit gaps for untested interfaces and helpers. The subsequent steps are the stale-claim handoff, semantic representation table and every catalogue row. Wait for G1 before opening Phase 2.

## Phase 1 capability inventory (snapshot 001)

Scope: `indispensable-pkix/src/commonMain` (38 tracked Kotlin files) and all test sources. Existing tests are common unless stated; common tests run on JVM/iOS/Android when the respective source-set task is available. JVM tests below are JVM-only. No Gradle tasks were run, so this is source/test coverage mapping, not an execution claim.

| Public capability | Exercising source(s) | Target coverage / finding |
|---|---|---|
| PKIX provider installation and typed extension/attribute/name decoding | `TestSessionConfig.kt:5` (installs PKIX); `PkixEncodingTest.kt`; `UnknownPkixValueTest.kt`; `GeneralNameDecodingTest.kt`; `AlternativeNamesTest.kt`; `DistinguishedNameTest.kt` | Common test tree; explicit isolated registration behaviour is instead in JVM `SignumDerIsolationTest.kt` |
| Standard X.509 extensions, ASN.1 round trips, extension constructors | `PkixEncodingTest.kt`; `SignumDerTest.kt`; `X509CertificateExtensionParsingTest.kt` | Common serialization/construction; JVM parsing/interoperability and pathLen checks |
| Unknown CSR attribute and extension request retention/round-trip | `UnknownPkixValueTest.kt`; `J509Test.kt` | Common test tree |
| Malformed extension fallback and exact DER re-encoding | `SignumDerTest.kt` | Common test tree |
| Alternative names, typed GeneralName decoding and equality | `AlternativeNamesTest.kt`; `GeneralNameDecodingTest.kt`; JVM `GeneralNamesEqualityTest.kt` | Common plus JVM equality coverage |
| X.500 attributes, distinguished names, RFC2253 parsing | `DistinguishedNameTest.kt`; JVM `X500NameParsingTest.kt` | Common typed attributes; JVM parser behavior |
| Lenient/unknown PKIX provider behavior | JVM `LenientPkixProviderTest.kt`; `SignumDerIsolationTest.kt` | JVM only; no cross-target claim |
| `TrustAnchor`, `TrustStore`, `CertificateValidator`, `CertificateChainValidator`, `ChainConstructor`, validation context/results | No dedicated tests among the complete tracked test inventory | Public contracts exist, but behavior/capability examples for trust and validation lack test evidence. `DefaultValidationTest.kt` is for X.500 GeneralName validation, not certificate path validation. |
| Certificate validity, GeneralSubtree, OtherName/policy qualifier conversions | Some conversion coverage in `PkixEncodingTest.kt`, `J509Test.kt`, and `DefaultValidationTest.kt`; no dedicated named tests for each public type | Coverage needs targeted review before claiming behavior; no separate validator implementation exists |

The tracked suite contains these 15 Kotlin files: common `GeneralNameDecodingTest.kt`, `J509.kt`, `J509Test.kt`, `PkixEncodingTest.kt`, `SignumDerTest.kt`, `TestSessionConfig.kt`, `UnknownPkixValueTest.kt`, `AlternativeNamesTest.kt`, `DistinguishedNameTest.kt`; JVM `LenientPkixProviderTest.kt`, `SignumDerIsolationTest.kt`, `X509CertificateExtensionParsingTest.kt`, `DefaultValidationTest.kt`, `GeneralNamesEqualityTest.kt`, `X500NameParsingTest.kt`. The inventory marks untouched behavior as a coverage gap, not proof of absence in consumers.

### Requests (sent to orchestrator)

1. Please add `implementation(project(":supreme"))` to `indispensable-pkix` `commonTest` (or equivalent shared test wiring) while retaining `:internals-test` as JVM-only. Exact evidence: `indispensable-pkix/build.gradle.kts:30-35` places `:supreme` only in `jvmTest`; the settled E1 and E2 are common examples by brief §5 steps 6–7 and require Supreme `Signer`; `pkix-validator-custom` must construct its chain in-test and its source also requires that signer. Build targets required by plan D-5 are JVM, iOS simulator and pixelAVD. Until this is changed, those three catalogue rows are **not feasible as settled** on all targets. No shared build file was edited.

### Contradictions / plan facts to resolve

- Brief §3 and plan §5.1 make E1/E2 catalogue rows settled, while brief §5 step 6 locates them in commonTest and the current module build exposes Supreme only to jvmTest. This is a concrete build-configuration contradiction, not an absent API. It should be resolved at G1 before Phase 2. Exact evidence above.
- `TrustAnchor` KDoc says it supplies trusted input to path validation (`TrustAnchor.kt:12`), while the plan states no built-in chain validator ships. Read this as a data model/interface contract only; do not imply Signum validates paths. Supreme's verification extension is a distinct `pkix-supreme` layer (`TrustAnchor.kt:18-20`).

## Phase 1 stale-claim list (snapshot 002)

Every PKIX-specific statement on the three named pages was reviewed at the cited lines; surrounding non-PKIX material is outside this worker's scope.

| Page:line | Verdict | Evidence / handoff |
|---|---|---|
| `docs/docs/indispensable.md:97` | correct | `Certificate` holds `tbsCertificate` and signature data in `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/pki/Certificate.kt:18-30` (verify exact declaration before editing). |
| `docs/docs/indispensable.md:98` | correct but incomplete | `CertificateExtension` is the generic X.509 extension abstraction in `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/pki/CertificateExtension.kt`; PKIX adds typed built-ins via `PkixAsn1Provider.kt:21-50`. Recommend clarify boundaries, not call the existing statement false. |
| `docs/docs/indispensable.md:99` | wrong API name / outdated | There is no `AlternativeNames` semantic class in PKIX API; public types are `SubjectAlternativeName` and `IssuerAlternativeName` (`indispensable-pkix/.../AlternativeNames.kt:8,16`) containing `GeneralName` values (`pki/x500/GeneralName.kt`). Request S-core replace the old collective name. |
| `docs/docs/indispensable.md:100` | correct, incomplete | `RelativeDistinguishedName` is a core type and typed X.500 attributes are PKIX providers; see `indispensable-pkix/.../attributes/X500AttributeTypes.kt:10-121`. |
| `docs/docs/indispensable.md:101` | outdated API name | Current public class is `CertificationRequest` (`indispensable/.../pki/CertificationRequest.kt:86`); current declaration preserves the same general concept. Request S-core update the name. |
| `docs/docs/indispensable.md:102` | wrong / removed API name | Current `CsrAttribute` is an open attribute family and `ExtensionRequest` is the typed extension-request value (`indispensable/.../pki/CsrAttribute.kt:10-32`). `Pcs10CertificateRequestAttributes` is not a current declaration. Request S-core replace. |
| `docs/docs/features.md:95` | correct with qualifier | X.509 parsing remains algorithm/provider constrained, but “only supported algorithms” needs current API evidence from core. Not a PKIX typed-extension capability claim; flag for S-core review rather than assert broader parser behavior here. |
| `docs/docs/features.md:96` | outdated | The module defines typed standard extensions; `PkixAsn1Provider.kt:21-50` decodes standard built-ins and `:56-79` encodes them. Request F-front update “Almost no predefined extensions.” |
| `docs/docs/features.md:97` | likely outdated / unverified | “Barebones with little to no validation” is not evidenced by reviewed PKIX sources/tests; typed `AttributeTypeAndValue` providers and DN tests exist (`X500AttributeTypes.kt:10-121`, `DistinguishedNameTest.kt`). Request F-front re-evaluate instead of preserving unsupported wording. |
| `docs/docs/features.md:98` | outdated | SAN/IAN are typed (`AlternativeNames.kt:8-16`) and GeneralName decoding/validation has common and JVM coverage (`GeneralNameDecodingTest.kt`, `DefaultValidationTest.kt`). “Only basic structural validation” conflates decoding and validation; request F-front clarify. |
| `docs/docs/features.md:99` | unverified broad characterization | CSR parsing model and signature are implemented in core; no evidence here that parser is “almost certainly a bit too lenient.” Request F-front either evidence narrowly or remove subjective claim. |
| `docs/docs/features.md:100` | outdated | `ExtensionRequest` is predefined (`CsrAttribute.kt:29-33`), plus open `CsrAttribute` dispatch; request F-front update “No predefined attributes.” |
| `docs/docs/examples.md:253-346` | removed by settled decision D-7/D-17 | Entire “Issuing Binding Certificates” walkthrough is explicitly marked for deletion; it demonstrates end-to-end attestation (Warden Supreme scope), embeds forbidden verbatim snippets, and is not among settled examples. Request page owner/orchestrator delete the whole section. Its obsolete `_WARDEN_` link at `:258` and reference at `:315` must disappear with it (D-13). |

### Requests (routed)

- S-core: fix PKI statements/names on `indispensable.md:99-102` and consider its boundary wording at `:98`.
- F-front: update `features.md:96,100`; reassess unsupported/ambiguous claims at `:97-99` and parser claim at `:95` against core source.
- Page owner/orchestrator: remove `examples.md:253-346` per D-7 and D-17.

No page edits were made. Before calling the “correct” entries settled, the exact core declarations should be checked in a tighter follow-up; the cited filenames and line ranges above are direct source paths, while the capability-specific claims are grounded in PKIX provider/API evidence.

## Phase 1 semantic types ↔ representations (snapshot 003)

The module exposes semantic PKIX values and maps them through awesn1 wire models. The retention column records behavior when a value is decoded from the named ASN.1 representation; newly constructed semantic values start with no source. `WithSourceRepresentation` is declared by the core interfaces, and the decode/encode cache behavior is tested in common `PkixEncodingTest.kt:76-112,134-153`.

| Semantic type(s) | Representation(s) | Retains source? | Evidence |
|---|---|---|---|
| `CertificateExtension` and typed extensions (`BasicConstraints`, `KeyUsage`, `ExtendedKeyUsage`, `SubjectKeyIdentifier`, `AuthorityKeyIdentifier`, `NameConstraints`, policy extensions, SAN/IAN) | awesn1 `X509CertificateExtension`; extension bodies serialized as ASN.1/DER | Yes when decoded; constructed values: no | `indispensable/…/CertificateExtension.kt:22-33`; PKIX `PkixAsn1Provider.kt:21-79`; representative wire models `extn/BasicConstraints.kt:14-42`, `extn/NameConstraints.kt:15-43`; common test `PkixEncodingTest.kt:93-112` |
| `GeneralName` and its typed forms (`DNSName`, `RFC822Name`, `UriName`, `IPAddressName`, `DirectoryName`, `RegisteredIDName`, `EDIPartyName`, `X400AddressName`, `OtherName`) | awesn1 `X509GeneralName` CHOICE | Yes when decoded; constructed values: no | core `indispensable/…/GeneralName.kt:11-23`; PKIX `pki/x500/GeneralName.kt:6-14`, `OtherName.kt:17-35`; `PkixEncodingTest.kt:115-130,150-153` |
| `AttributeTypeAndValue` and typed X.500 attributes (`CommonName`, `Country`, `Organization`, and others) | awesn1 `X500AttributeTypeAndValue` | Yes when decoded; constructed values: no | core `indispensable/…/RelativeDistinguishedName.kt:122-128`; PKIX `attributes/X500AttributeTypes.kt:14-20,123-139`; `PkixEncodingTest.kt:140-148` |
| `Name` / `RelativeDistinguishedName` | awesn1 X.500 Name / RDN wire structures (`X500Name`, `X500AttributeTypeAndValue`) | Yes for provider-decoded values; new semantic values have none | core `indispensable/…/Name.kt:16-17`; `RelativeDistinguishedName.kt:22-23`; `DistinguishedNameTest.kt`; unknown ATV retention `UnknownPkixValueTest.kt:82-92` |
| `CsrAttribute` and typed `ExtensionRequest` | awesn1 `Pkcs10CsrAttribute` | Yes when decoded; constructed values: no | core `indispensable/…/CsrAttribute.kt:10-32`; `UnknownPkixValueTest.kt:48-65` |
| `GeneralSubtree` / `GeneralSubtrees` | PKIX `GeneralSubtree.Asn1Representation` and DER | Yes when decoded; copies/new values have none | `GeneralSubtree.kt:13-27`, `GeneralSubtreeX509.kt:11-15`; `PkixEncodingTest.kt:84-90`; `SignumDerTest.kt:47-56` |
| `TrustAnchor`, `TrustStore`, validation context/results and interfaces | No wire representation is defined in this module; these are in-memory contracts/data | N/A | `TrustAnchor.kt:22-50`; `TrustStore.kt:4-10`; `validate/CertificateChainValidator.kt:31-62`; `validate/Validation.kt:15-68` |

This table intentionally excludes JWK, COSE_Key and platform types: they are outside PKIX. The module's provider handles ASN.1 representation only; `Signum.installPkix()` explicitly does not install contextual ASN.1 serializers (`SignumPkix.kt:17-21`). Unknown extension, name and attribute values preserve the incoming wire object via the unknown carrier; malformed recognized values are demonstrated in `SignumDerTest.kt:25-45`, `UnknownPkixValueTest.kt:28-79`.

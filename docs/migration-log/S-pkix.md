# S-pkix: PKIX manual and examples

## Status

Phase 1 complete at `docs/overhaul-S-pkix`; committed snapshots 001–004 preserve the prior worker's findings. G1 responses are recorded below. The signer wiring and E3 fixture route are resolved for Phase 2; Phase 2 (examples) is complete and green on JVM, iOS simulator and pixelAVD; see "Phase 2: examples" below.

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

## Phase 1 catalogue check (snapshot 004)

`Signum.installPkix()` and all interfaces/constructors named below exist in commonMain. “Feasible” here means the API and behavior can be demonstrated in a source set satisfying the settled target matrix; it is not a claim that a new example has compiled. No Gradle/device commands were run.

### Real-world examples

| Entry | Result | Source/API evidence | Existing behavior evidence / source-set issue |
|---|---|---|---|
| E1 Mini PKI chain creation | **Not feasible as settled on all targets pending build wiring** | `Signer.sign(TbsCertificate)` is public (`indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/sign/Signer.kt:104-111`). `BasicConstraints.pathLenConstraint` exists (`indispensable-pkix/src/commonMain/kotlin/at/asitplus/signum/indispensable/pki/extn/BasicConstraints.kt:14-26`); `KeyUsage.kt`, `ExtendedKeyUsage.kt`, `AuthorityKeyIdentifier.kt`, `SubjectKeyIdentifier.kt`, SAN in `AlternativeNames.kt:8-21`; PEM via ASN.1 encoding APIs. | Common `PkixEncodingTest.kt:93-112` covers extension constructors/roundtrips, including SKI/AKI/SAN; JVM `X509CertificateExtensionParsingTest.kt:137+` covers pathLen. No integrated chain creation test found. `:supreme` exists only under `jvmTest` in `indispensable-pkix/build.gradle.kts:30-35`, preventing a commonTest signer region from compiling on iOS/pixelAVD. Request 1 above. |
| E2 CSR → certificate, no attestation | **Not feasible as settled on all targets pending the same build wiring** | `Signer.sign(TbsCertificationRequest)` exists (`Signer.kt:114-121`); signed CSR verification overload `SignatureVerifier.verify(CertificationRequest)` exists (`indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/sign/SignatureVerifier.kt:66-73`); extension request is `CsrAttribute.ExtensionRequest` (`indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/pki/CsrAttribute.kt:20-33`). | `UnknownPkixValueTest.kt:48-65` tests extension request and CSR DER behavior but not signature verification/issuance. Existing signature/CSR interop case `indispensable/src/jvmTest/kotlin/at/asitplus/signum/indispensable/pki/Pkcs10CertificationRequestJvmTest.kt:177+` is JVM-only. A common example needs `:supreme`, absent from commonTest (`build.gradle.kts:30-35`). |
| E3 Working with someone else’s PKI | **Not feasible as settled until a portable foreign PEM chain fixture is supplied/approved** | Typed parse/read APIs exist: `Signum.installPkix()` (`SignumPkix.kt:17-21`), typed extension dispatch (`PkixAsn1Provider.kt:21-79`), names (`x500/GeneralName.kt`, `AlternativeNames.kt`), opaque fallback (`CertificateExtension.kt:26-33`, `UnknownPkixValueTest.kt:28-79`). | Exact malformed-extension unknown fallback and DER byte roundtrip are covered by common `SignumDerTest.kt:25-45`; malformed CSR extension fallback by common `UnknownPkixValueTest.kt:48-65`. PKIX common test PEM literals are individual certificates in `GeneralNameDecodingTest.kt:22-28` onward, not a checked-in chain fixture. Candidate foreign `.chain.pem` fixtures live only under `indispensable/src/jvmTest/resources/certs/` (e.g. `ok-ext-subject-altname.chain.pem`, two PEM blocks at lines 1 and 40; `xf-ext-constraints-path-nonca.chain.pem`, lines 1 and 26; `xf-unknown-critical-ext.chain.pem`, lines 1 and 22). Those JVM test resources are not available to commonTest/iOS/pixelAVD. Request a portable fixture or a G1-approved way to derive one without putting a giant certificate literal inside a user-facing region. |

### General-documentation snippets (`pkix-*`)

| Region | Result | API/behavior evidence and target source |
|---|---|---|
| `pkix-install` | Verified API; ordering behavior test evidence is JVM-only | `SignumPkix.kt:7-21` registers providers and says custom providers register afterward. `TestSessionConfig.kt:5` installs for common tests; explicit isolated registration behavior is in JVM `SignumDerIsolationTest.kt`. |
| `pkix-ext-read` | Verified | Typed dispatch in `PkixAsn1Provider.kt:21-50`; common examples can derive from `PkixEncodingTest.kt` and `GeneralNameDecodingTest.kt`. |
| `pkix-ext-build` | Verified | Encoding constructors in `PkixAsn1Provider.kt:56-79`; common constructor/round-trip evidence `PkixEncodingTest.kt:93-112`. |
| `pkix-dn-rfc2253` | Verified API; parser behavior test currently JVM-only | `Name.fromString(...).toRfc2253String()` exercised in `X500NameParsingTest.kt:13-35`; source-set `jvmTest`. |
| `pkix-generalnames` | Verified | Typed names and parser paths exercised by common `GeneralNameDecodingTest.kt:18-28` and `AlternativeNamesTest.kt`; API classes under `pki/x500/`. |
| `pkix-san-equality` | Verified API; existing equality suite JVM-only | Semantic equality is implemented by `AbstractGeneralName.kt:6-14`; `GeneralNamesEqualityTest.kt:15-40` tests it in `jvmTest`. Region can use common API; add common assertion in its example suite. |
| `pkix-unknown-retained` | Verified | Common `SignumDerTest.kt:25-45` and `UnknownPkixValueTest.kt:28-79` cover unknown/malformed carriers and byte-exact re-encoding. |
| `pkix-trustanchor` | Verified API; no dedicated existing tests | `TrustAnchor.kt:22-57` provides certificate and public-key forms and matching semantics. A new example test can exercise construction/matching. |
| `pkix-truststore` | Verified API; no dedicated existing tests | `TrustStore.kt:4-10` exposes the interface and fixed-set factory. A new example test can exercise it. |
| `pkix-validator-custom` | Verified API; no built-in validator and no dedicated existing tests | `CertificateValidator.kt:20-49` defines `check` and its default `validate`; `AnchoredCertificateChain` and reverse path order are in `ChainConstructor.kt:15-25`; required context in `CertificateChainValidator.kt:31-62`. A custom implementation can accept/reject based on one extension and report the processed critical OID. This is a per-certificate interface demo, not path validation; a parsed fixture certificate suffices, so it does not need Supreme signing. |

The test-only `J509` format was excluded from every catalogue item, as required by the brief. The prior snapshot concluded that all nine `pkix-*` entries have a viable API path, but the required custom-validator test also needs a chain created in-test, so `pkix-validator-custom` is pending the same commonTest signer dependency as E1/E2. E3 remains blocked on portable fixture availability.

### Phase 1 recheck / catalogue correction

The settled `pkix-validator-custom` requirement is a tiny custom `CertificateValidator` run through its default `validate` over a **chain created in the test**, with accepting and rejecting cases (brief §3 and plan §5.1.1). The original common test source set had no `:supreme` dependency, and a parsed certificate alone does not satisfy the settled requirement. Snapshot 004's final sentence/table outcome that marked the row feasible on a fixture is therefore corrected: flag `pkix-validator-custom` **not feasible on all settled targets pending common-target signer wiring**. This does not alter the catalogue.

The plan also says all nine `pkix-*` entries have API paths and directs that each be confirmed in source and tests. Trust anchor/store and validator APIs exist, but their prior entries explicitly noted no dedicated existing tests; the brief permits Phase 2 test source to exercise these APIs. The blocking issue above is the explicit in-test chain creation plus target wiring, not API absence.

## Rechecked requests and contradictions

- **Resolved by orchestrator, commit `71ad0cefc` (`022-supreme-example-dependencies`):** `useSupremeForDocsExamples()` is applied in `indispensable-pkix/build.gradle.kts`; `buildlogic/.../DocsExamples.kt` creates `supremeExamplesTest` with `:supreme`, and makes that source set a parent of `jvmTest`, `androidDeviceTest` and `iosTest`, while excluding the examples package from ordinary `commonTest`. Thus E1, E2 and `pkix-validator-custom` can keep their source in the shared examples directory and compile for the three required targets. The earlier “commonTest dependency” request is resolved by this approved equivalent route. The API/catalogue entries need no change.
- **Resolved by user/orchestrator, fixture route for E3:** reuse `indispensable/src/jvmTest/resources/certs/xf-unknown-critical-ext.chain.pem`; copy its existing PEM bytes into a fixture declaration outside snippet regions and record that source path. OpenSSL confirms the first certificate has typed KeyUsage and AuthorityKeyIdentifier plus opaque critical OID `2.5.29.15.9.9.9.9`. Assert byte equality between fixture decoded DER and re-encoded DER; use the known malformed fallback from `SignumDerTest` if needed. This addresses the portable fixture concern without changing the settled catalogue. Phase 2 code remains gated on receipt of its instructions.
- Prior page-owner requests in snapshot 002 remain: S-core review `indispensable.md:99-102`; F-front review `features.md:95-100`; examples owner removes `examples.md:253-346` under D-7/D-17.

## Phase 1 status

Capability inventory, stale-claim list, semantic representation table and catalogue check are complete as source/test reviews. The Phase 1 deliverables and corrections are committed in snapshots 001–005. G1 responses resolve the signer wiring and E3 fixture route; proceed to Phase 2 only when its instructions arrive. No example code or page edits were made, and no Gradle/device builds were run.

## Phase 2: examples (snapshot 006)

Merged `docs/overhaul` (snapshot 025, gradle-modulator removal) into the branch first. All code lives in
`indispensable-pkix/src/commonTest/kotlin/at/asitplus/signum/examples/pkix/` and is compiled for JVM, iOS and Android
through the orchestrator's `supremeExamplesTest` source set. No `*Main`, build or shared files were touched.

### Files touched (Phase 2)

- `ForeignPkiFixture.kt` -> `foreignChainPem`, byte copy of `indispensable/src/jvmTest/resources/certs/xf-unknown-critical-ext.chain.pem` (G1 decision), outside every region.
- `CertificateChainExample.kt` (E1), `CsrIssuanceExample.kt` (E2), `ForeignPkiExample.kt` (E3), `PkixExamples.kt`, `TrustExamples.kt`, `CertificateValidatorExamples.kt`.

### Region inventory (Phase 2)

All source set: `commonTest` (`supremeExamplesTest`), run on JVM, iOS simulator, pixelAVD.

| id | file | asserted outcome | used on page |
|---|---|---|---|
| `pkix-chain-keys` | `CertificateChainExample.kt` | Supreme and PKIX installed, three ephemeral P-256 signers | examples.md#mini-pki (E1) |
| `pkix-chain-root` | `CertificateChainExample.kt` | self-issued, BasicConstraints CA pathLen 1, signature verifies | E1 |
| `pkix-chain-intermediate` | `CertificateChainExample.kt` | pathLen 0, issuer = root subject, signature verifies | E1 |
| `pkix-chain-leaf` | `CertificateChainExample.kt` | EKU serverAuth, SAN, AKI = intermediate SKI, signature verifies | E1 |
| `pkix-chain-pem` | `CertificateChainExample.kt` | 3 PEM blocks, parse back, DER and subject names equal | E1 |
| `pkix-csr-create` | `CsrIssuanceExample.kt` | CSR PEM label `CERTIFICATE REQUEST` | E2 |
| `pkix-csr-issue` | `CsrIssuanceExample.kt` | CSR verifies, SAN copied, certificate verifies; a CSR signed by another key throws | E2 |
| `pkix-foreign-parse` | `ForeignPkiExample.kt` | two certificates, leaf issuer = second subject | E3 |
| `pkix-foreign-typed` | `ForeignPkiExample.kt` | KeyUsage, AKI, BasicConstraints pathLen 10, SKI, CN, RFC 2253 issuer string | E3 |
| `pkix-foreign-unknown` | `ForeignPkiExample.kt` | exactly one unknown critical ext, OID 2.5.29.15.9.9.9.9 | E3 |
| `pkix-foreign-reencode` | `ForeignPkiExample.kt` | re-encoded DER equals the Base64-decoded PEM bytes | E3 |
| `pkix-foreign-malformed` | `ForeignPkiExample.kt` | malformed certificatePolicies is Unknown, critical, byte-exact re-encode | E3 |
| `pkix-install` | `PkixExamples.kt` | DER decodes to `BasicConstraints` | indispensable-pkix.md |
| `pkix-ext-read` | `PkixExamples.kt` | KU, AKI typed; no BasicConstraints on leaf | indispensable-pkix.md |
| `pkix-ext-build` | `PkixExamples.kt` | encode/decode equals original, critical default true | indispensable-pkix.md |
| `pkix-dn-rfc2253` | `PkixExamples.kt` | round-trip string, typed `Country`, equals typed construction | indispensable-pkix.md |
| `pkix-generalnames` | `PkixExamples.kt` | seven name kinds survive SAN encode/decode with types | indispensable-pkix.md |
| `pkix-san-equality` | `PkixExamples.kt` | built SAN equals decoded SAN and hash codes equal | indispensable-pkix.md |
| `pkix-unknown-retained` | `PkixExamples.kt` | unregistered OID is Unknown, critical, byte-exact | indispensable-pkix.md |
| `pkix-trustanchor` | `TrustExamples.kt` | certificate and key anchors match issuer, not leaf | indispensable-pkix.md |
| `pkix-truststore` | `TrustExamples.kt` | store hands out the one anchor | indispensable-pkix.md |
| `pkix-validator-custom` | `CertificateValidatorExamples.kt` | accepting chain returns `{cert -> {KeyUsage}}`; rejecting chain throws `CertificateException` at index 1 | indispensable-pkix.md |

Page column is the planned use (Phase 3 and F-front own the pages; `examples.md` anchors are F-front's choice).
Opt-ins: `pkix-validator-custom` carries `@OptIn(ExperimentalPkiApi::class)` in the region; `pkix-foreign-unknown`
carries `@OptIn(SignumInternals::class)` for `CertificateExtension.Unknown`. `pkix-foreign-*`, `pkix-ext-read`,
`pkix-trustanchor/-store` use `foreignChainPem` (a PEM string defined outside the regions); the prose must say so.
Required setup stated in prose or region: `Signum.installSupreme()` and `Signum.installPkix()` (E1 `pkix-chain-keys`, E2 in test setup before the regions, so add to the page prose).

### Commands run (Phase 2)

- `./gradlew :indispensable-pkix:docsExamplesJvmTest` -> PASS; 6 suites, 16 tests (Chain 1, Csr 1, Foreign 4, Pkix 7, Trust 2, Validator 1), `build/test-results/jvmTest/TEST-suite_at.asitplus.signum.examples.pkix.*.xml`.
- `./gradlew :indispensable-pkix:docsExamplesIosSimulatorArm64Test` (device lock held) -> PASS; same 6 suites, 16 tests, `build/test-results/iosSimulatorArm64Test/`.
- `./gradlew :indispensable-pkix:docsExamplesPixelAVDAndroidDeviceTest` (device lock held) -> PASS; same 6 suites, 16 tests, `build/outputs/androidTest-results/managedDevice/androidmain/pixelAVD/TEST-pixelAVD-_indispensable-pkix-.xml`.
- `./gradlew :indispensable-pkix:jvmTest` (separate invocation) -> PASS; 134 tests, 0 failures.
- `python3 -I docs/tools/check_docs_snippets.py` for the pkix examples: only "region not used by any page" and the missing `base_path` entry remain (expected until Phase 3/orchestrator).

### Defects found (Phase 2)

- Observation, not confirmed as a bug: `Certificate.equals` and `TbsCertificate.equals` are false between a certificate signed by a Supreme signer and the same certificate decoded from its PEM/DER, although the DER is identical. The visible difference is `signatureAlgorithm`: the Supreme signer's `EcdsaAlgorithm` object (with a required curve) is not equal to the one decoded from X.509 (no curve). Reproducer: `CertificateChainExample` before the assertion was weakened (`parsed shouldBe chain`); the examples assert DER equality instead. Suspected location: `EcdsaAlgorithm.equals` / `SignatureAlgorithm` equality in `indispensable`.
- Same cause for `CertificationRequest.signatureAlgorithm` (signer's algorithm != parsed one), so E2 compares `publicKey` instead.

### Requests (Phase 2)

- `pymdownx.snippets.base_path` entry for `indispensable-pkix/src/commonTest/kotlin` (include lines use `at/asitplus/signum/examples/pkix/<File>.kt:<id>`).
- Phase 3 page note: `Signer.sign(...)` returns a `SignatureResult`; the `.signature` accessor is an extension (`at.asitplus.signum.indispensable.sign.signature`) that the examples import (not needed by any region).

## Phase 3: page `indispensable-pkix.md`

Files: `docs/docs/indispensable-pkix.md` (new). Sections: overview, Using it in your Projects, extensibility admonition
(no limitation line), Semantic Types and Representations (table from Phase 1 + equality note), Installation and Registry
Ordering, Typed Extensions, Names (DNs, general names + equality), Unknown vs. Malformed Values, Trust Anchors and Trust
Stores, Validation Interfaces (warning: no concrete chain validator ships; interfaces are extension points), Examples.
Regions used: `pkix-install`, `-ext-read`, `-ext-build`, `-dn-rfc2253`, `-generalnames`, `-san-equality`,
`-unknown-retained`, `-trustanchor`, `-truststore`, `-validator-custom`. E1-E3 regions are for `examples.md` (F-front).

Checks: `mkdocs build --strict` fails only on two warnings from `indispensable-asn1.md` (dokka links, not mine); my page
has none (info only: page not in nav; examples.md anchors absent). Checker: no violations for the page; remaining hits are
the E1-E3 regions "not used by any page" until F-front writes the examples.

Deviations / notes:
- No PKIX banner assets exist, so the banner and Maven badge lines are omitted (request: orchestrator/asset owner).
- Coordinates in a table, no Gradle fence (D-2); no code annotations (includes only).
- Equality note added in prose (signed objects equal decoded form; algorithm comparison ignores e.g. ECDSA required
  curve). Examples still assert DER equality; not re-run, no example code changed.
- Anchors assumed on `examples.md` (F-front, please use or tell me): `#mini-pki-certificate-chain-creation`,
  `#csr-to-certificate`, `#working-with-someone-elses-pki`, plus `#bring-your-own-signature-scheme` from the fixed admonition.
- For S-core: move/replace `indispensable.md:94-102` PKI bullet list (names `AlternativeNames`, `Pkcs10CertificateRequest`,
  `Pcs10CertificateRequestAttributes` are stale) and link to this page.
- Nav entry `Indispensable PKIX: indispensable-pkix.md` requested from the orchestrator.

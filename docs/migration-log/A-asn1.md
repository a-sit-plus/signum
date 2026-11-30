# A-asn1 — awesn1 notice page

## Status

Phase 1 declaration inventory and parity audit complete; G1 is blocked by three dropped generic utility declarations from the old artifact (`Enumerable` / `Enumeration<T>`), pending orchestrator/user disposition. No Phase 2 or Phase 3 work started.

## Files touched

- `docs/migration-log/A-asn1.md` records the verified inputs and handoff.
- `docs/migration-log/snapshots/A-asn1/001-comparison-sources.md` and `LATEST.md` record the checkpoint.

## Commands run

- PASS — `git status --short --branch` showed a clean `docs/overhaul-A-asn1` checkout. `git rev-parse HEAD` returned `aa8667a5dcb2f2f7eaa8067f847fdaf7cf92b55e`. Read the assigned brief, the relevant migration plan sections and the style guide.
- PASS — `git rev-parse 3.26.0^{}` returned `84f24c5b99829874482cb6940a54304b4b590178`. Enumerated tracked Kotlin sources with `git ls-tree -r --name-only 3.26.0 -- indispensable-asn1/src indispensable-oids/src | rg '/[^/]*Main/'`, and extracted each via `git show "3.26.0:$source_file"` under `/private/tmp/signum-A-asn1-audit/old/`. The tree includes 18 commonMain files and one androidJvmMain file in indispensable-asn1, plus one tracked Kotlin file in indispensable-oids. Extracted the release page with `git show 3.26.0:docs/docs/indispensable-asn1.md > /private/tmp/signum-A-asn1-audit/old-page.md`. The first extraction attempt used the special zsh variable `path` and failed to resolve `mkdir`. Retried successfully with `source_file`.
- PASS — For each module, ran `unzip -qo "$jar[1]" -d "/private/tmp/signum-A-asn1-audit/new/$module"` and `shasum "$jar[1]"` on the cached `at.asitplus.awesn1/<module>/0.10.1/<sha>/<module>-0.10.1-sources.jar`. All six archives extracted from the root multiplatform coordinates:

  | Module | SHA-1 |
  | --- | --- |
  | core | `7408f4f0d4b0c2c83dbc318331ec2ba0e3fdff62` |
  | kxs | `843a0026e8d582244de00254278ad2c54af78cda` |
  | io | `fd21bdbf7b92bc793bc7f68ea9a4deea8e9e8c8c` |
  | kxs-io | `f45b10fc3fa0ace30bac8e787ec9ad0a1747a3e6` |
  | crypto | `28e0c90d8eb8898630c5342142b073447fa93467` |
  | oids | `33e14ae29d5cf162419d7c408078ec82eca3e2fa` |

- PASS — `curl -fsSL` fetched the [published awesn1 sitemap](https://a-sit-plus.github.io/awesn1/sitemap.xml) and Overview, Core, Low-Level, Hardening, Serialization, Crypto and Addons HTML under the same audit directory. `rg -o '<h[1-6] id="[^"]+'` confirmed candidate heading IDs including [parser entry points](https://a-sit-plus.github.io/awesn1/lowlevel/#parse-entry-points), [builder DSL](https://a-sit-plus.github.io/awesn1/lowlevel/#asn1-builder-dsl-reference), [PEM](https://a-sit-plus.github.io/awesn1/core/#pem-armor), [known OIDs](https://a-sit-plus.github.io/awesn1/addons/#working-with-known-oids) and [DER options](https://a-sit-plus.github.io/awesn1/kxs/#format-options). Resolve links per row after comparing the source.
- PASS — Maven Central metadata for both old root artifacts ends at 3.26.0. The 3.26.0 POMs use their old coordinates and have no relocation or distribution management entry. [ASN.1 metadata](https://repo.maven.apache.org/maven2/at/asitplus/signum/indispensable-asn1/maven-metadata.xml), [ASN.1 POM](https://repo.maven.apache.org/maven2/at/asitplus/signum/indispensable-asn1/3.26.0/indispensable-asn1-3.26.0.pom), [OIDs metadata](https://repo.maven.apache.org/maven2/at/asitplus/signum/indispensable-oids/maven-metadata.xml), [OIDs POM](https://repo.maven.apache.org/maven2/at/asitplus/signum/indispensable-oids/3.26.0/indispensable-oids-3.26.0.pom).
- No Gradle or device work ran.

## API facts

- `gradle/libs.versions.toml:17,28-30` pins 0.10.1 and maps the aliases to `crypto`, `oids` and `kxs-io`. `indispensable/build.gradle.kts:82-84` exposes them as API dependencies.
- The release includes an Android/JVM-specific API file, `3.26.0:indispensable-asn1/src/androidJvmMain/kotlin/at/asitplus/signum/indispensable/asn1/JcaExtensions.kt`. Include it in the shipped declaration audit.
- `3.26.0:indispensable-oids/build.gradle.kts:27-33,57,204-209,231-235` generates additional commonMain sources. Include the published 3.26.0 sources JAR in the declaration inventory to account for generated OIDs. It has yet to be downloaded and compared. The awesn1 0.10.1 OIDs archive contains `commonMain/OidExtensions.kt` and `commonMain/at/asitplus/awesn1/{KnownOidConstants,OidMap}.kt`.

## Catalogue

Source locations identified for follow-up, with feasibility still open.

| Region | Evidence to examine next |
| --- | --- |
| `asn1-seam-tlv` | `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/X509Representations.kt:67-98,368-373`; `indispensable/src/commonTest/kotlin/at/asitplus/signum/indispensable/TbsCertificateEncodingTest.kt:125-151`. |
| `asn1-seam-builder` | awesn1 0.10.1 `core/commonMain/at/asitplus/awesn1/Encoding.kt`; Signum's `X509Representations.kt:368-373` for `PublicKey`. |
| `asn1-seam-kxs` | `indispensable/src/commonMain/kotlin/at/asitplus/signum/Signum.kt:43`; inspect a concrete Signum serializer and existing nested round-trip tests. |

## Stale claims and requests

The current notice page and tracked search hits were located. The verdicts and owner requests still need to be written. Search with `git grep -inE 'indispensable[-.]asn1|indispensable[-.]oids|ASN.?1 (engine|builder|parsing|DSL)|awesn1' -- README.md docs/docs ':!docs/docs/indispensable-asn1.md'`. The results also point to `examples.md:191` and `features.md:88,134`. Check surrounding blocks and distinguish current DER-seam passages from standalone ASN.1 engine material.

## Phase 1 resumed audit (2026-11-30)

### Provenance and inventory boundaries

- PASS — the 3.26.0 tag resolves to `84f24c5b99829874482cb6940a54304b4b590178`. The archived source set comprises 18 commonMain files and one Android/JVM source in `indispensable-asn1`, plus generated OIDs. The missing artifact was retrieved as `indispensable-oids-3.26.0-sources.jar` from Maven Central and unpacked at `/private/tmp/signum-A-asn1-audit/old-oids-jar`; its Kotlin files are `commonMain/OidExtensions.kt`, `KnownOidConstants.kt`, and `OidMap.kt`. `KnownOidConstants.kt` has hundreds of public extension properties; all are generated API and need individual name rows in any exhaustive inventory.
- PASS — all six pinned awesn1 source jars (core, kxs, io, kxs-io, crypto, oids) are present at `/private/tmp/signum-A-asn1-audit/new/<module>`. Their provenance SHA-1s are listed above. This audit uses those exact source jars, not the adjacent 0.11.0-SNAPSHOT checkout.
- Evidence limitation — a line-oriented declaration grep is not a complete Kotlin public API inventory because it also matches class members and local variables and misses multiline signatures. The earlier snapshot's statement that inventory is next remains true. Do not treat a file-level feature mapping as individual declaration completion. In particular, each overload and each generated `KnownOidConstants` property remains to be enumerated and mapped before G1.

### API / capability checks

- PASS — the 0.10.1 `core` source defines the TLV model, parser and builder DSL; `core/commonMain/at/asitplus/awesn1/Asn1Real.kt` defines `Asn1Real` with finite, signed zero, NaN and infinities; `Encoding.kt` contains the builder entry points. These match the old ASN.1 element, integer/real, and DSL capability families. Published candidate docs anchors include `https://a-sit-plus.github.io/awesn1/lowlevel/#parse-entry-points`, `https://a-sit-plus.github.io/awesn1/lowlevel/#asn1-builder-dsl-reference`, and `https://a-sit-plus.github.io/awesn1/core/#pem-armor`; downloaded published HTML was checked for these IDs.
- PASS — `kxs` provides kotlinx.serialization DER serializers and tags (`serialization/Annotations.kt`, `serialization/Asn1Serializer.kt`); `kxs-io` and `io` provide kotlinx-io streams; `crypto` provides serializable X.509 and crypto ASN.1 models; `oids` provides `KnownOids`/OID extensions. These are additional awesn1 capability families, not proof every old overload has an exact replacement.
- PASS — seam TLV API is present at `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/X509Representations.kt:67-98,156-224`; `TbsCertificateEncodingTest.kt:125-151` tests DER, TLV, and bounded Source round trips. `Signum.Der` is exposed/configured in `indispensable/src/commonMain/kotlin/at/asitplus/signum/Signum.kt:17-44`; it combines Signum serializers with one DER instance. Signum semantic values are encoded with `Signum.Der.encodeToByteArray` in `X509Representations.kt:90-98`. The KXS seam is feasible for Signum types that have serializers; confirm the selected model/annotation in Phase 2. No Gradle or device work was run.
- PASS (source-level feasibility) — `PublicKey.asn1.toRepresentation()` returns awesn1 `SubjectPublicKeyInfo` (`indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/X509Representations.kt:368-373`); `SubjectPublicKeyInfo` is `@Serializable` in awesn1 0.10.1 `crypto/commonMain/at/asitplus/awesn1/crypto/SubjectPublicKeyInfo.kt:26`, and awesn1 `Asn1TreeBuilder.add(Asn1Encodable<*>)` encodes values (`core/commonMain/at/asitplus/awesn1/encoding/Asn1Encoding.kt:67-75`). This supports the planned `+ publicKey.asn1.toRepresentation()` builder entry. Behavioural compilation/assertion remains Phase 2; no Gradle build in Phase 1.

### Stale-claim inventory (old published page, migration disposition)

The archived source is `/private/tmp/signum-A-asn1-audit/old-page.md` (3.26.0). The current page is a notice target, so the old implementation instructions and engine API descriptions are stale as page content; evidence is the named release section and tagged sources.

| Old page claim / section | Verdict and evidence | Planned disposition |
|---|---|---|
| Title, package/file map, supported-target and dependency claims (`:6-71`) | Stale product/module framing; target support is specific to discontinued artifacts. | Replace with awesn1 notice, coordinate/package mapping and dependency note. |
| Generic/high-level/low-level decode API and parser behavior (`:82-215`) | Historical API details; renamed parser surface requires declaration-by-declaration check against 0.10.1. | Remove tutorial; table links to published Low-Level docs. |
| Generic/high-level/low-level encode API (`:217-258`) | Historical API details, no longer the module users should import. | Remove; parity rows and Signum seam explain current route. |
| Explicit/implicit custom tagging examples (`:260-297`) | Awesn1 capability; plan §5.1.1 explicitly assigns custom-tagged ASN.1 examples to awesn1. | Remove examples and link to awesn1 Low-Level docs. |
| OID parsing/encoding and `ObjectIdentifier` (`:298-321`) | Old package/API names stale; awesn1 OID module is destination (individual API mappings pending exhaustive inventory). | Replace with mapping/table links. |
| `Asn1Integer` (`:322-328`) and `Asn1Real` (`:329-339`) | Old type names and guarantees need declaration-by-declaration status; 0.10.1 has corresponding integer/real types. | Remove tutorials; retain feature rows. |
| Builder DSL (`:340-430`) | Old namespace and DSL spelling stale; awesn1 builder is documented in Low-Level. | Remove tutorial and generated-tree walkthrough. |
| Pretty-printing (`:431-end`) | awesn1 0.10.1 retains `Asn1Element.prettyPrint(limit)` and bounded `toString(limit)` (`core/commonMain/at/asitplus/awesn1/Asn1Elements.kt:212-218`); the old output/API details are not guaranteed identical. | Map the capability as renamed/improved after declaration inventory; describe awesn1 docs only. |

### Removal requests (not applied; page owners own edits)

These requests follow plan §5.1. `F-front` owns `index.md` and `README.md`; `S-core` owns `indispensable.md`; the plan does not assign `examples.md` or `features.md` to a page owner, so orchestrator assignment is requested. Proposed replacement for standalone engine material: **“ASN.1 encoding and decoding are provided by [awesn1](https://a-sit-plus.github.io/awesn1/); see the [ASN.1 migration notice](indispensable-asn1.md) for Signum interoperability.”**

| Owner / location | Passage to remove or revise | Evidence / requested action |
|---|---|---|
| F-front, `docs/docs/index.md:208-243` | “ASN.1 Parsing and Encoding” demo reel and code samples. | Plan §5.1 explicitly names the index demo reel. Replace with awesn1 link sentence; keep only valid Signum seam if applicable. |
| F-front, `docs/docs/index.md:245-294` | “ASN.1 Builder DSL” demo reel and sample. | Plan §5.1 explicitly names this passage; same replacement. |
| F-front, `README.md:48-75,109-121,158,378-695` | Engine feature bullets, module-table pitch, historical rationale/comparison claims, demo reel and code. | Plan D-12 moves this material out of the minimal README. Rewrite pitch/module rows to current awesn1 dependency and remove obsolete comparisons. |
| S-core, `docs/docs/indispensable.md:180-216` | “ASN.1 Engine Addons”, old conversion and `indispensable-oids` claims. | Plan §5.1 names this section; replace legacy APIs with current Signum representation bridge and point users to notice. Preserve current DER configuration details if needed. |
| F-front, `docs/docs/examples.md:131-190` | Custom-tagged ASN.1 workflow and old engine construction instructions. | Plan §5.1.1 rejects this example because awesn1 covers it. Remove workflow; link awesn1 docs. |
| F-front, `docs/docs/features.md:86-110,134` | Old engine rows, support comparisons and “fully-featured ASN.1 Engine” comparison. | Replace with current capability/module comparison; old statements cannot remain current Signum feature facts. |
| S-ext, `docs/docs/extensibility.md:25,137-169,222,420-425` | ASN.1 representation helper passages. | These describe current `Signum.Der` / provider behavior rather than the retired engine. Retain and verify against current source; do not remove wholesale. |

### Plan/source contradiction and requests

- Plan §5.1.1 says `asn1-seam-builder` is an awesn1 builder embedding a Signum public key, while proposed evidence establishes Signum's public-key conversion only in `X509Representations.kt:368-373` and does not yet establish a `PublicKey` awesn1 serializer/wrapper. This is a catalogue feasibility gap, not proof of impossibility. Request orchestrator ruling if a concrete 0.10.1 public-key serializer cannot be identified; continue independent seams.
- Plan §5.1 requires every `indispensable-asn1` and generated `indispensable-oids` public declaration mapped individually, including every overload. The grouped feature headings in §5.3.2 do not define where supporting declarations go. No status is inferred from absence in the initial grep; no dropped claim has yet been established.
- `F-front` owns `examples.md` and `features.md` per the orchestrator assignment; their removal requests are recorded above. The parity audit is complete, but the dropped generic utility declarations block G1 pending disposition.


## Phase 1 parity result (2026-11-30)

### Inventory and method

Compared the checked-in PSI inventories against the extracted 3.26.0 tree and the six awesn1 0.10.1 source jars (SHA-1s and archive provenance above). `old-public-declarations.tsv` contains 630 rows and 629 unique declarations: 624 ASN.1 declarations, one OID helper declaration, and three unrelated generic utility declarations. The second `describeAll` row is a duplicate from comparing both the checkout source and the generated OIDs source JAR. The generated OID constants are not source declarations in the old checkout, so their comparison is separate. It compares 2,759 OID values by numeric OID. No old OID value is missing: 2,737 retain the same generated name and 22 have a changed generated name.

| Old declaration group (inventory count) | awesn1 0.10.1 destination and source evidence | Published docs anchor | Result |
|---|---|---|---|
| JCA BigInteger conversions (2) | `core/androidJvmMain/.../JcaExtensions.kt`; same function names and directions. | [Core](https://a-sit-plus.github.io/awesn1/core/) | same |
| ASN.1 element model, tags, structure traversal, octet/bit strings, display (163 + 11 bit-string declarations) | `core/commonMain/.../Asn1Elements.kt`, `Asn1BitString.kt`; equivalent hierarchy and traversal APIs, with old primitive-octet model folded into `Asn1OctetString`. `prettyPrint(limit)` is bounded. | [Low-Level](https://a-sit-plus.github.io/awesn1/lowlevel/) | renamed / remodelled |
| Encodable/decodable contracts, TLV/DER convenience operations and exceptions (20 + 15) | `core/commonMain/.../Asn1Encodable.kt`, `Asn1Exception.kt`; contracts and parse/encode helpers retained under awesn1 names. | [Low-Level: parse entry points](https://a-sit-plus.github.io/awesn1/lowlevel/#parse-entry-points) | renamed |
| Integer, real, string, time and bit-set models (34 + 20 + 60 + 13 + 26) | `core/commonMain/.../Asn1Integer.kt`, `Asn1Real.kt`, `Asn1String.kt`, `Asn1Time.kt`, `BitSet.kt`; corresponding models and conversion operations are present. | [Core](https://a-sit-plus.github.io/awesn1/core/) | same / renamed |
| BER tag constants (56) | `core/commonMain/.../BERTags.kt`; tag constants are retained. | [Low-Level](https://a-sit-plus.github.io/awesn1/lowlevel/) | same |
| Object identifiers and known OID helpers (21 + 13, plus generated set below) | `core/commonMain/.../ObjectIdentifier.kt`, `KnownOIDs.kt`; OID operations retained in `core` and `oids`. | [Addons: known OIDs](https://a-sit-plus.github.io/awesn1/addons/#working-with-known-oids) | renamed |
| PEM base API (7) | `core/commonMain/.../Pem.kt`; PEM block parsing/writing is retained; typed labels and serialization live in `kxs`/`crypto`. | [Core: PEM armor](https://a-sit-plus.github.io/awesn1/core/#pem-armor) | renamed / improved |
| Decoder/encoder primitives, numeric/string/time codecs (63 + 63 + 37) | `core/commonMain/.../encoding/{Asn1Decoding,Asn1Encoding,NumberEncoding}.kt`; low-level parser, encoder, and primitive codecs retained. The former mutable `ASN1_MAX_RECURSION_DEPTH` is not a parser setting: raw parsing is iterative and stack-safe; `kxs` exposes a typed-serialization nesting limit on `Der`. | [Low-Level: parse entry points](https://a-sit-plus.github.io/awesn1/lowlevel/#parse-entry-points), [Serialization: format options](https://a-sit-plus.github.io/awesn1/kxs/#format-options) | renamed / improved; configuration shape changed |
| Builder entry point (1) | `core/commonMain/.../Encoding.kt`; builder DSL retained. Signum interoperability input is `publicKey.asn1.toTlv()` (`Asn1Element` overload), as scoped in the Phase 2 seam. | [Low-Level: builder DSL](https://a-sit-plus.github.io/awesn1/lowlevel/#asn1-builder-dsl-reference) | renamed |
| OID convenience extension (1) | `oids/commonMain/OidExtensions.kt`; `describeAll` retained. | [Addons: known OIDs](https://a-sit-plus.github.io/awesn1/addons/#working-with-known-oids) | same |
| Generated OID extensions (2,759 values) | Old generated source JAR: `KnownOidConstants.kt`; new `oids/commonMain/.../KnownOidConstants.kt`. Every numeric OID value exists in 0.10.1; 22 names changed, detailed below. | [Addons: known OIDs](https://a-sit-plus.github.io/awesn1/addons/#working-with-known-oids) | 2,737 same; 22 renamed; 0 dropped |
| Generic `Enumerable` / `Enumeration<T>` utility (3) | Old `indispensable-asn1/src/commonMain/.../Enumerable.kt`; no equivalent declaration in any awesn1 0.10.1 source inventory. This is not an ASN.1 encoding feature, but it is public API removed by swapping the artifact. | No awesn1 anchor: no equivalent | **dropped; blocks G1** |

The declaration counts above partition all 629 unique old declarations; the PSI inventory has one duplicated `describeAll` row as noted above. The count aggregation is by source file; every overload remains present in the declaration inventory, and the three generic utility entries are the only old declaration names with no same-name awesn1 entry that are not explained by remodeled model/API names. Generated OID values are exhaustively compared separately by OID, avoiding name-only matching.

#### Generated OID renames (same numeric value)

| Old name | New name | OID |
|---|---|---|
| `Camerfirma_EV_policy` | `Camerfirma_EV_policy_1_3_6_1_4_1_17326_10_14_2_1_2` | `1.3.6.1.4.1.17326.10.14.2.1.2` |
| `Camerfirma_EV_policy_1_3_6_1_4_1_17326_10_8_12_1_2` | `Camerfirma_EV_policy` | `1.3.6.1.4.1.17326.10.8.12.1.2` |
| `DigiCert_EV_policy` | `digiCertEVCert` | `2.16.840.1.114412.2.1` |
| `curve25519` | `gnuX25519` | `1.3.6.1.4.1.11591.15.1` |
| `curve25519ph` | `gnuEd25519ph` | `1.3.6.1.4.1.11591.15.3` |
| `curve448` | `gnuX448` | `1.3.6.1.4.1.11591.15.2` |
| `curve448ph` | `gnuEd448ph` | `1.3.6.1.4.1.11591.15.4` |
| `curveEd25519` | `ed25519` | `1.3.101.112` |
| `curveEd25519ph` | `ed25519ph` | `1.3.101.114` |
| `curveEd448` | `ed448` | `1.3.101.113` |
| `curveEd448ph` | `ed448ph` | `1.3.101.115` |
| `curveX25519` | `x25519` | `1.3.101.110` |
| `curveX448` | `x448` | `1.3.101.111` |
| `digiCertEVCert` | `digiCertEVAltCert` | `2.16.840.1.114412.2.2` |
| `dvCertificatePolicy` | `etsiDVCertificatePolicy` | `0.4.0.2042.1.6` |
| `evCertificatePolicy` | `etsiEVCertificatePolicy` | `0.4.0.2042.1.4` |
| `evCertificatePolicyPlus` | `etsiEVCertificatePolicyPlus` | `0.4.0.2042.1.5` |
| `lightweightCertificatePolicy` | `etsiLightweightCertificatePolicy` | `0.4.0.2042.1.3` |
| `normalisedCertificatePolicy` | `etsiNormalisedCertificatePolicy` | `0.4.0.2042.1.1` |
| `normalisedCertificatePolicyPlus` | `etsiNormalisedCertificatePolicyPlus` | `0.4.0.2042.1.2` |
| `ovCertificatePolicy` | `etsiOVCertificatePolicy` | `0.4.0.2042.1.7` |
| `sslEvident` | `sslEvident___Also_assigned_as_BuyPass_EV_policy` | `2.16.578.1.26.1.3.3` |

### G1 status and requests

- **G1 blocked:** the old artifact exported `Enumerable`, `Enumeration<T>` and `Enumeration.entries`, and awesn1 has no counterpart. These are three public declarations and a generic utility capability, though not an ASN.1 engine feature. Request a ruling whether the notice should identify this artifact-level API loss or whether the migration scope treats it as unrelated to the ASN.1 parity claim. Do not describe the artifact swap as complete API parity until resolved.
- `asn1-seam-builder` is source-level feasible with `+ publicKey.asn1.toTlv()`. The `Asn1Element` overload is valid; `SubjectPublicKeyInfo` is not `Asn1Encodable`. Keep the seam compile/assertion in Phase 2.
- `F-front` owns `examples.md` and `features.md` per the orchestrator assignment. Their requested removals remain in the earlier table; no changes to either page were made.

## Completion state

- [x] Compare 629 unique old PSI declarations (630 rows including one duplicate) by source group; identify the three definite dropped generic utility declarations.
- [x] Compare all 2,759 generated OID values by OID: 2,737 same name/value, 22 renamed, no missing values.
- [x] Verify builder seam expression for Phase 2.
- [x] Record stale-claim inventory, page removal requests, source evidence and published docs anchors.
- [ ] G1 review / disposition of the dropped utility API; Phase 2 remains unstarted.
- [ ] Phase 3 remains unstarted; no page/examples changed, no Gradle/device build, no push.

## Phase 2 (2026-11-30): seam examples

### Status
Phase 2 done: `asn1-seam-tlv`, `asn1-seam-builder`, `asn1-seam-kxs` green on JVM, iOS simulator and pixelAVD. Phase 3 not started. G1 `Enumerable` flag unchanged (orchestrator ruled G1 met).

### Files touched
- `indispensable/src/commonTest/kotlin/at/asitplus/signum/examples/core/Asn1InteropExamples.kt` (new; package `at.asitplus.signum.examples.core` per brief §2/§4, in directory `examples/core`; the dispatch message said `...examples.asn1`, the brief wins).

### Commands run (all with `--console=plain -Pkotlin.compiler.execution.strategy=in-process --max-workers=4 -Dorg.gradle.jvmargs=-Xmx6g`, ANDROID_HOME set)
- PASS `./gradlew :indispensable:docsExamplesJvmTest`: Asn1InteropExamples 3 tests, InfraProbeExample 1.
- PASS `./gradlew :indispensable:docsExamplesIosSimulatorArm64Test` (device lock): `TEST-iosSimulatorArm64Test.Asn1InteropExamples.xml` tests=3 failures=0.
- PASS `./gradlew :indispensable:docsExamplesPixelAVDAndroidDeviceTest` (device lock): suite `at.asitplus.signum.examples.core.Asn1InteropExamples` tests=3 failures=0 in `TEST-pixelAVD-_indispensable-.xml`.
- PASS `./gradlew :indispensable:jvmTest` (separate): BUILD SUCCESSFUL, 4127 PASSED lines, no FAILED.

### Region inventory
| id | file | source set | asserted outcome | page |
|---|---|---|---|---|
| asn1-seam-tlv | Asn1InteropExamples.kt | commonTest | DER bytes equal `publicKey.asn1.toDer()`; `Asn1Element.parse(der) == tlv`; `PublicKey.fromAsn1(parsed)` and `fromAsn1(der)` equal the key | indispensable-asn1.md (Phase 3) |
| asn1-seam-builder | same | commonTest | built sequence has 3 children; child 3 equals the key's TLV and decodes to the key; DER re-parse equals the sequence | same |
| asn1-seam-kxs | same | commonTest | decode equals model; `PublicKey.fromAsn1(decoded.key)` equals the key; re-encoding is byte-identical; `Signum.Der.configuration.maxInputLength > der.size`; a `DER { maxInputLength = 1 }` decode throws | same |

Annotation markers: tlv 1-4, builder 1, kxs 1-5 (page must supply matching numbered lists).

### API facts
- `PublicKey.asn1.toTlv()/toDer()`, `PublicKey.fromAsn1(Asn1Element|ByteArray|SubjectPublicKeyInfo)`: `X509Representations.kt:67-98,156-224,368-373`.
- Builder `Asn1.Sequence { +Asn1.Int(..); +Asn1.Utf8String(..); +element }`: awesn1 0.10.1 `Asn1Encoding.kt` (`add(Asn1Element)`).
- Semantic Signum types (PublicKey etc.) have no `@Serializable` serializer registered in `Signum.Der` (`DER {}.encodeToByteArray(digest)` throws, see `AlgorithmPublicKeyEncodingTest`; `extensibility.md` "Semantic classes require no contextual ASN.1 registration"). The kxs seam therefore embeds the awesn1 wire model `SubjectPublicKeyInfo` (obtained via `publicKey.asn1.toRepresentation()`) in the `@Serializable` model, encodes it through `Signum.Der`, and converts back with `PublicKey.fromAsn1`. The page must say this explicitly, not claim Signum semantic types serialize directly.

### Defects found
None.

### Requests
None new. The local `@Serializable data class` inside the test lambda works on JVM, iOS and Android.

### Open questions
None.

## Phase 3 (2026-12-01): serialization seam rework and notice page

### Status
Done. Seam reworked to source representations; `indispensable-asn1.md` rewritten; strict build and checker clean.

### Files touched
- `indispensable/src/commonTest/.../examples/core/Asn1InteropExamples.kt` (reworked; same package/file)
- `docs/docs/indispensable-asn1.md` (rewritten; both dead dokka links gone)

### Commands run
- PASS `:indispensable:docsExamplesJvmTest` (3 tests), `docsExamplesIosSimulatorArm64Test` (tests=3 failures=0), `docsExamplesPixelAVDAndroidDeviceTest` (tests=3 failures=0), device lock held.
- PASS `mkdocs build --strict`; checker: no violations for `indispensable-asn1.md` / `Asn1Interop`.

### Region inventory (replaces Phase 2 table)
| id | asserted outcome | page |
|---|---|---|
| asn1-seam-pem | `PublicKey`: toPem starts with BEGIN PUBLIC KEY; toTlv bytes equal toDer; `Signum.Der.encodeToByteArray(wire)` equals DER; fromAsn1 of PEM, DER, TLV, wire all equal key | indispensable-asn1.md#pem-capable-types |
| asn1-seam-nopem | `EcdsaAlgorithm.withSHA256` (`SignatureAlgorithm`): DER/TLV/wire round trips; `asn1` is not `Asn1Encoders.WithPEM` | #types-without-pem |
| asn1-seam-builder (kept) | unchanged | #embedding-signum-objects-in-awesn1-structures |
Removed: `asn1-seam-tlv` (duplicated by asn1-seam-pem), `asn1-seam-kxs` (user decision: kxs only mentioned as property of the wire model; asserted outside regions).

### Wording changes beyond polish
Old page content replaced wholesale per §5.3.2 (notice page). One wink: "than this page ever had". Nav label rename to "ASN.1 (awesn1)" still requested (mkdocs.yml line 110, orchestrator-owned).

### Requests
- Orchestrator: rename nav entry to "ASN.1 (awesn1)".
- S-core (`indispensable.md:180-216`): remove *ASN.1 Engine Addons*; replace with link to `indispensable-asn1.md`; fix links to `indispensable-asn1.md` if any anchors referenced.
- F-front (`examples.md:131-190`, `features.md:86-110,134`, index demo reels, README): as listed in Phase 1.
- Anchor to the semantic-type section of `indispensable.md` not linked (not yet present); page links `indispensable.md` unanchored.

### Open questions
- `Enumerable`/`Enumeration<T>` status shown as `moved to Signum (reworked)`; the new `at.asitplus.signum.Enumeration` has a different shape. Confirm wording.

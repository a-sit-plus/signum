# A-asn1 — awesn1 notice page

## Status

Phase 1 source preparation complete. Paused for the requested worker handoff before the declaration inventory and parity comparison. G1 evidence is incomplete.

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
| Owner assignment requested, `docs/docs/examples.md:131-190` | Custom-tagged ASN.1 workflow and old engine construction instructions. | Plan §5.1.1 rejects this example because awesn1 covers it. Remove workflow; link awesn1 docs. |
| Owner assignment requested, `docs/docs/features.md:86-110,134` | Old engine rows, support comparisons and “fully-featured ASN.1 Engine” comparison. | Replace with current capability/module comparison; old statements cannot remain current Signum feature facts. |
| S-ext, `docs/docs/extensibility.md:25,137-169,222,420-425` | ASN.1 representation helper passages. | These describe current `Signum.Der` / provider behavior rather than the retired engine. Retain and verify against current source; do not remove wholesale. |

### Plan/source contradiction and requests

- Plan §5.1.1 says `asn1-seam-builder` is an awesn1 builder embedding a Signum public key, while proposed evidence establishes Signum's public-key conversion only in `X509Representations.kt:368-373` and does not yet establish a `PublicKey` awesn1 serializer/wrapper. This is a catalogue feasibility gap, not proof of impossibility. Request orchestrator ruling if a concrete 0.10.1 public-key serializer cannot be identified; continue independent seams.
- Plan §5.1 requires every `indispensable-asn1` and generated `indispensable-oids` public declaration mapped individually, including every overload. The grouped feature headings in §5.3.2 do not define where supporting declarations go. No status is inferred from absence in the initial grep; no dropped claim has yet been established.
- The brief says other-page removals are “listed in the log”; plan §5.1 names index, `indispensable.md`, README and any `indispensable-asn1` mentions but §4.1 does not assign `examples.md` or `features.md`. Request owner assignment for those two pages.
- G1 is not requested at this checkpoint: declaration-level parity remains incomplete.

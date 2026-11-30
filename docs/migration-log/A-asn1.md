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

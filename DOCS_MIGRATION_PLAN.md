# Signum Documentation Migration Plan

Status: **final, handover-ready (2026-11-30)** · Working branch: `docs/overhaul` · Library base: `fix/providerizedEnum-review` @ `8ab652651`

How to run this plan: [`DOCS_ORCHESTRATOR_BRIEF.md`](DOCS_ORCHESTRATOR_BRIEF.md) (orchestrator) and
`docs/migration-log/briefs/<agent-id>.md` (one self-contained brief per worker agent).

This plan brings the manual (`docs/docs/**`), `README.md`, KDoc, the feature matrix, the showcase app and the
CHANGELOG up to date with the current source. Every Kotlin code sample shown in the manual comes from test
sources that compile and run, with the expected outcome asserted.

**Scope (user, 2026-11-30; corrects an earlier misunderstanding recorded in orchestrator snapshot 023).** Upgrade
instructions stay in scope as settled: the awesn1 page tells readers to swap coordinates and update imports (§5.3.2),
and module pages keep their *Migration* sections accurate. The CHANGELOG keeps the maintainer's wording, including
its migration hints. Only factual errors are corrected and missing entries added.

**Ignore every other plan file in this repository.** That includes `docs/OVERHAUL_PLAN.md`, `mergeplan.md`,
`PROVIDER_ENTRIES_PLAN.md`, `COSEF_IMPLEMENTATION_PLAN.md`, `EXTERNAL_CURVE_TEST_PLAN.md`, `docs/provider-opening/**`
and `review/**`. They are not inputs, constraints or sources of truth. Agents must not read them for guidance, and
must not edit or delete them. `docs/legacy-examples/` (left over from an abandoned attempt) is out of scope, so
leave it alone.

---

## 1. Locked decisions

| ID   | Decision |
|------|----------|
| D-1  | The **source code on this branch is the only source of truth**. Main sources are authoritative for API. Test sources are authoritative for behaviour. Existing docs are authoritative only for *wording and tone*. |
| D-2  | **No verbatim code in the manual.** The only exceptions are inline identifiers in prose (`` `CryptoPublicKey` ``, `` `Signer.sign()` ``) and Maven coordinates written as inline code in prose or tables. Every fenced block contains only `--8<--` includes. This also covers Gradle, Swift, plist and manifest snippets: drop them, write the content as prose or a table, or include them from a real file that CI builds (e.g. the showcase app's `Info.plist`/`AndroidManifest.xml`). The only fence outside the manual is the README's generated `readme-slice` (D-12). |
| D-3  | Assertions live **outside** the included regions, in the same test, right after the region's end marker. |
| D-4  | Examples live in the **test sources of the owning module**. Each module has its own package, `at.asitplus.signum.examples.<module>`. Common code goes in `commonTest`. JCA-specific code goes in `jvmTest`, iOS-specific code in `iosTest`, and Android-specific code in `androidDeviceTest`. Cross-module examples go in the module that already has every needed test dependency (e.g. pkix and josef tests already depend on `:supreme`). Adding a *test-only* project dependency is allowed when it's needed and must be logged. Example agents never edit `*Main` sources. |
| D-5  | The docs build **runs** all examples on three targets: **JVM**, **iOS simulator** and **Android device**. The Android device target is the Gradle managed device `pixelAVD` (Pixel 9 Pro, API 35, `aosp-atd`, defined in `buildlogic/…/SignumConventionsPlugin.kt`) via `pixelAVDAndroidDeviceTest`. `commonTest` is part of the device-test source-set tree, so common examples run on Android as well. **An example is done only once it's green on all three.** The docs build does **not** run the full test suites. Locally, `./gradlew mkDocsBuild` on a Mac runs everything. For CI, see §3.5. | **Per-module targets (added for E14):** a module may declare a different set via `docsExampleTargets(...)` (§3.3 note), so "all targets" always means *every target the module declares*.
| D-6  | `indispensable-asn1.md` stays at its URL as a **notice page**: *ASN.1 is now handled by Awesome Syntax Notation 1 (awesn1)*, linking to <https://a-sit-plus.github.io/awesn1/>. It has a feature-parity table and a few compiled snippets *only where awesn1 meets Signum*. It doesn't replicate awesn1's own examples. It links to them instead. |
| D-7  | **No examples that Warden Supreme or awesn1 already cover.** The existing "Issuing Binding Certificates" attestation example is **deleted**. End-to-end attestation is Warden Supreme's job, and the docs link there. A CSR → certificate issuance example *without* attestation may stay as a pkix example if the sweep supports it. |
| D-8  | Every module page gets the **extensibility admonition** right after its overview and *Using it in your Projects* (coordinates) section. The exact text is fixed in §5.3. |
| D-9  | **Semantic data classes vs. representations** is explained once, precisely, in `indispensable.md`. `index.md` summarises it, and every module page lists its own semantic types and their representations. All of these cross-reference `extensibility.md#representations-and-encoding`. |
| D-10 | **Wording:** keep the existing wording. Allowed light polish: shorter overly long sentences, consistent British English in **Oxford spelling** (`-ize`/`-ization` kept, but `behaviour`, `colour`, `licence` (noun), `centre`; decided 2026-11-30, Q-6) **in prose only**. Identifiers, library names and API terms (`kotlinx.serialization`, `Serializer`, `initialize()`) are never respelled. Anything beyond that goes in the agent's *Wording changes beyond polish* log section for the user to review (§7). The tongue-in-cheek tone is kept but only sprinkled: no more than about one wink per page section, never in reference tables. |
| D-11 | Release naming: coordinates in the manual use **Indispensable 4.0.0 / Supreme 1.0.0**. The CHANGELOG heading stays `## NEXT`. Don't change project versions in Gradle. |
| D-12 | **README.md is very minimal**, modelled on `../awesn1/README.md`: logo/badges, a one-paragraph pitch, *Why Signum* (3–5 bullets), a module table (one line per module), *Get started* (coordinates), **one tiny vertical slice**, *What Next* (links into the GitHub Pages manual: overview, each module, examples, extensibility, feature matrix, API docs) and *Contributing*/licence footer. The slice is about 10–15 lines: generate a key and signer, sign, then verify (common code, no platform specifics). GitHub can't resolve includes, so the README fence is **generated**: the `syncReadmeSnippets` task copies region `readme-slice` from the examples sources into the README between `<!-- readme-slice:start -->`/`<!-- readme-slice:end -->` markers. `checkDocsSnippets` fails if the README fence and the region differ. Everything else (rationale, demo reel, ASN.1 material, platform notes) moves to, or already lives in, the manual. |
| D-13 | **Warden → Warden Supreme** everywhere (<https://a-sit-plus.github.io/warden-supreme/>). Old WARDEN repo links go. |
| D-14 | Showcase app: a composite build with `includeBuild("..")`, consuming the local Signum through dependency substitution. A new macOS CI workflow builds the Android debug APK and the iOS app for the simulator. |
| D-15 | KDoc is in scope (Phase 5). The same rules apply: it must match current behaviour, every `[link]` must resolve, there are no references to removed API, and it uses British English in prose. |
| D-16 | Nothing is pushed or published. Subagents commit only on their own worktree branches. The orchestrator merges into `docs/overhaul`, which is based on `fix/providerizedEnum-review` (`8ab652651` at handover). Existing untracked files in the main checkout are never touched. |
| D-17 | **Examples show creation, not validation, and no hand-assembled protocols** (user, 2026-11-30). Certificate chains are only *created* in examples. `indispensable-pkix.md` describes the `CertificateValidator`/`CertificateChainValidator` interfaces as extension points, illustrated by one tiny, runnable custom `CertificateValidator` in the general docs (user, 2026-11-30). That is an interface demo, not a chain-validation example. No example may compose primitives into a protocol a user could copy instead of a vetted construction: no ECDH+KDF+AEAD, no envelope encryption or key wrapping (CMS), no hand-written KDF chains for JOSE. The settled catalogue is in §5.1. |
| D-18 | **Document exactly what a custom provider can and cannot extend in this release** (user, 2026-11-30). The verified matrix in §2.1 is the factual base, and docs must not claim more or less than it. Full providerization of the "not extensible" rows is planned, but **not** part of the release these docs target. Docs say so plainly, without promising a version. Where it appears: the matrix as a table in `extensibility.md` (a *What can be extended* section, plus *Current limitations* for the "no" rows; the existing *Encryption and key agreement* section must be reworded, not just annotated); one limitation line in the extensibility admonition of affected module pages (§5.3); an extensibility row/column in `features.md`; E11 stays within X.509/ASN.1. |

---

## 2. Current state (survey facts, 2026-11-30)

> Survey taken **before** Phase 0. Phase 0 has since changed `docs/mkdocs.yml`, the root build, `buildlogic/` and
> the workflows (see `docs/migration-log/00-infra.md`). The checker counts 85 verbatim fences in the manual and 21 in the
> README (the "79" below is the earlier manual estimate for Kotlin fences only). The base has since moved to
> `fix/providerizedEnum-review`.

* Manual pages: `index`, `indispensable`, `indispensable-asn1`, `indispensable-josef`, `indispensable-cosef` (28
  lines, practically empty), `supreme`, `examples`, `extensibility`, `features`, `app`, plus `CHANGELOG.md`, which is
  generated by `copyChangelog`. **There's no `indispensable-pkix` page.** About 79 handwritten ```` ```kotlin ````
  fences across the pages. `README.md` has 19 more.
* `docs/mkdocs.yml` has `pymdownx.snippets` **without** `base_path`/`check_paths`/`dedent_subsections`. It has no
  `content.code.annotate` and no `pymdownx.tabbed`.
* The root `build.gradle.kts` has `mkDocsPrepare` → (`dokkaGenerate`, `copyChangelog`, `copyAppLegend`) and
  `mkDocsBuild` (`mkdocs build --clean --strict`). Nothing compiles or runs examples.
* The docs workflows (`publish-pages-only.yml`, `publish-dry-run.yml`) already run on `macos-latest` with
  mkdocs-material 9.5.40. There's no docs check on PRs.
* Tests use **TestBalloon 1.2.0** (`testSuite`/`matrixSuite`, a `TestSession` per module) plus Kotest assertions.
* Modules with tests: `indispensable`, `indispensable-pkix`, `indispensable-josef`, `indispensable-cosef`,
  `supreme`, `extensibility-test` (unpublished, included only for non-publish builds). `josef-supreme/`,
  `cosef-supreme/` and `indispensable-oids/` are leftover folders that aren't in `settings.gradle.kts`. Ignore them.
* Test dependencies: pkix and josef tests already depend on `:supreme`. cosef tests don't.
* The cursory signature scheme is in `extensibility-test/src/commonTest/kotlin/at/asitplus/signum/supreme/sign/ExtensibilityTest.kt`.
* The showcase app (`demoapp/`) already has `includeBuild("..")`, but pins `supreme = "0.10.2"`. Its
  `pluginManagement` has stale repos (`s01.oss.sonatype.org`). It almost certainly doesn't compile against the
  current API.
* **The branch history differs from main.** The merge base is `2d0546d72` (release 3.24.0). `main` has 8 commits
  that aren't on this branch, including the **3.25.0** (`JsonWebToken.challenge`) and **3.26.0** (StrongBox
  `PREFERRED` fix, AndroidKeyStore security-level check, dependency bumps) releases. The branch CHANGELOG has no
  3.25.0/3.26.0 sections. Some main changes appear to have been carried over by hand
  (`AndroidKeyStorePreferenceTests.kt` exists here). X-log (§5.7) must establish the port status of each one.
* Sibling reference implementations of the snippet approach:
  `../awesn1/docs/mkdocs.yml` (multiple `base_path` source roots, `check_paths`, `dedent_subsections`;
  `core/build.gradle.kts` → `jvmDocsSamplesTest`) and `../warden-supreme/build.gradle.kts` (`mkDocsPrepare` depends
  on filtered `jvmTest` with `setTestNameIncludePatterns(listOf("examples.*"))`).

---


### 2.1 Extensibility matrix (verified 2026-11-30 on `docs/overhaul`; re-verified on `fix/providerizedEnum-review`: `b614594f6` review fixes + `70c32af0e` `InvalidSignature` move;
`8ab652651` (iOS SecKey rollback) changes no semantics and no cited evidence)

"Extensible" means that Signum's own entry points dispatch to registered providers (`ServiceLoader.register`,
later registrations first). Evidence: the `ServiceLoader.load<…>` / `providerEntries<…>` call sites listed.

| Area | Extensible by a custom provider? | Hooks (interfaces) | Dispatch evidence |
|------|----------------------------------|--------------------|-------------------|
| Digests | **yes**: identifiers, ASN.1 mapping, operation | `Asn1DigestAlgorithmProvider`, `DigestOperationProvider` | `indispensable/.../digest/Digest.kt`, `Encodable.kt` |
| MACs | **yes**: identifiers, ASN.1 mapping, operation | `Asn1MACAlgorithmProvider`, `MessageAuthenticationCodeOperationProvider` | `indispensable/.../mac/MessageAuthenticationCode.kt` |
| KDFs | **yes**: operation | `KDFOperationProvider` (Supreme registers `SupremeKDFProvider`) | `indispensable/.../kdf/KDF.kt:29` |
| Signature algorithms and formats | **yes** | `Asn1SignatureAlgorithmProvider` (also feeds `SignatureAlgorithm.entries`), `SignatureFormatProvider`, `SignatureVerifierProvider` | `sign/SignatureAlgorithm.kt:39`, `Signature.kt`, `sign/SignatureVerifier.kt` |
| Keys (formats, derivation, in-memory signers) | **yes** | `Asn1PublicKeyFormatProvider`, `Asn1PrivateKeyFormatProvider`, `EcdsaPublicKeyDerivationProvider`, `InMemoryKeysProvider` | `PublicKey.kt`, `sign/PrivateKeyFormats.kt`, `sign/Signer.kt`, `Encodable.kt` |
| Elliptic curves | **yes** (`ECCurve.entries` from providers) | `ECCurveProvider` | `ECCurve.kt:45` |
| Platform key stores | **yes** | `AndroidKeyStoreOperationsProvider`, `IosKeychainOperationsProvider`, `JavaKeyStoreOperationsProvider` | `supreme/.../os/*Provider.kt` |
| Platform type mappings | **yes** | `JcaMappingProvider` (JVM/Android), `IosMappingProvider` (iOS) | `JcaExtensions.kt`, `IosNativeExtensions.kt` |
| PKIX types | **yes** | `CertificateExtensionProvider`, `AttributeTypeAndValueProvider`, `AttributeTypeAndValueAsn1Provider`, `GeneralNameFormatProvider`, `OtherNameAsn1Provider`, `PolicyQualifierAsn1Provider`, `CsrAttributeAsn1Provider` | `pki/RelativeDistinguishedName.kt`, `pki/GeneralName.kt`, `pki/OtherNameAsn1.kt`, `Encodable.kt` |
| Certificate validation | **interfaces only**: the user implements them, no built-in implementation on this branch | `CertificateValidator`, `CertificateChainValidator`, `ChainConstructor`, `TrustStore` | `indispensable-pkix/.../pki/validate/`, `pki/TrustStore.kt` |
| Symmetric encryption | **no**: external `SymmetricEncryptionAlgorithm`/`SymmetricKey` types are possible, but must bring their own operations; Supreme's `encrypt`/`decrypt` throw `UnsupportedCryptoException` | — | `supreme/.../symmetric/Encryptor.kt:114` |
| Asymmetric encryption | **no**: same pattern | — | `supreme/.../asymmetric/Encryptor.kt:65`, `Decryptor.kt:74` |
| Key agreement: ECDH | **yes** (since review commit `b614594f6`): an `InMemoryKeysProvider` whose signer implements `UsableECDHPrivateValue` is selected both for ephemeral ECDH (`KeyAgreementPrivateValue.ECDH.Ephemeral`, configured through Supreme's `ec { }` option) and for agreement with an `EcdsaPrivateKey` (`createSignerForKey`) | `InMemoryKeysProvider` + `UsableECDHPrivateValue` | `supreme/.../agree/KeyAgreementExtensions.kt` (`Ephemeral`), `indispensable/.../agree/KeyAgreementPrivateValue.kt:37-42` |
| Key agreement: other schemes | **no**: `KeyAgreementPrivateValue.keyAgreement` throws `UnsupportedCryptoException` for anything that isn't ECDH | — | `indispensable/.../agree/KeyAgreementPrivateValue.kt:47` |
| HPKE | **no**: fixed suites; X25519/X448 KEMs throw `UnsupportedCryptoException` | — | `supreme/.../asymmetric/HPKE.kt:228-229` |
| JOSE (`indispensable-josef`) | **no**: `JwsAlgorithm`/`JweAlgorithm` are sealed, `entries` are static closed sets, external curves are rejected by JWK mapping | — | `JwsAlgorithm.kt` ("static (closed) set"), `ExternalCurveInitializationTest.kt` |
| COSE (`indispensable-cosef`) | **no**: `CoseAlgorithm` is a sealed interface, external curves are rejected by COSE mapping | — | `CoseAlgorithm.kt`, `ExternalCurveInitializationTest.kt` |

Agents re-verify any row they write about (rows can drift if the branch moves) and record evidence in their log.

## 3. Snippet infrastructure spec (Phase 0, orchestrator-owned)

### 3.1 Layout and naming

* Package: `at.asitplus.signum.examples.<module>`, where `<module>` is one of `core`, `pkix`, `josef`, `cosef`,
  `supreme` or `ext`. Platform files use the same package in their platform source set.
* File names: `<Topic>Examples.kt` for general-documentation snippets (e.g. `SignerExamples.kt`,
  `JcaConversionExamples.kt`). `<UseCase>Example.kt` for the real-world examples on `examples.md` (e.g.
  `CertificateChainExample.kt`). File names are unique across the whole repo.
* Suites: one top-level TestBalloon suite per file, named `<FileName>` (e.g. `val CertificateChainExample by
  testSuite { … }`). The suite name prefix is used for filtering (§3.3).
* Region IDs: `<module>-<topic>-<detail>` in kebab case, globally unique (e.g. `pkix-chain-issue-intermediate`,
  `supreme-signer-ios-biometric`, `ext-cursory-register`).
* Markers: `// --8<-- [start:id]` / `// --8<-- [end:id]`. Regions may nest only when both are referenced.

### 3.2 Region contents

* Regions contain only code a user would actually write. They never contain test scaffolding, assertions,
  `println`, `!!` used as a shortcut, `TODO`, `@Suppress`, or placeholder ellipses.
* **Annotations** use Material code annotations. The marker is a `/* (n)! */` comment inside the region, and the
  numbered list goes directly after the fence on the page. Annotation text lives on the page, not in the code.
  The marker count in a region must equal the list length (the checker enforces this).
* Required opt-ins (`@OptIn(ExperimentalPkiApi::class)` etc.) are visible in the region or stated in the prose.
* Deterministic: fixed clocks/instants, fixed test vectors, temporary keystores, and platform keys deleted in a
  `finally` or teardown. No network. No dependence on the host trust store.
* Every region is used by at least one page, and every behavioural region is executed by a test with an
  assertion after `[end:…]`. Declaration-only regions (e.g. a custom provider class) are executed indirectly by a
  test that uses the declaration.

### 3.3 Gradle wiring

> **As implemented in Phase 0 (supersedes the bullets below where they differ; details in
> `docs/migration-log/00-infra.md`):** the wiring lives in `buildlogic/src/main/kotlin/at/asitplus/gradle/DocsExamples.kt`
> and is applied by the existing Signum conventions to every module, so there is no separate plugin id. Requesting
> any `docsExamples*`/`mkDocs*` task (or `-Psignum.docs.examplesOnly=true`) puts the build into **docs mode**. In
> docs mode, every test task is filtered to `at.asitplus.signum.examples.*`, and the pixelAVD instrumentation gets
> `TESTBALLOON_INCLUDE_PATTERNS` set to the same pattern. The per-module `docsExamplesJvmTest` /
> `docsExamplesIosSimulatorArm64Test` / `docsExamplesPixelAVDAndroidDeviceTest` tasks are aliases of the real test
> tasks. Docs mode refuses to be combined with plain test tasks in the same invocation. `mkDocsBuild` honours a
> `MKDOCS` env var. TestBalloon patterns need a trailing `*` (the element path includes test names).
>
> **mkdocs-material installation (local):** the virtualenv at `~/pyenv/mkdocs-material` (mkdocs 1.6.1,
> mkdocs-material 9.7.0; CI pins 9.5.40). Run `./gradlew --stop`, then
> `source ~/pyenv/mkdocs-material/bin/activate`, then Gradle, or export
> `MKDOCS=~/pyenv/mkdocs-material/bin/mkdocs`. Don't install another copy.
>
> **Per-module docs targets (added 2026-11-30 for E14):** each examples module runs its examples on a set of
> `DocsTarget`s: `JVM`, `IOS_SIMULATOR`, `ANDROID_DEVICE` (pixelAVD), `JS_NODE`. The default is the first three
> (D-5). A module declares another set with `signumConventions { docsExampleTargets(DocsTarget.JS_NODE, …) }`. The
> alias for JS is `docsExamplesJsNodeTest` → `jsNodeTest`. The aggregate needs every target a module declares; a
> single alias needs only its own. JS filtering is proven like the other targets (00-infra.md, "JS target"). Adding
> JS to *all* data modules is not done by default: e.g. pkix's common tests depend on Supreme, which has no JS target.

Implement this as a convention in the local composite build `buildlogic/` (plugin id
`at.asitplus.signum.docs-examples`), applied to every module that contains examples. Don't copy-paste the logic
across module scripts.

* `docsExamplesJvmTest`: a `Test` task reusing `jvmTest`'s `testClassesDirs`/`classpath`, filtered to the
  examples suites.
* `docsExamplesIosSimulatorArm64Test`: the simulator test, filtered to the examples suites. Register it only
  when Apple targets are enabled (`disableAppleTargets`). The docs build **fails** if Apple targets are disabled.
* `docsExamplesPixelAVDAndroidDeviceTest`: the managed-device run (`pixelAVDAndroidDeviceTest`) filtered to the
  examples suites. TestBalloon on Android takes its filter through instrumentation runner arguments; the spike
  confirms the exact mechanism. It is registered for every module that has examples, because common examples run
  on the device too.
* Root task `docsExamples` aggregates all three across modules. `mkDocsPrepare` depends on `docsExamples`,
  `syncReadmeSnippets` and `checkDocsSnippets`.
* CI-only switch `-Psignum.docs.androidDeviceExamplesVerified=true` lets the macOS job skip the device run *only*
  when the Linux device job (§3.5) has already passed for the same commit. It's never used locally, and the
  property name says what it asserts.
* **Spike first (blocking):** check how TestBalloon 1.2.0 filtering works per target: Gradle `filter`/`--tests`
  on JVM, `TESTBALLOON_INCLUDE_PATTERNS` or the plugin's mechanism on native, and instrumentation arguments on the
  managed device. Check what the full element path of a top-level suite looks like (does it include the package?).
  Write the exact working filter expressions and command lines into `docs/migration-log/00-infra.md`. Then prove
  the filter on **all three targets** with a dummy example suite plus a non-example suite that fails on purpose.
  The docs tasks must stay green, and the plain test tasks must go red.
* `checkDocsSnippets`: an `Exec` task running `docs/tools/check_docs_snippets.py` (stdlib only, `python3 -I`). It
  fails when:
  1. any fence in `docs/docs/*.md` (excluding the generated `CHANGELOG.md` and `dokka/`) contains anything other
     than `--8<--` include lines;
  2. `README.md` has any fence other than the generated `readme-slice` one, or that fence differs from the region;
  3. a `[start:id]` region in an `examples` package is never referenced by a page;
  4. a referenced region is outside an `at/asitplus/signum/examples/` path;
  5. the number of annotation markers ≠ the length of the numbered list that follows the fence;
  6. region IDs are duplicated.

### 3.4 mkdocs.yml changes

> **Done in Phase 0**, except the `nav` changes and later `base_path` additions, which the orchestrator makes when
> the pages and source roots exist.

```
theme.features += content.code.annotate, content.tabs.link
markdown_extensions:
  pymdownx.snippets: { check_paths: true, dedent_subsections: true,
                       base_path: [ <every <module>/src/<sourceSet>/kotlin root that holds examples>,
                                    ../demoapp (for plist/manifest includes, if used) ] }
  pymdownx.tabbed: { alternate_style: true }   # JVM | Android | iOS tabs for platform-specific snippets
nav: add "Indispensable PKIX: indispensable-pkix.md"; rename "Indispensable ASN.1" → "ASN.1 (awesn1)"
```

Include paths in pages are package-relative (`"at/asitplus/signum/examples/pkix/CertificateChainExample.kt:pkix-chain-root"`),
the same as in awesn1. Check that mkdocs-material 9.5.40 supports all of this. If it doesn't, bump the pin in both
workflows and log it.

### 3.5 CI

> **Done in Phase 0** (files written, `actionlint`-clean for `docs-check.yml`). **Never run on GitHub yet.**

GitHub's `macos-latest` runners are Apple Silicon VMs without nested virtualization, so they can't run the Android
emulator. The existing test matrix (`.github/config/test-strategy-matrix.json`) runs `pixelAVDAndroidDeviceTest` on
`ubuntu-latest` with `enableKvm`. The docs workflow therefore has two jobs:

1. `android-examples` on `ubuntu-latest` + KVM: `./gradlew docsExamplesPixelAVDAndroidDeviceTest` (aggregate),
   uploading the device test reports.
2. `docs` on `macos-latest`, `needs: android-examples`: setup-xcode, JDK, python, mkdocs-material (same pin), then
   `./gradlew mkDocsBuild -Psignum.docs.androidDeviceExamplesVerified=true`, which runs the JVM and iOS examples,
   the snippet checks and the strict mkdocs build.

* New `.github/workflows/docs-check.yml` with those two jobs, for PRs and pushes to `main`.
* `publish-pages-only.yml` and `publish-dry-run.yml` get the same `android-examples` job as a `needs:` dependency,
  so nothing gets published unless all three targets passed. Check they don't set `disableAppleTargets`.
* If the spike shows the managed device can't run on a Linux runner (image/arch issues), stop and raise it with
  the user before G0 closes. Don't downgrade to compile-only.

---

## 4. Phases, gates and agents

```
Phase 0  infra + spike + style guide + baseline            (orchestrator)             ── Gate G0
Phase 1  sweep tests → capability inventory → check of the   (A-asn1, S-core, S-pkix,
         settled lists; demoapp port; changelog vet    S-josef, S-cosef, S-sup,
                                                            S-plat, S-ext, X-app, X-log) ── Gate G1 (not-feasible flags → user)
Phase 2  implement examples + general-doc snippets          (same S-* agents, continued) ── Gate G2 (docsExamples green, macOS)
Phase 3  rewrite module pages                               (same S-* agents, continued) ── Gate G3
Phase 4  front pages: index, examples, features, README     (F-front)                    ── Gate G4
Phase 5  KDoc alignment                                     (K-data, K-sup)               ── Gate G5
Phase 6  integration, full verification, style digest      (orchestrator)               ── Gate G6 (user sign-off)
```

X-app and X-log only depend on the source, so they run alongside Phases 1 to 3. K-* may start after G1, because
it uses the Phase 1 inventories, and it edits only `*Main` sources, which no other agent touches.

Each agent works in its own git worktree on branch `docs/overhaul-<agent-id>`, branched from `docs/overhaul` after
G0. The orchestrator merges at each gate. Continued phases (S-* in Phases 2 and 3) resume the same agent so its
context carries over.

### 4.1 File ownership (an agent edits nothing outside its row)

| Agent    | Pages owned | Code owned | May request (via log) |
|----------|-------------|------------|-----------------------|
| Orchestrator | `docs/mkdocs.yml`, `docs/tools/**`, `docs/migration-log/README.md`, `CHANGELOG.md` (merge only) | root/module `build.gradle.kts`, `settings.gradle.kts`, `buildlogic/**`, `.github/workflows/**` | — |
| A-asn1   | `indispensable-asn1.md` | `indispensable/src/*Test/**/examples/core/Asn1Interop*` | removals in other pages (listed in the log, applied by the page owner) |
| S-core   | `indispensable.md` | `indispensable/src/{commonTest,jvmTest}/kotlin/at/asitplus/signum/examples/core/**` (except A-asn1's `Asn1Interop*` files) | test deps |
| S-pkix   | `indispensable-pkix.md` (new) | `indispensable-pkix/src/*Test/kotlin/at/asitplus/signum/examples/pkix/**` | test deps |
| S-josef  | `indispensable-josef.md` | `indispensable-josef/src/*Test/kotlin/at/asitplus/signum/examples/josef/**` | test deps |
| S-cosef  | `indispensable-cosef.md` | `indispensable-cosef/src/*Test/kotlin/at/asitplus/signum/examples/cosef/**` | `:supreme` test dep |
| S-sup    | `supreme.md` (common + JVM parts, HPKE, symmetric, KDF, MAC, digest, asymmetric enc., key agreement) | `supreme/src/{commonTest,jvmTest}/kotlin/at/asitplus/signum/examples/supreme/**` | — |
| S-plat   | `supreme.md` platform sections (Android KeyStore, iOS Keychain/Secure Enclave, biometrics, attestation *configuration*, mobile provider initialization in prose); the iOS tab of the platform-conversion section in `indispensable.md` (delivered as a block to S-core, who writes the JVM/Android tab from `jvmTest`) | `supreme/src/{androidDeviceTest,iosTest}/…/examples/supreme/**`, `indispensable/src/iosTest/…/examples/core/**` | — |
| S-ext    | `extensibility.md` | `extensibility-test/src/*Test/kotlin/at/asitplus/signum/examples/ext/**` | — |
| S-ext (E14) | — | test sources of the unpublished module `examples-cryptography-kotlin` (created and wired into `settings.gradle.kts` by the orchestrator on S-ext's request; `signumConventions { docsExampleTargets(DocsTarget.JS_NODE) }`), package `at.asitplus.signum.examples.ck` | the module's creation |
| F-front  | `index.md`, `examples.md`, `features.md`, `README.md` | none; uses regions from the others | new regions (filed as requests) |
| K-data   | — | KDoc in `indispensable*/src/*Main/**` | — |
| K-sup    | — | KDoc in `supreme/src/*Main/**`, `internals/src/*Main/**` | — |
| X-app    | `app.md` | `demoapp/**` (except `demoapp/main.json`, which is untracked user data), proposes `.github/workflows/showcase-app.yml` | — |
| X-log    | — | `docs/migration-log/changelog-vet.md` and a proposed CHANGELOG patch (`docs/migration-log/changelog.patch`) | — |

`supreme.md` is shared by S-sup and S-plat. S-sup owns the file. S-plat delivers its sections as finished Markdown
blocks in `docs/migration-log/S-plat-sections.md`, and S-sup merges them verbatim during Phase 3.

---

## 5. Agent briefs

Every brief **includes** §1, §3, §6 (including the §6.1 snapshot duty) and §7 by reference. Each agent reads them first.

### 5.0 Phase 0: orchestrator

> **Done; G0 met** (see `docs/migration-log/00-infra.md`, including the JS-target addendum, and orchestrator
> snapshots 001–019).

1. Create `docs/overhaul` from `fix/providerizedEnum`.
2. Run the baseline: `./gradlew mkDocsBuild` as-is, and record the warnings/failures in `00-infra.md`.
3. Spike and wire §3.3–3.5, including the filter-proof test.
4. Write `docs/migration-log/STYLE_GUIDE.md` from the existing pages:
   * terms used (e.g. "crypto provider", "semantic", "platform-native", "hardware-backed");
   * admonition types and how they're used (`!!! tip`, `!!! warning`, `!!! bug inline end`, …);
   * bold/italic conventions (*Supreme*, **_Indispensable_**);
   * heading casing;
   * the British English replacement list;
   * examples of the existing tongue-in-cheek lines, with a cap on how often they appear.
5. Write `docs/migration-log/README.md` (the log index, the template from §6, and the gate checklist).

**G0:** `./gradlew docsExamples checkDocsSnippets` runs locally on macOS with the dummy suite on JVM, iOS
simulator **and** `pixelAVD`. The filter proof passes on all three. The two-job `docs-check.yml` is green on a
throwaway CI run, or, if pushing isn't allowed yet, it is at least validated with `actionlint` and the user is
told. (`checkDocsSnippets` runs in *report-only* mode until G4, then becomes strict.)

### 5.1 Phase 1: sweep and catalogue (all S-* agents, plus A-asn1)

For the owned module(s), read **all** test sources (listed below) and the public API in `*Main`. Produce
`docs/migration-log/<agent>.md` with:

* **Capability inventory:** each public capability → the test file(s) that exercise it → the target(s) covered.
  This is the factual base for the pages.
* **Stale-claim list:** every statement on the owned page(s) checked as `correct` / `outdated` / `wrong` /
  `removed API`, each with evidence (`path:line`).
* **Semantic types ↔ representations table** for the module (e.g. `CryptoPublicKey` ↔ SubjectPublicKeyInfo
  DER/PEM, JWK (josef), COSE_Key (cosef), JCA `PublicKey`, `SecKeyRef`).
* **Catalogue check** (both lists are settled: the §5.1 example catalogue and the §5.1.1 general-documentation
  snippet list): for every entry the agent owns, confirm the API and behaviour in sources and tests (`path:line`,
  target source set, test the snippet will be derived from) or flag it as `not feasible` with evidence. Agents never
  add, drop or redesign entries themselves. Flags go to the orchestrator, who decides with the user.

Test sources to sweep (non-exhaustive, so `find` the rest):

* **S-core** (`indispensable`): `AlgorithmPublicKeyEncodingTest`, `CryptoSignatureTest`, `SignatureCodecTest`,
  `PemTest`, `PemKeyRegressionTest`, `KeyTest`, `ECPointTest`, `ECMathTest`, `ECCurveTest`, `KdfTest`,
  `SymmetricEncryptionTest`, `SymmetricAlgorithmExtensionTest`, `RsaPaddingConversionsTest`,
  `WellKnownDigestConversionsTest`, `SignatureInputTest`, `X509ConversionTests`, `X509CertificateJvmTest`,
  `X509CertParserTest`, `Pkcs10CertificationRequestJvmTest`, `CertificateEncodingTest`, `TbsCertificateEncodingTest`,
  `CertificateExtensionEncodingTest`, `SourceRepresentationIsolationTest`, `DefaultDerRegistrationTest`,
  `BuiltInEntriesTest`, `UnknownOidTest`, `X500AttributeProviderTest`, `AttestationClientDataTest`, `iosTest/Test.kt`.
* **S-pkix** (`indispensable-pkix`): `DefaultValidationTest`, `J509Test`, `PkixEncodingTest`, `SignumDerTest`,
  `UnknownPkixValueTest`, `AlternativeNamesTest`, `DistinguishedNameTest`, `GeneralNameDecodingTest`,
  `GeneralNamesEqualityTest`, `LenientPkixProviderTest`, `X500NameParsingTest`, `X509CertificateExtensionParsingTest`.
* **S-josef**: every `Jws*`, `Jwk*`, `JsonWebKey*`, `Jwe*`, `NumericDate*`, `ConversionTest`, `JwsSignerTest`,
  `JwsVerifierTest`, `JwsCompactVectorTest`.
* **S-cosef**: `CoseSerializationTest`, `CoseHeaderSerializationTest`, `CoseKeySerializationTest`,
  `CoseProtectedHeaderVerificationTest`, `CoseEqualsTest`, `CborNumericDate*`, `ConversionTests`, `ByteStringWrapperTest`.
* **S-sup**: `00ApiTest`, `0000RsaEncrpytionTest`, `00Symmetric*`, `DigestTests`, `MACTest`, `KDFTest`,
  `ScryptTest`, `KeyAgreementTest`, `HPKETests`, `PrivateKeyCommonTests`, `EphemeralSignerCommonTests`,
  `*VerifierCommonTests`, `VerifierTests`, `RsaSsaPss*`, `RFC9380Test`, `JKSProviderTest`, `ConfigTests`,
  `DSL*Demonstration`.
* **S-plat**: `supreme/src/androidDeviceTest/**`, `supreme/src/iosTest/**`, `extensibility-test/src/{androidDeviceTest,iosTest}/**`
  (for the reuse patterns only, since extensibility content belongs to S-ext), and `indispensable/src/iosTest/**`.
* **S-ext**: all of `extensibility-test/**`, in particular `ExtensibilityTest.kt` (the cursory signature scheme),
  `ExternalCurve*`, `ExternalCertificateTest`, `OtherNameConversionTest`, `ExternalIosAliasTest`,
  `AndroidProviderReuseTests`.
* **A-asn1**: get the public API of `indispensable-asn1` at **3.26.0** (`git show 3.26.0:indispensable-asn1/…`) and
  the 3.26.0 version of `indispensable-asn1.md`. Compare them against awesn1 **0.10.1** (the catalogue version),
  using `../awesn1` sources/docs for reading only. Produce the **feature-parity table**: indispensable-asn1
  feature → awesn1 equivalent (module, type, docs link) → status (`same`, `renamed`, `improved`, `moved to
  Signum`, `dropped`). **Any `dropped` row blocks G1** and goes to the user. Also list every ASN.1-engine
  passage on the other pages that has to go (index demo reel, `indispensable.md` *ASN.1 Engine Addons*, README),
  with a proposed replacement sentence.

Target-specific structure rule: JCA ↔ Signum conversions, iOS `SecKey` conversions and Android KeyStore usage are
**general documentation** in the module pages, with JVM | Android | iOS content tabs where a concept differs per
platform. They are *not* examples. `examples.md` holds only workflows.

**Example catalogue for `examples.md` (settled with the user on 2026-11-30, D-17).** Phase 1 only checks it:
every API and behaviour named here must be confirmed in the sources and tests (`path:line`) before Phase 2, or
the item is flagged to the orchestrator. Nothing is added beyond this list without the user's approval.

| # | Example | Content | Owner | Status |
|---|---------|---------|-------|--------|
| E1 | **Mini PKI: certificate chain creation** | Self-signed root CA → intermediate (BasicConstraints CA + pathLen) → leaf (SAN, KeyUsage/ExtendedKeyUsage, AKI/SKI), issued with Supreme signers via `Signer.sign(TbsCertificate)` and the typed extension constructors; PEM export. **Creation only. No chain validation** (D-17). | S-pkix | settled |
| E2 | **CSR → certificate (no attestation)** | Client creates and signs a CSR with an extension request. Backend verifies the CSR signature and issues a certificate copying the requested SAN. | S-pkix | settled |
| E3 | **Working with someone else's PKI** | Parse a foreign PEM chain (existing test fixtures), read typed extensions and names. Unknown/malformed extensions stay readable as unknowns, and re-encoding is byte-exact. The showcase for semantic classes vs. representations (D-9). | S-pkix | settled |
| E4 | **Issue and verify a JWT** | ES256 compact JWS, typed payload and custom header via `JwsSigner`, then verification. | S-josef | settled |
| E5 | **Multi-signer JWS** | Flattened/general JSON with two signers. Unprotected-header changes keep it valid, while payload or protected-header tampering fails (cf. `JwsVerifierTest`). | S-josef | settled |
| E6 | **JWKS and key rotation** | Publish a JWKS from Signum keys, use the RFC 7638 thumbprint as `kid`, select by `kid` and verify, reject an unknown `kid`. Phase 1 must confirm the `JsonWebKeySet` API. | S-josef | settled |
| E7 | **COSE_Sign1 as a CWT** | CBOR payload, CWT claims and `x5chain` in the protected header; sign, serialize, verify. Shows that received protected-header bytes are retained for verification. | S-cosef | settled |
| E8 | **COSE_Mac0** | Same flow with an HMAC key. | S-cosef | settled |
| E9 | **Password-protected data at rest (NIST)** | Settled (Q-7): key from the password with PBKDF2-HMAC-SHA256 per [NIST SP 800-132](https://csrc.nist.gov/pubs/sp/800/132/final) (random salt per message, so every message gets a fresh key), AES-256-GCM per [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final), with salt and iteration count bound as associated data so parameter tampering fails. Minimal container (version, iterations, salt, sealed box). The prose cites SP 800-132's sections on salt length and iteration count, says that its 2010 minimum iteration count is outdated (NIST decided in 2023 to revise SP 800-132), and names a current recommendation (e.g. OWASP's PBKDF2-HMAC-SHA256 figure). The implementing agent quotes every number from the source documents with section references and never from memory. Round trip, wrong password, tampered parameters and tampered ciphertext must fail. The age scrypt recipient was considered and not chosen. Fernet is **rejected**: it has only a GitHub-hosted community spec and no IETF/NIST standing. | S-sup | settled |
| E10 | **Signature format interop** | One ECDSA signature as raw r‖s (JOSE/COSE) and as DER (X.509/JCA), converting between them. | S-core | settled |
| E11 | **Bring your own signature scheme** | The cursory scheme from `extensibility-test`, annotated step by step: registration, key/signature formats, signer, verifier, use in X.509/ASN.1. **No JOSE/COSE** (closed algorithm sets, D-18), and the example says so in one sentence linking to the limitations. Regions are shared with `extensibility.md`. | S-ext | settled, required |
| E12 | ~~JWE~~ | **No JWE example** (Q-8 resolved). Josef models and parses JWEs (incl. `epk`/`apu`/`apv` and `HPKE-*` identifiers) but ships no JWE encryption flow. ECDH-ES needs the RFC 7518 Concat KDF, which lives in VC-K, not Signum. `indispensable-josef.md` describes exactly this scope. | S-josef | settled: dropped |
| E13 | **Custom representation** (optional, feasibility-gated) | A **reduced** custom representation of one `indispensable`/`indispensable-pkix` semantic class, inspired by the test-only `J509` JSON format (`indispensable-pkix/src/commonTest/kotlin/J509.kt`, 229 LoC, too exhaustive to show). Uses `SignumEncodingHelpers.decodeFrom`/`encodeTo`, shows source retention (S6–S9) in the new format and equality across formats (S10). **Hard limits:** under 100 LoC including the model; public API only, so **no `@SignumInternals` opt-in** (J509 needs one for its unknown carriers, so leave those out); runs on all three targets. If either limit can't be met, S-ext flags `not feasible` at G1 and E13 is dropped without replacement. Lives in `extensibility-test` (`examples/ext`) and is cross-referenced from `extensibility.md#representations-and-encoding` and §5.3.1 S16. | S-ext | optional |
| E14 | **Signum on the web with cryptography-kotlin** (separate example block, user 2026-11-30) | A cryptography-kotlin provider (about 90 code lines) implementing `SignatureVerifierProvider` and `InMemoryKeysProvider` on top of cryptography-kotlin's WebCrypto backend. Shown, annotated: registration; the provider's own `ec { }` block via `EphemeralSignerConfiguration._algSpecific.defaultOption(...)`; ephemeral sign and verify; tampering rejected with Indispensable's `InvalidSignature`; signer for an existing key (sync factory, async import on first `sign`); private-key export; X.509 certificate signature verification on the web. Prose stresses that **no Signum source changes were needed**: the public provider API was enough. Source: spike branch `spike/ck-provider` (`16d823962`), to be turned into examples (package `at.asitplus.signum.examples.ck`, test sources) in the new unpublished module `examples-cryptography-kotlin` with a JS target. Wasm optional if it works unchanged. Cross-referenced from `extensibility.md` and from "Signum vs. cryptography-kotlin" in `features.md`. Its module declares `docsExampleTargets(DocsTarget.JS_NODE)` (§3.3; infra in place and proven). | S-ext | settled |

Rejected, and **must not reappear** as examples:
* hand-rolled ECDH + HKDF + AEAD, or ECIES-style public-key encryption (tempts people into rolling their own
  crypto). HPKE is documented as an API in `supreme.md` instead;
* envelope encryption / key wrapping workflows (tempts people into reimplementing CMS);
* certificate chain validation (D-17);
* end-to-end attestation (Warden Supreme);
* custom-tagged ASN.1 (awesn1);
* RFC 9380 hash-to-curve (a short paragraph in `supreme.md` instead).

The building blocks behind rejected items (key agreement, KDFs, AEAD, key wrap, HPKE, JKS persistence, platform
key lifecycles, JCA/SecKey conversions) stay in the **general documentation** of their module, each with a short
note that higher-level protocols should come from vetted constructions, not ad-hoc assembly.

#### 5.1.1 General-documentation snippet list (settled with the user on 2026-11-30)

Snippet IDs are prefixes. Agents may split one entry into several regions (`<id>-<suffix>`) but must not add topics
beyond this list without approval. **[tabs]** means pymdownx.tabbed JVM | Android | iOS, each tab with its own
region from the matching source set. "(E*n*)" means a real-world example goes deeper on the same topic: the general
snippet stays minimal (decision G-2). Phase 1 confirms each API in the sources (`path:line`) or flags the entry.

**`supreme.md`** (S-sup: common and JVM; S-plat: Android and iOS tabs, delivered as blocks)

| Section | Snippets | Source set |
|---|---|---|
| Provider initialization | `supreme-init` (`Signum.installSupreme()`), `supreme-init-jks` (JVM `JKSProvider`: file-backed and in-memory) | common, jvm |
| Key generation **[tabs]** | `supreme-keygen-{jvm,android,ios}`: **one annotated snippet per tab** (G-6) covering the `createSigningKey` DSL: EC/RSA, purposes, hardware backing, auth/biometrics, StrongBox (Android), Secure Enclave (iOS) | jvm, androidDevice, ios |
| Loading and deleting keys **[tabs]** | `supreme-keyload-*`, `supreme-keydelete-*` (`getSignerForKey`, `deleteSigningKey`) | jvm, androidDevice, ios |
| Ephemeral signers | `supreme-ephemeral` (`Signer.Ephemeral { ec { … } }`, RSA variant) | common |
| Private keys | `supreme-privkey-signer`, `supreme-privkey-export` (`exportPrivateKey`) | common |
| Signing and verification | `supreme-sign`, `supreme-verify` (`Signer.sign`, `SignatureResult` handling, `verifierFor`/`makeVerifier`, success vs. `InvalidSignature`) | common |
| Digests and HMAC | `supreme-digest`, `supreme-hmac` | common |
| KDFs | `supreme-kdf-{hkdf,pbkdf2,scrypt}` (`KDF.deriveKey`) | common |
| Symmetric encryption | `supreme-sym-{gcm,chacha,cbc-hmac,custom-cbc-hmac,import-export,sealedbox-reconstruct}`; keep the existing type-safety/contracts prose. The explicit-nonce API (`discouraged` package) is **mentioned only**, with why it's discouraged, and gets no snippet (G-4). | common |
| Asymmetric encryption | `supreme-rsa-enc` (`encryptorFor`/`decryptorFor`, RSA-OAEP) | common |
| Key agreement **[tabs]** | `supreme-ecdh-ephemeral` (common), `supreme-ecdh-platform-{android,ios}`; keep the Android key-agreement bug warning | common, androidDevice, ios |
| HPKE | `supreme-hpke-base`: **base mode only**; auth/PSK modes in prose (G-5) | common |
| Attestation | `supreme-attestation-{android,ios}`: **request and read only**. On the iOS simulator the runnable test asserts attestation is unavailable. The prose describes device requirements and links to Warden Supreme for verification (G-3). | androidDevice, ios |
| RFC 9380 hash-to-curve | prose only | — |

**`indispensable.md`** (S-core; S-plat delivers the iOS tab)

| Section | Snippets |
|---|---|
| Semantic data classes vs. representations (D-9) | `core-semantic-{decode-retains-source,construct-no-source,equality,explicit-vs-provider-conversion}` |
| Keys | `core-pubkey-pem-der`, `core-privkey-pkcs8-sec1`, `core-pubkey-derive` |
| Signatures and algorithm identifiers | `core-signature-types`, `core-algid-x509` (E10 does format conversions) |
| X.509 and CSRs (core types) | `core-cert-parse`, `core-cert-signature-check` (`Certificate.verifier`: one signature, not a chain), `core-csr-parse` |
| EC math | `core-ecpoint` |
| Platform conversions **[tabs]** | JVM/Android (jvmTest): `core-jca-{pubkey,privkey,signature,certificate}`; iOS (iosTest): `core-ios-{seckey,signature}` |

**`indispensable-pkix.md`** (S-pkix)

| Section | Snippets |
|---|---|
| Installation and ordering | `pkix-install` (`Signum.installPkix()` before parsing → typed extensions) |
| Typed extensions | `pkix-ext-read`, `pkix-ext-build` (one constructor; E1 has the full set) |
| Names | `pkix-dn-rfc2253`, `pkix-generalnames`, `pkix-san-equality` |
| Unknown vs. malformed values | `pkix-unknown-retained` |
| Trust anchors and trust stores | `pkix-trustanchor`, `pkix-truststore` |
| Validation interfaces | `pkix-validator-custom`: a **tiny custom `CertificateValidator`** that rejects a certificate missing a chosen extension, run through its default `validate` over a chain created in the test (accepting and rejecting case) (G-1) |

**`indispensable-josef.md`** (S-josef)

| Section | Snippets |
|---|---|
| JWK | `josef-jwk-{from-key,to-key,thumbprint,symmetric}` |
| Algorithm mapping | `josef-alg-mapping` |
| JWS representations | `josef-jws-{raw-parse,typed,convert}` |
| Custom headers | `josef-jws-custom-header` |
| Signing | `josef-jws-sign-minimal` (E4/E5 deeper) |
| JWKS | `josef-jwks-serialize` (E6 does rotation) |
| JWE scope | `josef-jwe-parse` + prose: modelling/parsing only, no encryption flow |

**`indispensable-cosef.md`** (S-cosef)

| Section | Snippets |
|---|---|
| COSE_Key | `cose-key-{from-key,to-key,symmetric}` |
| Algorithm mapping | `cose-alg-mapping` |
| COSE_Sign1 | `cose-sign1-{prepare,create,verify}` (E7 adds CWT) |
| Headers | `cose-header-{x5chain,x5t,crit}` |
| Protected-header retention | `cose-raw-protected-header` |
| COSE_Mac0 | none here; E8 covers it |

**`extensibility.md`** (S-ext; only the "yes" rows of §2.1)

| Section | Snippets (based on `extensibility-test`) |
|---|---|
| Registration and ordering | `ext-register-order` |
| Digest, MAC, KDF providers | `ext-digest-provider`, `ext-mac-provider`, `ext-kdf-provider` |
| Signatures | the shared E11 cursory regions |
| Curves | `ext-curve-provider` |
| Key stores **[tabs]** | `ext-keystore-{jks,android,ios}` |
| Platform mappings **[tabs]** | `ext-mapping-{jca,ios}` |
| PKIX types | `ext-pkix-{extension,attribute,othername}` |
| DSL extensibility | `ext-dsl` |
| What can be extended / current limitations | the §2.1 table, prose only |

**Elsewhere**
* `indispensable-asn1.md` (A-asn1): `asn1-seam-tlv` (Signum object → `.asn1.toTlv()` → DER and back),
  `asn1-seam-builder` (awesn1 builder embedding a Signum public key), `asn1-seam-kxs` (`@Serializable` model with a
  Signum type, encoded through `Signum.Der`).
* `index.md` (F-front): no new snippets; reuses `readme-slice` and module regions.
* `README.md`: `readme-slice` (ephemeral signer, sign and verify; common, so it runs on all three targets), written by
  S-sup.

Decisions behind this list (user, 2026-11-30): **G-1** tiny runnable custom validator; **G-2** keep minimal general
snippets even where an example goes deeper; **G-3** attestation request and read only; **G-4** explicit-nonce API
mentioned, no snippet; **G-5** HPKE base mode only; **G-6** one annotated key-generation snippet per platform tab.

**G1:** the orchestrator vets every inventory against the sources (spot-checking ≥ 20 % of the cited `path:line`
evidence) and resolves every `not feasible` flag with the user. The settled lists in §5.1/§5.1.1 are then final for
Phase 2.

### 5.2 Phase 2: implement examples (S-*, A-asn1)

* Write the regions per §3, following the approved catalogue only.
* Run the filtered example tasks for your module on **every target the module declares** (default: all three): `docsExamplesJvmTest`,
  `docsExamplesIosSimulatorArm64Test` and `docsExamplesPixelAVDAndroidDeviceTest`. Record the exact commands and
  results in the log. A region that is green on only some targets is not done. If a common example legitimately
  can't run on a target (e.g. a JCA-only API), it belongs in that target's source set, not in `commonTest`.
  Platform-specific behaviour (StrongBox, biometrics, key agreement on the AVD) must be asserted for what the AVD
  actually provides, and the docs must state where real hardware behaves differently. Then run the module's **full** `jvmTest`
  once, to prove the new suites don't break or slow down existing ones.
* When an example exposes a library bug: **don't** fix `*Main`. Log it under *Defects found*, with a minimal
  reproducer. Leave the example out, or adjust it to the documented behaviour only if the orchestrator agrees.
* Log the **region inventory**: id → file → source set → asserted outcome → page(s) that will include it.

**G2:** on macOS, the orchestrator runs `./gradlew docsExamples` from a clean state (JVM, iOS simulator,
`pixelAVD`). Every region in the inventory is executed on every target its source set compiles for. `checkDocsSnippets` (report mode) shows no unreferenced-region violations apart from regions planned
for Phase 3 pages.

### 5.3 Phase 3: module pages (S-*, A-asn1)

Each page owner rewrites their page(s) in place:

* Replace every fence with includes and annotations. Remove all stale claims from the Phase 1 list.
* **Structure of each module page:** banner/badge → title → overview bullets → *Using it in your Projects*
  (coordinates as inline code/table, D-2) → **extensibility admonition** → *Semantic types and representations*
  (table from Phase 1 plus a one-paragraph link to `indispensable.md#…` and `extensibility.md#representations-and-encoding`)
  → general documentation (platform tabs where needed) → links to the relevant `examples.md` sections.
* Extensibility admonition (fixed text; agents only change `<what>`):

  ```
  !!! tip "Extensible by design"
      Signum is open for extension: third-party libraries can add <what> that integrate with the rest of Signum just like the built-ins do.
      See [Extensibility](extensibility.md) for how this works, and the [cursory signature scheme](examples.md#bring-your-own-signature-scheme) for a complete walkthrough.
      <limitation line, only on affected pages (D-18), e.g.: "Symmetric and asymmetric encryption, HPKE, and key-agreement schemes other than ECDH cannot yet be extended by custom providers; see [current limitations](extensibility.md#current-limitations).">
  ```

  Affected pages and their limitation line (§2.1 "no" rows): `supreme.md` (symmetric/asymmetric encryption, HPKE,
  non-ECDH key agreement), `indispensable.md` (the corresponding encryption/agreement types), `indispensable-josef.md`
  (JOSE algorithms are a closed set), `indispensable-cosef.md` (COSE algorithms are a closed set).

* `indispensable.md` (S-core) carries the main **"Semantic Data Classes vs. Representations"** section, written
  to the settled outline in §5.3.1. Each statement cites its evidence in the log. The section must agree with
  `extensibility.md` word for word on shared facts. S-core and S-ext reconcile this in their logs.
* `indispensable-asn1.md` (A-asn1): written to the settled spec in §5.3.2.
* `extensibility.md` (S-ext): replace every fence, align it with the current provider and registration API, and
  add the annotated cursory-scheme section that `examples.md` links to.
* `indispensable-pkix.md` (S-pkix, new): module boundaries, installation and registry ordering, typed
  extensions/names/attributes, unknown vs. malformed values, trust anchors and trust stores, and the
  **validation interfaces**: `CertificateValidator` (per-certificate `check`) and `CertificateChainValidator`
  (`validate` with `CertificateValidationContext`), `ChainConstructor`/`AnchoredCertificateChain`, and the
  `CertificateValidationResult` outcomes (`Success`, `Failure`, `BuildPathFailure`). These are described as
  extension points. This branch ships no concrete chain validator, so the page must not claim path validation is
  performed. There is no validation *example* on `examples.md` (D-17), but the general docs contain the tiny custom
  `CertificateValidator` from §5.1.1 (`pkix-validator-custom`). Only claims backed by sources and tests.
* `app.md` (X-app): see §5.6.


#### 5.3.1 "Semantic Data Classes vs. Representations": settled outline (user, 2026-11-30)

**Terminology (binding for every page and for KDoc):**
* **semantic class**: what a value means, independent of encoding;
* **representation**: an encoded form;
* **wire model**: a serializable format class (awesn1 models, `JwsRaw`, `CoseBytes`, …);
* **platform type**: JCA/SecKey objects. These are never called representations.

**Scope (binding):** in this release, **only `indispensable` and `indispensable-pkix`** follow the semantic class ↔
representation design with the shared `sourceRepresentation` machinery. JOSE and COSE do not. The docs state
this plainly as current behaviour, without promising a version (D-18 style). Internal background, not for the docs:
JOSE/COSE are expected to adopt it later and only partly (public keys, algorithm identifiers, signatures), staying
separate modules.

Statements, in page order. Each one is written only if its evidence holds on the branch. Re-verify and cite
`path:line` or the test name in the log.

| # | Statement | Evidence | Snippet |
|---|-----------|----------|---------|
| S1 | Semantic classes (e.g. `PublicKey`, `PrivateKey`, `Signature`, `SignatureAlgorithm`, `Digest`, `MessageAuthenticationCode`, `Certificate`/`TbsCertificate`, `CertificationRequest`, `CertificateExtension`, `AttributeTypeAndValue`, `GeneralName`, `CsrAttribute`) implement `WithSourceRepresentation` | interface declarations in `indispensable`/`indispensable-pkix` `commonMain` | — |
| S2 | Representations in this release: awesn1 wire models, TLV, DER, PEM | `X509Representations.kt` | `core-semantic-explicit-vs-provider-conversion` |
| S3 | Public constructors take semantic values. Semantic classes need no contextual serializer registration | `extensibility.md` (current), constructors | same |
| S4 | ASN.1 conversion uses awesn1 wire models. Where an accessor or `fromAsn1(...)` overload parses or serializes the wire model, it uses the single `Signum.Der`. | `X509Representations.kt:67-98,191-224` | same |
| S5 | JWK/COSE_Key and JCA/SecKey conversions exist but retain no source | `JcaExtensions.kt` (no `decodeFrom`), josef/cosef `SourceRepresentationIsolationTest` | — |
| S6 | A decoded value retains its source wire model, and encoding to the same model type returns it. Document byte-exact results for fixtures covered by tests. DER and PEM are serialized from the retained model. | `Encodable.kt` `encodeTo`; `X509Representations.kt:90-98,191-224` | `core-semantic-decode-retains-source` |
| S7 | Encoding to another format is computed fresh, never cached, and doesn't replace the source | pkix test "A different source representation converts … without being replaced" | same |
| S8 | Constructed values have no source, even after encoding; copies drop the source | pkix tests "Programmatic … retain no source …", "Copying a decoded extension encodes the new fields …" | `core-semantic-construct-no-source` |
| S9 | `sourceFormat` reports the source type or `<no source>` | `Encodable.kt` | either snippet |
| S10 | Equality compares meaning, not retained bytes | pkix test "Provider-decoded and constructed names agree on equality and hash codes" | `core-semantic-equality` |
| S11 | `Signature` equality short-cuts when both carry the same retained source (optimization only) | `Signature.kt:50` | — |
| S12 | Unknown/malformed values become unknown carriers that keep value and reason, round-trip, and don't hide the enclosing structure | pkix tests "Malformed recognized extension bodies are unknown and round-trip", "Unknown ASN.1 qualifiers remain nested opaque values …" | cross-ref `pkix-unknown-retained` |
| S13 | JOSE/COSE decoding does not write the semantic source slot | josef/cosef `SourceRepresentationIsolationTest` | — |
| S14 | JOSE/COSE keep received bytes in their own wire models (`JwsRaw`/`.Raw`, `CoseBytes.rawProtectedHeader`) so signatures verify over what was received | josef `JwsVerifierTest`, cosef `CoseProtectedHeaderVerificationTest` | — |
| S15 | Platform types are converted on demand and keep no source | `JcaExtensions.kt`, iOS conversions | — |
| S16 | Because meaning isn't tied to an encoding, new representations plug in via providers without changing semantic classes. Rules for authors live in `extensibility.md#representations-and-encoding`. Decoders return fresh instances. The overwrite guard throws `ImplementationError` for a different source of the same runtime type. Equality omits sources, and wire models carry format tags. | `Encodable.kt` `decodeFrom` | E13 if feasible |
| S17 | C509 is not implemented | `extensibility.md` (current) | — |

* `index.md` summary (2–3 sentences, F-front): what a value *means* is separate from how it's *encoded*. Decoded
  values retain their source wire models, and new encodings can be added without touching the semantic classes.
  Link here.
* Per-module table on each module page: semantic type → its representations in that module, plus a "retains
  source" column (yes only for `indispensable`/`indispensable-pkix` ASN.1 representations).
* Not in the docs: the test-only `J509` JSON certificate format. It is too exhaustive. A reduced custom-representation
  example (E13) may be derived from it instead.

#### 5.3.2 awesn1 notice page (`indispensable-asn1.md`): settled spec (user, 2026-11-30)

The URL stays the same. The nav label becomes **"ASN.1 (awesn1)"**. No code fences except the three seam includes.

Facts (verified 2026-11-30; A-asn1 re-verifies):
* 3.26.0 shipped `indispensable-asn1` (18 files: element model, `Asn1Encodable`/decoding/encoding helpers,
  `ObjectIdentifier`, `Asn1Integer`, `Asn1Real`, `Asn1String`, `Asn1Time`, `Asn1BitString`, `BitSet`, `BERTags`,
  builder DSL in `Encoding.kt`, PEM, `KnownOIDs`) and a separate `indispensable-oids`.
* `indispensable` exposes awesn1 `crypto`, `oids` and `kxs-io` as `api` dependencies, so Signum users already have
  awesn1 on the classpath.
* There is no Maven relocation for the old artifacts. **The page tells readers to swap coordinates. Relocation is
  out of scope** (user).
* The comparison base is awesn1 **0.10.1** (the pinned catalog version): the source jars in
  `~/.gradle/caches/modules-2/files-2.1/at.asitplus.awesn1/*/0.10.1/`. **Not** the local `../awesn1` checkout, which
  is at 0.11.0-SNAPSHOT with 0.9.0 as its newest tag.

Structure:
1. Title and `!!! info` notice: "ASN.1 is now handled by _Awesome Syntax Notation 1_ (awesn1)". `indispensable-asn1`
   and `indispensable-oids` are no longer published. Link to <https://a-sit-plus.github.io/awesn1/>.
2. **What changes for you** (tables and inline code only): swap coordinates (`indispensable-asn1` →
   `at.asitplus.awesn1:core`, plus `at.asitplus.awesn1:kxs` for serialization; `indispensable-oids` →
   `at.asitplus.awesn1:oids`); package mapping (`at.asitplus.signum.indispensable.asn1(.encoding)` →
   `at.asitplus.awesn1(.encoding)`); note that Indispensable already brings awesn1 in, so most users only update
   imports. Versions are read from `gradle/libs.versions.toml` at G6, never typed from memory.
3. **Why awesn1** (4 bullets): hardened against hostile input (link to awesn1's Hardening page; never "secure",
   "unbreakable" or "best"); first-class kotlinx.serialization (`@Serializable` → DER); `kotlinx-io` integration;
   far better documentation with interactive examples.
4. **Feature comparison table** grouped by the old page's headings (decoding, encoding, custom tagging, OIDs,
   integer, real, builder DSL, pretty-printing, PEM, known OIDs): 3.26.0 feature → awesn1 home → awesn1 docs anchor
   (must exist in the published docs) → status (`same`, `renamed`, `improved`, `moved to Signum`, `dropped`). A second
   block lists what's new in awesn1 (`kxs`, `io`/`kxs-io`, `crypto` models, hardening). **Any `dropped` row blocks G1.**
   Method: list every public declaration at tag `3.26.0` (`git show 3.26.0:indispensable-asn1/…`,
   `…:indispensable-oids/…`) and look each one up in the 0.10.1 source jars.
5. **Where Signum meets awesn1**: `asn1-seam-tlv`, `asn1-seam-builder`, `asn1-seam-kxs` (§5.1.1) with annotations.
   Prose covers the single `Signum.Der` configuration and `maxInputLength`, and links to §5.3.1's section in
   `indispensable.md`.
6. **Further reading**: awesn1 Overview, Serialization, Low-Level, Hardening, Crypto, Addons, API docs.

> **ASN.1 serialization via source representations (user, 2026-11-30; supersedes the `asn1-seam-kxs` framing).**
> Explain ASN.1 serialization through the source-representation model (§5.3.1): ASN.1 is the representation Signum
> ships with, and other representations can be added (link `extensibility.md#representations-and-encoding`). The
> seam example illustrates `fromAsn1(...)` taking **PEM, DER and awesn1 structured types** (the wire model, plus TLV),
> and the encoders `.asn1.toDer()`, `.asn1.toPem()`, `.asn1.toTlv()` and `.asn1.toRepresentation()`. **Do not
> overclaim PEM:** `toPem()` and `fromAsn1(pem)` exist only where the awesn1 wire type has a PEM label
> (`Asn1Encoders.WithPEM` / `Asn1Decoders.WithPEM`, `X509Representations.kt:74-100,175-190`): e.g. public keys (SPKI),
> private keys, certificates and CSRs, but **not** signatures, digests, algorithm identifiers or names. Show one
> PEM-capable type and one without PEM, and say so in prose. kotlinx-serialization is mentioned as a property of the
> awesn1 wire model returned by `toRepresentation()` (Signum's semantic types are not `@Serializable` to DER).

Approved tone samples (one wink on the whole page: "than this page ever had"):
> ASN.1 is now handled by _Awesome Syntax Notation 1_ ([awesn1](https://a-sit-plus.github.io/awesn1/)). Everything
> the _Indispensable ASN.1_ engine could do, awesn1 does too, and then some.

> awesn1 started out as Signum's ASN.1 engine and has since grown up: it is hardened against hostile input and
> fuzzed, maps `@Serializable` Kotlin classes straight to DER, and comes with far better documentation than this
> page ever had.

> If you are using _Indispensable_, awesn1 is already on your classpath. In most cases, migrating means updating
> imports.

**G3:** `mkdocs build --strict` passes. The checker passes in strict mode for module pages. The orchestrator
reviews each page diff against the old page, focusing on wording drift (§7).

### 5.4 Phase 4: front pages (F-front)

* `index.md`: update the overview, rationale and *Using it in your Projects* sections. The demo reel becomes
  includes of existing regions (signer creation, verification, symmetric encryption, a pkix chain teaser, a
  JOSE/COSE teaser). The ASN.1 demo sections are replaced by a short awesn1 pointer. Add a summary of the
  semantic-types concept.
* `examples.md`: the approved real-world examples, each with an intro, includes, annotations, a "what was
  asserted" sentence and links back to the general docs. The cursory-scheme section is required.
* `features.md`: written to the settled layout in §5.4.1.
* `README.md`: rewrite per D-12. The `readme-slice` region is written by S-sup in Phase 2
  (`supreme/src/commonTest/…/examples/supreme/ReadmeExample.kt`, also used as the first snippet of `index.md`).
  Wording for the pitch and *Why Signum* bullets comes from the current `index.md`, shortened, not rewritten.
* Warden sweep (D-13): F-front edits its own pages and the README directly and files Requests to the page owners
  for every hit on their pages.

#### 5.4.1 `features.md`: settled layout (user, 2026-11-30)

Every cell is backed by source or tests (log evidence). Six tables, in this order:
1. **Targets** (new): module × {JVM, Android, iOS, other Apple, JS/Wasm, Linux/Windows/Android Native}. The data
   modules (`indispensable`, `-pkix`, `-josef`, `-cosef`) use `indispensableTargets()`. `supreme` declares only
   `jvm()`, the iOS targets and Android. Verify exact exclusions (e.g. `watchosDeviceArm64`).
2. **Operations (Supreme)**, JVM | Android | iOS: signing and verification, digest, MAC, KDF, symmetric,
   asymmetric encryption, key agreement, HPKE, hardware-backed storage, auth/biometric-gated keys, attestation,
   private-key export, key persistence. Keep the JVM-attestation, iOS-attestation and Android key-agreement
   footnotes after re-verifying them. Rewrite or remove the "hardware-backed … is WIP" paragraph according to the code.
3. **Extensibility** (separate table): mirrors §2.1 (yes / no / interfaces only) and links to
   `extensibility.md#what-can-be-extended`.
4. **Supported algorithms**: rebuilt from `entries`/source with per-row platform differences. No blanket "all
   platforms equal" unless proven. HPKE: DHKEM P-256/384/521 with HKDF-SHA256/384/512, X25519/X448 unsupported
   (`HPKE.kt:228-229`), AEADs and modes verified.
5. **Data structures and formats**: replaces "High-Level ASN.1 Abstractions". Per module (indispensable: keys,
   signatures, algorithm IDs, certificates, CSRs; pkix: 10 typed extensions, 9 GeneralName variants, typed DN
   attributes, CSR attributes, trust anchors/stores, validator interfaces without a built-in validator; josef: JWS
   compact/flattened/general, JWK/JWKS, JWT claims, JWE model and parsing only; cosef: COSE_Sign1, COSE_Mac0,
   COSE_Key, CWT-claims/x5chain/x5t/x5u headers). The ASN.1 primitive rows become a pointer to awesn1. Includes the
   semantic type ↔ representation matrix (§5.3.1). Old self-critical remarks only where still true, replaced by
   verified limits.
6. **"Signum vs. cryptography-kotlin"**: the **heading stays exactly this** (user). Framing changes from competitor
   to complementary: Signum's data model and APIs everywhere, cryptography-kotlin as a provider where Supreme doesn't
   run. **Must cross-reference E14.** cryptography-kotlin's column is re-checked against its current
   official docs, with an "as of <date>" line.

**Spike result (2026-11-30, branch `spike/ck-provider` @ `c23456a3d`, not merged):** an unpublished JS module with a
cryptography-kotlin 0.6.0 provider (74 code lines initially, 80 after the follow-up below) implementing
`SignatureVerifierProvider` and `InMemoryKeysProvider` on top of WebCrypto. `jsNodeTest` (Node 25.9.0) passes:
`Signer.Ephemeral()` → sign → `makeVerifier().verify` (tampered data rejected), `exportPrivateKey()` to a Signum
`PrivateKey`, and `Certificate.fromAsn1(pem).verifier().verify(tbs, signature)`. A deliberately wrong-data probe
failed with the provider's exception, which proves real execution. Findings that matter for docs and API:
* ~~No key-configuration DSL without Supreme~~: **not a limitation** (follow-up commit `4186fa632`). A provider
  supplies its own block on the public hook: a `CkEcdsaConfiguration : EphemeralSignerConfiguration.AlgorithmSpecific`
  plus `val EphemeralSignerConfiguration.ec get() = _algSpecific.defaultOption("CK_ECDSA", ::CkEcdsaConfiguration)`,
  read via `DSL.options(config.ec)`. `defaultOption` applies the defaults when nothing is configured and yields
  `null` when another provider's option was chosen, so the provider declines correctly. Verified on `jsNodeTest`:
  `Signer.Ephemeral { ec { curve = SECP_384_R_1 } }` gives P-384 with SHA-384. (Provider now 80 code lines.) Docs
  point: `extensibility.md` documents this hook (the `ext-dsl` snippet). Design note, not a blocker: two providers
  each defining their own `ec` block don't share configuration vocabulary.
* ~~Non-suspending `verifierFor`/`createSignerForKey` vs. async WebCrypto~~: **not a gap; deliberate design**
  (verified, `16d823962`). Factories are synchronous (validation and wiring only). Every operation that can be async
  (`sign`, `verify`, `exportPrivateKey`) is `suspend`, so providers do async work such as key import there. Docs
  point for `extensibility.md`: state this rule for provider authors.
* ~~`InvalidSignature` lives in Supreme~~: **fixed in the library** (user decision). Moved to
  `at.asitplus.signum.indispensable.sign.InvalidSignature` (on `fix/providerizedEnum-review` as `70c32af0e`, which is
  the base of `docs/overhaul`, and on `fix/providerizedEnum` as `fb5051ce6`; the spike merged the earlier, otherwise
  identical `87a0a4917`), with a deprecated typealias in Supreme and a CHANGELOG entry. Verified:
  JVM test compiles of indispensable/supreme/josef/cosef/pkix/extensibility-test, iOS compiles of
  supreme/extensibility-test, and the JOSE verifier test plus Supreme's RSA/ECDSA verifier suites (0 failures).
* Note: the typed `EcdsaAlgorithm.signerFor` casts to `ECDSASigner`, which also requires ECDH. The spike signer
  doesn't implement ECDH, so it uses `SignatureAlgorithm.signerFor`. E14 either implements ECDH via
  cryptography-kotlin or uses the generic factory and says why. Since the review commit `b614594f6`, a ck signer
  implementing `UsableECDHPrivateValue` would also make Signum's own ECDH entry points (`EcdsaPrivateKey.keyAgreement`,
  `KeyAgreementPrivateValue.keyAgreement`) run on cryptography-kotlin. That's a strong optional E14 extension.
* WebCrypto cannot sign pre-hashed (raw) ECDSA input.

**G4:** the checker is strict for the whole repo. `./gradlew mkDocsBuild` passes on macOS.

### 5.5 Phase 5: KDoc (K-data, K-sup)

For every public and protected declaration in the owned `*Main` sources:

* Its KDoc matches the current signature and behaviour (parameters, return type, `suspend`, thrown exceptions vs.
  `KmmResult`).
* `[links]` resolve. Use `dokkaGenerate` output as the oracle, and record every unresolved-link warning in the log
  before and after.
* No references to removed or renamed API (`JwsSigned`, `JsonWebToken`, `EphemeralKey`, the
  `indispensable.asn1` packages, old DSL names, and so on). Build the list from the Phase 1 stale-claim lists and
  the CHANGELOG.
* British English in prose, under the same exemptions as D-10.
* Public declarations **added since 3.24.0** (`git diff 2d0546d72..HEAD`) that have no KDoc get a concise one.
  Older undocumented declarations are only listed in the log, not written.
* Edit only comments. No code changes. Proof: `git diff -U0` contains only comment lines. Add a check script in
  the log.

**G5:** the orchestrator verifies the comment-only diff, re-runs `dokkaGenerate`, and confirms the
unresolved-link count dropped to zero or that the remaining ones are explained.

### 5.6 Showcase app (X-app, Phases 1 to 3 in parallel)

* `demoapp/settings.gradle.kts`: keep `includeBuild("..")`, and drop the stale `s01` snapshot repo where it's no
  longer needed. Make sure the substitution really takes effect (`./gradlew :composeApp:dependencies` shows the
  `project :supreme` substitution), and remove the pinned `supreme` version or make it irrelevant.
* Port `composeApp` to the current Supreme API: suspend providers, new DSL packages, key management, and
  attestation configuration. Keep the existing functionality and don't add features.
* Make the AGP/Kotlin/Compose versions compatible with the root build.
* Build `:composeApp:assembleDebug`, plus the iOS framework and `xcodebuild` for the simulator
  (`CODE_SIGNING_ALLOWED=NO`). Record the commands.
* Propose `.github/workflows/showcase-app.yml` (macOS, PR + push to main, no path filter). The orchestrator owns
  the file and applies it.
* Update `app.md` (wording per D-10). Re-shoot `app.png`/`legend.*` **only** if the UI changed, and say so in the
  log if it couldn't be done.

### 5.7 CHANGELOG vetting (X-log, Phases 1 to 3 in parallel)

1. **Main-branch port status:** for each of the 8 commits in `git log HEAD..main` (3.25.0, 3.26.0, and the
   recursion guard, among others), decide whether the change is *ported*, *superseded* (e.g. `JsonWebToken` was
   removed on this branch), or *missing*. Back each decision with evidence (code `path:line` or test). **Missing
   items are flagged to the user and not fixed.**
1a. **Known contradiction (must fix):** `## NEXT` says the fallback lookup of legacy bundle-id-tagged iOS Keychain
   keys was dropped (**breaking**). The review commit `b614594f6` **restores** lookup, duplicate detection and
   deletion of those keys (`IosKeychainProvider.kt`, `PRIVATE_KEY_LOOKUP`/`PUBLIC_KEY_LOOKUP`). The code wins (user,
   2026-11-30): remove or rewrite that entry. Also add entries for the review commit's other changes (see its
   commit message): non-built-in-curve SPKI via codecs, ECDH-capable provider selection, the NIST JCA fallback,
   per-`AESDefinition` enumeration, skipping failing providers in `entries`, ECDSA required-curve identity
   equality, Android `initKeyGenSpec` decline and rollback, iOS opaque-signer guard and `preAuthenticateOpaque`,
   and documented registration thread-safety.
2. Add the 3.25.0 and 3.26.0 release sections verbatim from `main:CHANGELOG.md` below `## NEXT`, in the correct
   order.
3. Vet `## NEXT` against `git log 2d0546d72..HEAD` (≈ 67 commits) and a public-API diff
   (`git diff 2d0546d72..HEAD -- '*/src/*Main/**'`, focused on public declarations). Produce a table mapping
   commit/API change → existing entry, or *missing*. Check every `(**breaking**)` marker. Find entries that
   describe things that were later reverted on the branch.
4. Deliver `changelog-vet.md` and `changelog.patch`, in the existing CHANGELOG style. The orchestrator applies it.

### 5.8 Phase 6: orchestrator integration

* Merge all branches into `docs/overhaul`. On macOS, from a clean checkout: `./gradlew clean mkDocsBuild`, then the
  showcase app build, then `./gradlew jvmTest` once across all modules (the examples are part of the suites).
* Re-verify a sample of every agent's *API facts* table (§6) against the source, at least 20 % per agent and
  100 % for `features.md`.
* Compile `docs/migration-log/STYLE_DEVIATIONS.md`: every *wording change beyond polish*, grouped by page, as
  before → after → reason, for the user to accept or reject.
* Compile `docs/migration-log/DEFECTS.md`: library bugs found by the examples.
* Write a final summary for the user covering gate results, open questions and deviations.

---

## 6. Agent log template (`docs/migration-log/<agent-id>.md`)

```
# <agent-id>: <scope>
## Status            (phase, done / blocked, one line)
## Files touched     (path → why)
## Commands run      (exact command → result: PASS/FAIL + relevant output excerpt)
## Region inventory  (id | file | source set | asserted outcome | used on page#anchor)
## API facts         (claim made in prose/KDoc → evidence path:line or test name)
## Stale claims      (page:line → verdict → evidence)          [Phase 1]
## Catalogue         (general-doc snippets / real-world examples) [Phase 1]
## Wording changes beyond polish (page → before → after → reason)
## Defects found     (symptom → reproducer → suspected location)
## Requests          (to orchestrator / other agent)
## Open questions
```

Rules: append, don't rewrite history. Everything that isn't in the log counts as not done. Claims without
evidence are rejected at the gate.

### 6.1 Snapshots (model-switch safety)

Each agent writes a **snapshot every time it completes a task**: one catalogue item, one region file, one page
section, one KDoc file batch, one gate fix, and so on. It writes nothing mid-task. The goal is that a *different
model* with no prior context can pick up exactly where the last one stopped.

* Path: `docs/migration-log/snapshots/<agent-id>/<NNN>-<kebab-task>.md`, where `NNN` is zero-padded and
  increasing. `docs/migration-log/snapshots/<agent-id>/LATEST.md` is overwritten with a copy of the newest one.
* Each snapshot is committed on the agent's worktree branch together with the work it describes, in one commit
  whose message is `snapshot(<agent-id>): <NNN> <task>`. The working tree is clean after every snapshot.
* Contents (all required, no prose padding):

```
# <agent-id> snapshot <NNN>: <task>
Branch / commit:     <branch> @ <sha of this commit's parent> (+ this commit)
Phase / gate:        <phase>, working towards <gate>
Completed:           <the task just finished, 1–3 lines, with files>
Verified by:         <exact commands run for this task → PASS/FAIL, target(s)>
State of plan:       <checklist of this agent's tasks: [x] done / [ ] open, in order>
Next step:           <the single next action, concrete enough to start without re-reading the sources: file, region id, test>
Decisions made:      <non-obvious choices + why (also mirrored in the main log)>
Pending on others:   <requests sent, to whom, status>
Gotchas:             <things that cost time and would cost the next model time too (flaky target, API trap, filter quirk)>
Resume reading list: <the minimal files to read to resume: plan sections, log, sources>
```

* **Resume protocol** for a new or switched model: read this plan → §6 template → the agent's main log →
  `snapshots/<agent-id>/LATEST.md` → the files in its *Resume reading list*. Then `git status` must be clean and
  `HEAD` must match the snapshot. Continue at *Next step*, and nowhere else.
* The orchestrator snapshots too (`snapshots/orchestrator/`), after every gate and every merge.

---

## 7. Style rules (summary; full guide in `STYLE_GUIDE.md` after Phase 0)

* Edit existing correct prose in place. Don't rewrite whole sections in a new voice. Reuse existing headings
  where the topic still exists.
* Keep the existing admonition vocabulary, bold/italic product names, and the informal *we*.
* Tongue in cheek: sprinkled, at most about one per section, never in tables, reference lists or warnings.
* British English in prose. API names, library names and quoted spec text stay as they are.
* Anything beyond splitting sentences, spelling and fixing facts gets logged as a deviation.

---

## 8. Open items (resolve before or at the named gate)

* **Q-1 (first CI run):** the docs workflows have never run on GitHub. If the `pixelAVD` managed device can't run the
  filtered examples on the Linux/KVM runner (§3.5), escalate. Compile-only is not an acceptable fallback.
* **Q-2 (G1):** every `not feasible` flag against the settled lists (§5.1, §5.1.1) is decided by the user.
* **Q-3 (resolved 2026-11-30):** awesn1 covers the audited ASN.1 and OID capabilities. `Enumeration` lives in
  Indispensable and exposes a `Set`, and the `Enumerable` marker was removed. Record these generic API changes
  in the internal parity audit and changelog. The published comparison covers ASN.1 and OIDs only.
* **Q-4 (X-log output, before G6):** any main-branch change found *missing* on this branch.
* **Q-5 (G6):** accept or reject each entry in `STYLE_DEVIATIONS.md`.
* **Q-11 (before touching publish workflows):** `actionlint` reports pre-existing findings in `publish-pages-only.yml`
  and `publish-dry-run.yml` (`checkout`/`setup-java`/`configure-pages` @v3 "too old", SC2102, SC2295). Whether to fix
  them is the user's call.
* **Q-7 (resolved 2026-11-30):** E9 = PBKDF2 per NIST SP 800-132 + AES-GCM per NIST SP 800-38D.
* **Q-10 (resolved 2026-11-30):** the spike becomes E14 (separate example block). "Signum vs. cryptography-kotlin"
  is reframed as complementary and cross-references E14. `InvalidSignature` moved to Indispensable. Sync factories
  were confirmed as deliberate design.
* **Q-9 (resolved 2026-11-30):** KDFs are extensible (`KDFOperationProvider`). The user only wants an exact record of what can and cannot be extended, now in §2.1.
* **Q-8 (resolved 2026-11-30):** no JWE example. ECDH-ES is skipped (the Concat KDF lives in VC-K). The josef page
  describes JWE modelling/parsing only.
* **Q-6 (resolved 2026-11-30):** Oxford spelling (`-ize`), see D-10 and `STYLE_GUIDE.md` §5.

# orchestrator: Phase 0 (infrastructure, spike, baseline)

## Status
Phase 0 complete (2026-11-30). **G0 met.** Branch `docs/overhaul`, created from `fix/providerizedEnum` @ `62258f5c8`.

## Environment (local)
* macOS, Xcode 27.2, JDK 22 (toolchains per build), Android SDK at `~/Library/Android/sdk`.
* Gradle 9.7.1, Kotlin 2.4.21, AGP 9.1.1, TestBalloon 1.2.0, awesn1 0.10.1.
* mkdocs 1.6.1 and **mkdocs-material 9.7.0** from `~/pyenv/mkdocs-material` (CI pins mkdocs-material **9.5.40**;
  every feature used here, `content.code.annotate`, `pymdownx.tabbed` `alternate_style`, `content.tabs.link`,
  exists in 9.5.40, so the pin stays).

## Files touched
| Path | Why |
|------|-----|
| `buildlogic/src/main/kotlin/at/asitplus/gradle/DocsExamples.kt` (new) | docs mode, alias tasks, host checks |
| `buildlogic/src/main/kotlin/at/asitplus/gradle/SignumConventionsPlugin.kt` | calls `configureDocsExamples()`; sets the `TESTBALLOON_INCLUDE_PATTERNS` instrumentation arg in docs mode |
| `build.gradle.kts` | root `docsExamples`, `syncReadmeSnippets`, `checkDocsSnippets`; `mkDocsPrepare` depends on them; `MKDOCS` env for `mkDocsBuild` |
| `docs/tools/check_docs_snippets.py` (new) | snippet checker and README sync (stdlib only) |
| `docs/mkdocs.yml` | `content.code.annotate`, `content.tabs.link`, snippets `check_paths`/`dedent_subsections`/`base_path`, `pymdownx.tabbed` |
| `.github/workflows/docs-check.yml` (new) | PR/main docs check: Linux pixelAVD job → macOS docs job |
| `.github/workflows/publish-pages-only.yml`, `publish-dry-run.yml` | `android-examples` job + `needs:`; `-Psignum.docs.androidDeviceExamplesVerified=true` |
| `indispensable/src/commonTest/kotlin/at/asitplus/signum/examples/core/InfraProbeExample.kt` (new) | infra probe, region `core-infra-probe`. **Remove at G2.** |
| `docs/migration-log/{README,STYLE_GUIDE,00-infra}.md` | logs |
| `DOCS_MIGRATION_PLAN.md` | §3.3 "as implemented" note; Q-6 |

## How docs mode works (for agents)
* Requesting any task whose name starts with `docsExamples` or `mkDocs`, or passing `-Psignum.docs.examplesOnly=true`,
  turns on **docs mode** for the whole invocation.
* In docs mode, every `AbstractTestTask` (JVM, native, …) gets `filter.includeTestsMatching("at.asitplus.signum.examples.*")`,
  `isFailOnNoMatchingTests = false`, and is never up to date. The pixelAVD device test gets the instrumentation argument
  `TESTBALLOON_INCLUDE_PATTERNS=at.asitplus.signum.examples.*`. AGP device tests ignore Gradle filters, and
  TestBalloon reads this argument on the device.
* Every module that has a `src/<set>/kotlin/at/asitplus/signum/examples/` directory gets the alias tasks
  `docsExamplesJvmTest`, `docsExamplesIosSimulatorArm64Test` and `docsExamplesPixelAVDAndroidDeviceTest`. They depend
  on `jvmTest`, `iosSimulatorArm64Test` and `pixelAVDAndroidDeviceTest`. The root `docsExamples` aggregates them all.
* **Suite selection is by the Kotlin `package` declaration**, not the directory. The examples directory and the
  `package at.asitplus.signum.examples.<module>` declaration must match. Existing tests show that they don't always
  (e.g. `PemTest.kt` declares `package at.asitplus.signum`).
* Guards: docs mode throws when combined with plain test tasks (`jvmTest`, `allTests`, `check`, …) in the same
  invocation, and when a requested target is unavailable on the host. The aggregate needs all three targets, while
  a single alias needs only its own.

## Commands run (exact) → result
| # | Command | Result |
|---|---------|--------|
| 1 | `./gradlew mkDocsBuild` (baseline, before any change; daemon without mkdocs on PATH) | FAIL: `A problem occurred starting process 'command 'mkdocs''`. dokka and prepare tasks OK. |
| 2 | `cd docs && mkdocs build --strict -d <scratch>` (baseline, venv active) | FAIL, 2 warnings: dead links `dokka/indispensable-asn1/index.html` and `dokka/indispensable-asn1/at.asitplus.signum.indispensable.asn1.encoding/-asn1/index.html` in `indispensable-asn1.md`. Pre-existing. A-asn1 removes them in Phase 3. |
| 3 | `./gradlew :indispensable:docsExamplesJvmTest` (probe + failing decoy `at.asitplus.signum.DocsFilterProbeTest` present) | PASS. Results only `TEST-suite_at.asitplus.signum.examples.core.InfraProbeExample.xml` (1 test), so the decoy was excluded. |
| 4 | `./gradlew :indispensable:jvmTest --tests "at.asitplus.signum.DocsFilterProbeTest"` | PASS, **0 tests ran**. Pattern without trailing `*` matches nothing (see gotchas). |
| 5 | `./gradlew :indispensable:jvmTest --tests "at.asitplus.signum.DocsFilterProbeTest*" --rerun` | FAIL as intended: `docs-mode filter leaked a non-example suite`. Negative proof JVM ✔ |
| 6 | `./gradlew :indispensable:jvmTest :indispensable:docsExamplesJvmTest` | FAIL as intended: guard "cannot be combined with full test runs". |
| 7 | `./gradlew :indispensable:docsExamplesIosSimulatorArm64Test` | PASS. Only `TEST-iosSimulatorArm64Test.InfraProbeExample.xml`. Positive iOS ✔ |
| 8 | `./gradlew :indispensable:docsExamplesPixelAVDAndroidDeviceTest` | PASS (1m16s). Device report: suite `at.asitplus.signum.examples.core.InfraProbeExample`, 1 test, 0 failures. Positive pixelAVD ✔ |
| 9 | `./gradlew :indispensable:iosSimulatorArm64Test --tests "at.asitplus.signum.DocsFilterProbeTest*" --rerun` | FAIL as intended (`DocsFilterProbeTest.must not run in docs mode[iosSimulatorArm64] FAILED`). Negative iOS ✔ |
| 10 | `./gradlew :indispensable:pixelAVDAndroidDeviceTest "-Pandroid.testInstrumentationRunnerArguments.TESTBALLOON_INCLUDE_PATTERNS=at.asitplus.signum.DocsFilterProbeTest*" --rerun` | FAIL as intended (`docs-mode filter leaked a non-example suite` on pixelAVD). Negative pixelAVD ✔ |
| 11 | `python3 -I docs/tools/check_docs_snippets.py --root <fixture> --strict` (fixture covering every rule) | 7/7 expected violations reported, exit 1. A good fence with 2 markers and 2 items (one with a continuation line) passes. `--sync-readme` rewrites the README block correctly. |
| 12 | (decoy deleted) `./gradlew --stop`; `source ~/pyenv/mkdocs-material/bin/activate`; `./gradlew mkDocsBuild` | `syncReadmeSnippets` ✔, `checkDocsSnippets` ✔ (report-only: 1 example region, **107 violations**, all expected: 85 verbatim fences in the manual, 21 README fences, 1 unused probe region), `docsExamples` ✔ (JVM, iOS simulator, pixelAVD), `mkDocsBuild` FAIL only on the 2 pre-existing warnings from #2. |
| 13 | YAML parse of the three workflows (mkdocs venv PyYAML) | OK: `docs-check` {android-examples: ubuntu, docs: macos ← android-examples}; publish workflows' `deploy-docs` `needs: android-examples`. |

## Baseline violation inventory (checker, report-only)
Verbatim fences per page: `supreme.md` 22, `extensibility.md` 18, `examples.md` 17, `index.md` 13,
`indispensable-asn1.md` 8, `indispensable-josef.md` 5, `indispensable.md` 1, `indispensable-cosef.md` 1.
`README.md`: 21 fences.

## Decisions made
* **No separate plugin id.** The wiring is a function applied by the existing conventions. That is less code, and
  every module gets it automatically.
* **Aliases plus a docs-mode filter, instead of copied test tasks.** A copied `Test` task only works on JVM. The
  native simulator and AGP device tasks can't be cloned cleanly. One mechanism for all three targets is simpler to
  reason about.
* **Checker reports one violation per fence**, not per line.
* **CI split.** macOS runners can't run the emulator, so pixelAVD runs on Ubuntu + KVM via
  `a-sit-plus/internal-workflows/.github/actions/common-setup@main` (`enable-kvm: true`), the same mechanism as
  the existing test matrix. The macOS docs job only starts after it passes. The skip flag
  `signum.docs.androidDeviceExamplesVerified` is passed only in CI.
* The mkdocs-material pin stays at 9.5.40 (see Environment).

## Gotchas
* **TestBalloon patterns need a trailing `*`.** The element path continues past the suite (`Suite|test name`), so
  `--tests "pkg.Suite"` silently runs nothing and passes. Always use `pkg.Suite*` or `pkg.*`.
* **mkdocs and the Gradle daemon:** the daemon keeps the PATH it was started with. Run `./gradlew --stop`, then
  `source ~/pyenv/mkdocs-material/bin/activate`, then Gradle. Alternatively set
  `MKDOCS=~/pyenv/mkdocs-material/bin/mkdocs`.
* Native test result files are named `TEST-iosSimulatorArm64Test.<Suite>.xml` (without the package). Device
  results are in `build/outputs/androidTest-results/managedDevice/androidmain/pixelAVD/`.
* The first pixelAVD run per module installs and boots the emulator. Expect about 1–2 minutes of overhead per
  module and invocation.
* `syncReadmeSnippets` also prints the full report, so the report appears twice in `mkDocsBuild` output. That's
  harmless.

## Not done / open
* **actionlint was not run.** It isn't installed, and installing it means downloading a tool, which needs the
  user's OK. The workflows were only parse-checked. **The new CI wiring has not run on GitHub yet.** Nothing has
  been pushed (D-16).
* `docs/mkdocs.yml` `nav` is unchanged. The new `indispensable-pkix.md` and the renamed ASN.1 nav entry are added
  when those pages exist (Phase 3), because strict mode fails on nav entries with no file.
* `base_path` lists only `../indispensable/src/commonTest/kotlin` for now. Every new examples source root must be
  added, and the checker enforces that.
* **The publish workflows inherit the 2 pre-existing strict-mode warnings.** Publishing was already broken before
  this phase (baseline #2) and stays broken until A-asn1's page lands.

## Open questions
* ~~Q-6~~ resolved 2026-11-30: Oxford spelling (`-ize`), see STYLE_GUIDE §5.

## JS target (added 2026-11-30, for E14)

**Change:** docs targets are now per-module (`DocsTarget` in `buildlogic/.../DocsExamples.kt`: `JVM`, `IOS_SIMULATOR`,
`ANDROID_DEVICE`, `JS_NODE`). The default is JVM + iOS simulator + pixelAVD (D-5). A module opts into another set with
`signumConventions { docsExampleTargets(...) }`. Aliases are registered in `afterEvaluate`, so the module's declaration
is honoured; the root aggregate picks them up through a live task collection. `jsNodeTest` joined the plain-test
clash guard.

| # | Command | Result |
|---|---------|--------|
| J1 | (indispensable temporarily `docsExampleTargets(JVM, IOS_SIMULATOR, ANDROID_DEVICE, JS_NODE)`, failing decoy `at.asitplus.signum.DocsFilterProbeTest` present) `./gradlew :indispensable:docsExamplesJsNodeTest` | PASS; results only `TEST-jsNodeTest.InfraProbeExample.xml` ("docs-mode probe[js, node]"). Positive JS ✔ |
| J2 | `./gradlew :indispensable:jsNodeTest --tests "at.asitplus.signum.DocsFilterProbeTest*" --rerun` | FAIL as intended (`DocsFilterProbeTest.must not run in docs mode[js, node] FAILED`). Negative JS ✔ |
| J3 | `./gradlew :indispensable:jsNodeTest :indispensable:docsExamplesJsNodeTest` | FAIL as intended: clash guard names `[jsNodeTest]` |
| J4 | (temporary opt-in and decoy reverted) `./gradlew docsExamples checkDocsSnippets` | PASS (1m19s): indispensable runs exactly JVM, iOS simulator and pixelAVD (probe only on each), no JS alias; checker unchanged (107, report-only). No regression ✔ |

**CI:** no change needed. The macOS docs job runs the aggregate, which includes every module's declared JS alias, and
the Kotlin Gradle plugin downloads Node itself. The Linux `android-examples` job is unaffected (pixelAVD alias only).

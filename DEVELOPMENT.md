# Development

This file is the single source of truth for how Signum is built, tested, documented and released.
[`AGENTS.md`](AGENTS.md) and [`CLAUDE.md`](CLAUDE.md) only point here. If you change a rule, change it here.

* [Branches](#branches)
* [Repository Layout](#repository-layout)
* [Building and Testing](#building-and-testing)
* [API Conventions](#api-conventions)
* [Changelog](#changelog)
* [Documentation](#documentation)
* [Release Process](#release-process)
* [Publishing](#publishing)

## Branches

Signum maintains two primary branches - [main](https://github.com/a-sit-plus/signum/tree/main) and [development](https://github.com/a-sit-plus/signum/tree/development).
`development` will always be strictly ahead of `main`. The two will never diverge.

Development of features is done in feature branches, which are based on `development`.
Pull requests will be used to merge finished features from their feature branch into `development`.
Each pull request will result in a single squashed feature commit on `development`, which references the original pull request.
**Pull requests must never be merged into `main`**, since doing so would cause `main` and `development` to diverge.

## Repository Layout

| Path | Contents |
|------|----------|
| `internals` | Shared internals of all modules (not documented in the manual, no API docs) |
| `indispensable` | Data types (keys, signatures, X.509 certificates, CSRs and names), providers and the provider registry (`Signum`) |
| `indispensable-pkix` | Typed PKIX content: X.509 extensions, general names, attribute types, trust anchors and the validation interfaces |
| `indispensable-mldsa` | Post-quantum signature algorithms, keys and formats on Indispensable targets |
| `josef-mldsa`, `cosef-mldsa` | ML-DSA for JOSE and COSE: modulator bridges between `indispensable-josef`/`indispensable-cosef` and `indispensable-mldsa` |
| `indispensable-josef` | JOSE types (JWS, JWE, JWK) |
| `indispensable-cosef` | COSE types |
| `supreme` | Cryptographic operations on JVM, Android and iOS |
| `supreme-mldsa` | Post-quantum signature operations on Supreme targets |
| `extensibility-test` | Third-party-style extensions, proving that the extension points suffice (also hosts examples) |
| `examples-cryptography-kotlin` | A cryptography-kotlin based provider for the web (JS-only examples) |
| `internals-test` | Test helpers |
| `buildlogic` | Convention plugin (`SignumConventionsPlugin.kt`) and docs wiring (`DocsExamples.kt`) |
| `docs` | The manual (`docs/docs/*.md`, `docs/mkdocs.yml`), snippet checker and social card hook (`docs/tools`), legacy build for the migration guide (`docs/migration-legacy`) |
| `se-probe` | Manual check that Signum's ML-DSA Secure Enclave keys cannot be exported (see [Proving Secure Enclave Backing](#proving-secure-enclave-backing)) |
| `demoapp` | The CMP showcase app (see [`demoapp/DEVELOPMENT.md`](demoapp/DEVELOPMENT.md)) |

ASN.1 lives in the external [awesn1](https://github.com/a-sit-plus/awesn1) project. `indispensable-oids` is a stale
leftover and not part of the build.

## Building and Testing

### Built-In Preflight Checks

This project ensures that Android and Apple targets are disabled when the host does not support it.
This means the Android Gradle Plugin is not even enabled and Android sources are not wired unless an Android SDK is correctly wired.
`disableAppleTargets` can be set either through environment variable or `local.properties`. The Android SDK can be wired into this project by all supported means.

If you need to manually disable Android NDK-based targets (which are also disabled if no NDK is found, similarly to the SDK), set `disableNdkTargets` to `true`;
either through extra properties or through an environment variable.

The bridge modules `josef-mldsa` and `cosef-mldsa` are built with [modulator](https://github.com/a-sit-plus/modulator)
(`signumConventions { modulatedBridge(…) }`), which records each bridge in the published metadata of its carriers.
modulator's Gradle plugin is not applied to any module, not even to the bridges: in modulator 0.1.0 it only serves
consumers, and on a bridge it can pick up previously published carriers and make the bridge depend on itself. It also
resolves dependencies eagerly while projects are evaluated, which broke the `demoapp` composite build when it was
applied to every module. modulator 0.2.0 needs the plugin on bridges, so read the KDoc of `modulatedBridge` before
upgrading.

> [!WARNING]  
> When including Signum as part of a composite build and not using environment variables to setup an Android SDK(NDK) or to enable/disable apple targets,
> make sure that local.properties with the correct settings is also present inside the **Signum** project directory in addition to the root project's!

### Tests

* Tests use [TestBalloon](https://github.com/infix-de/testBalloon) (`val MySuite by testSuite { test("…") { … } }`)
  with Kotest assertions.
* Run a module's JVM tests with `./gradlew :<module>:jvmTest`, everything with `./gradlew allTests`.
* Android device tests run on the `pixelAVD` managed device (`pixelAVDAndroidDeviceTest`); they need KVM or a Mac
  with virtualization and are slow. `pixelAVD` runs API 35 (`aosp-atd`); a module can raise the level with
  `android(…, deviceApiLevel = …)`. `supreme-mldsa` uses API 37, the first level with Android Keystore ML-DSA.
  iOS tests (`iosSimulatorArm64Test`) need macOS. CI runs the managed device tests
  through `.github/scripts/run-android-device-tests.sh`: it packages all device tests first, stops the Gradle and Kotlin
  daemons, and then runs one managed device at a time with a small Gradle heap, because the daemons' heap limits in
  `gradle.properties` leave no room for an emulator on the 16 GB `ubuntu-latest` runner. It also logs the available
  memory and disk space.
* The API 37 emulator has KeyMint 4, but Android Keystore ML-DSA needs KeyMint 5, so `supreme-mldsa`'s Keystore tests
  skip there. The workflow `.github/workflows/supreme-mldsa-cuttlefish.yml` boots an Android 17 Cuttlefish device on
  GitHub and runs `:supreme-mldsa:connectedAndroidDeviceTest` with
  `-Pandroid.testInstrumentationRunnerArguments.signumExpectKeystoreMlDsa=true`. With that flag,
  `MlDsaKeystoreExpectationTest` requires Keystore keygen, signing and platform verification without Bouncy Castle.
  Hardware is asserted only for `REQUIRED` backing. Any device with KeyMint 5 works the same way through
  `connectedAndroidDeviceTest`.
* `supreme-mldsa`'s commonTest checks every target against the same ML-DSA fixtures (keys, messages, signatures and
  expected outcomes). They are generated on the JVM by `:supreme-mldsa:generateMlDsaFixtures` (sources in
  `supreme-mldsa/src/jvmFixtureGen`, Bouncy Castle cross-checked by Supreme) into
  `build/generated/mldsaFixtures/commonTest`, which every test compilation of the module depends on.
* Raw ECDSA (`EcdsaAlgorithm` with `digest = null`) is checked against Bouncy Castle on every target, because a
  platform that hashed anyway would still verify its own signatures. `:supreme:generateRawEcdsaFixtures` (sources in
  `supreme/src/jvmFixtureGen`, Bouncy Castle only, cross-checked by SunEC) generates raw signatures into
  `build/generated/rawEcdsaFixtures/commonTest`. `RawEcdsaCrossCheckTest` checks a pure-Kotlin reference verifier
  (`RawEcdsaReference.kt`) and Supreme's verifier against them, then checks ephemeral signers with the reference
  verifier. `RawEcdsaKeystoreTest` (Android Keystore, StrongBox on devices that have it) and `RawEcdsaKeychainTest`
  (iOS Keychain, Secure Enclave on a device) do the same for platform keys. To run only these on a connected phone:
  `./gradlew :supreme:connectedAndroidDeviceTest -Pandroid.testInstrumentationRunnerArguments.TESTBALLOON_INCLUDE_PATTERNS='*RawEcdsa*'`.
* Never combine full test runs with docs tasks in one Gradle invocation: docs tasks filter *all* test tasks to the
  examples (see [Documentation Examples](#documentation-examples)), and the build refuses the combination.

### Proving Secure Enclave Backing

A server can verify with App Attest (e.g. through Warden Supreme) that it talks to a genuine app on a genuine device.
That the app's ML-DSA key lives in the Secure Enclave is then the app's own claim, and Signum's code makes that claim:
`IosMlDsaSigner.isSecureEnclaveBacked()` asks CryptoKit whether it loads the stored key as a Secure Enclave key.
`se-probe` checks the claim from outside. On a Mac with macOS 26 and OpenSSL 3.5 or later, run:

```shell
se-probe/run.sh
```

| Step | Source | What it does |
|------|--------|--------------|
| 1 | `create.swift` and Signum's `MlDsaSwift.swift` | Creates an ML-DSA-65 and an ML-DSA-87 key, each in software and in the Secure Enclave, and checks that `isSecureEnclaveBacked` tells them apart |
| 2 | `sign.swift`, CryptoKit only | Signs with all four keys |
| 3 | `openssl` | Verifies all four signatures |
| 4 | `export.swift`, CryptoKit only | Tries to extract all four private keys, the same way for each |

It prints `OK` if both software keys can be exported and both enclave keys cannot. The software keys show that the
attempts work.

"Exported" means in plaintext. Every key is a file that can be copied, the enclave keys too: CryptoKit hands out a Secure
Enclave key as its `dataRepresentation`, which holds the private key encrypted, so that only the Secure Enclave that
created it can load it again. Signum stores these bytes in the Keychain, and they are the `.key` files of the probe.

Run it after changing `MlDsaSwift.swift`. What it does not show:

* It runs the Swift code that iOS uses, but on macOS. Signum's Kotlin code, the Keychain and iOS are not involved.
* It shows that the stored bytes do not contain the private key in plaintext. That they contain it encrypted, and that
  only the same Secure Enclave can decrypt it, rests on Apple's documentation.

It is not part of CI, because GitHub's macOS runners are virtual machines. The iOS simulator is no substitute either:
it emulates a Secure Enclave well enough for our tests, `isSecureEnclaveBacked()` included, but stores the private key in
plaintext.

### Writing Tests

* Write suites with `matrixSuite` (`at.asitplus.testballoon.matrix`), not plain `testSuite`.
* Parameter spaces (parameter sets, curves, digests, encodings) are data layers: `data("…", values, nameFn = { … })`
  (or `values.asData(…)`) followed by `test { value -> … }` for one test per value, or `- { value -> … }` for a group.
  Never create tests in a `forEach` loop, and always give `nameFn`, so that each case names its value.
* Inputs from a wide space (messages, byte strings, key sizes, lengths, malformed encodings) are `property` tests with
  an adequate `Arb` generator: `property("…", Arb.byteArray(…), iterations = …) test { input -> … }`. Pick iterations
  that cover the space within a reasonable run time. Reusable custom `Arb`s (keys, encodings) live in
  `internals-test`.
* One behaviour per test. A block of unrelated assertions becomes nested, individually named tests
  (`"decoded with NULL parameters" - { "equals the preset" { … }; "re-encodes with NULL" { … } }`). Setup shared by
  the tests stays in the enclosing scope.
* Names state the expected behaviour ("NULL parameters decode like absent parameters"), not the action
  ("decode NULL parameters").
* Skip what a target cannot do with a reason in the test name or a comment, rather than silently passing.

### Upgrading kotlinx-serialization

`coseCompliantSerializer` is backed by `StructuredCose`, which wraps kotlinx-serialization-cbor's decoder and encoder
through interface delegation (`indispensable-cosef`, `cosef/io/StructuredCose.kt`). The public API types
`coseCompliantSerializer` as a plain `BinaryFormat`, so that it can switch to kotlinx's own structured CBOR once a
release ships it: keep `StructuredCose` and `structuredCose` internal. Delegation forwards members that a new
kotlinx release adds, so the build keeps compiling even when such a member silently bypasses the wrapper. When bumping
kotlinx-serialization, diff `Decoder`, `CompositeDecoder`, `Encoder`, `CompositeEncoder`, `CborDecoder` and
`CborEncoder` in the published API dumps (`core/api/kotlinx-serialization-core.api`,
`formats/cbor/api/kotlinx-serialization-cbor.api`) and decide for each new member whether `StructuredCose` must
override it. A new member with a default implementation that calls back into `this`, or a new `encode*Element`
member, always needs an override. `StructuredCoseDelegationGuardTest` (`indispensable-cosef` jvmTest) pins the members
of the six delegated interfaces and fails on an upgrade that changes them; after the review, update its pinned lists.
Then run the ported kotlinx tests (`indispensable-cosef`, package `kotlinx.serialization`) and re-port them from the
new tag if upstream changed them. Keep the assertions that are marked as Signum's divergence from upstream (a signed
integer read rejects values that kotlinx wraps, and an element with a `@CborLabel` does not decode from its serial
name).

`coseCompliantSerializer` promises in its KDoc that decoding untrusted CBOR rejects oversized declared lengths and
nesting deeper than 256 levels before kotlinx allocates anything, and stays linear in the input size. Today this
comes from `CborRawParser`'s pre-scan in `StructuredCose`, not from kotlinx. Keep that promise across upgrades, and
in particular when switching to kotlinx's own structured CBOR: if kotlinx does not provide it, keep the pre-scan.
`CborBombTest` and `HeaderBucketScalingTest` (`indispensable-cosef`) guard it. A re-ported test drops upstream's `import kotlin.test.*`: the assertions come from
`KotlinTestAssertions.kt` in the same package (kotlin.test's signatures, delegating to Kotest), and one that is missing
goes there. Never add kotlin-test as a
dependency. On Kotlin/Wasm it makes the compiler emit a second `startUnitTests` export next to TestBalloon's, and Node
refuses to load the test bundle.

## API Conventions

* **Failures are thrown, not returned.** Signum does not wrap results in `KmmResult`. Callers handle expected
  failures with KmmResult's `catching { }` / `catchingUnwrapped { }` (`kmmresult` is an API dependency for exactly
  this). Never recommend `runCatching` in docs or examples: it also swallows `CancellationException` and fatal errors.
* **Return value checker.** The convention plugin compiles every module with `-Xreturn-value-checker=full`, so a
  dropped return value is a compile warning inside Signum, and Signum's API is must-use for callers. Annotate
  functions whose result may legitimately be ignored with `@IgnorableReturnValue`. Don't silence the checker in any
  other way.
* **Extension entry points.** A library that installs a whole set of providers exposes `Signum.installXxx()` (like
  `installIndispensable()`, `installPkix()`, `installSupreme()`). Functions that register individual additions are
  named `Signum.registerXxx()` (like `registerAsn1Serializers`).
* **Deprecations.** Renamed or moved API keeps a deprecated alias where possible. Every `ReplaceWith` carries the
  imports its expression needs (`ReplaceWith("EcdsaPublicKey", "at.asitplus.signum.indispensable.sign.EcdsaPublicKey")`),
  otherwise the IDE quick fix produces unresolved code.
* **KDoc.** All public API carries KDoc. Cite specifications by number and section (e.g. RFC 9052 Section 4.4), and
  check the number. Prefer `[Type]` links. Known limitation: Dokka cannot resolve links from `supreme`'s
  `androidJvmMain` source set into _Indispensable_, even fully qualified; write those as plain code there.
* Follow the [Kotlin coding conventions](https://kotlinlang.org/docs/coding-conventions.html) (see also
  [`CONTRIBUTING.md`](CONTRIBUTING.md)).

## Changelog

[`CHANGELOG.md`](CHANGELOG.md) is user-facing and is published as part of the manual. **Every user-visible change
gets an entry in the same pull request**: new API, behaviour changes, fixes, removals, deprecations, dependency
updates, and platform or packaging changes (e.g. XCFramework exports).

* New entries go under `## NEXT` at the top. The release process replaces `NEXT` with the version.
* One bullet per change, starting with a verb in the imperative or with the affected area (`COSE: …`). Group related
  changes as sub-bullets under a parent bullet.
* Mark breaking changes with `(**breaking**)` and name the replacement, so that users can act on it.
* Identifiers in backticks, written exactly as in the code.
* Breaking changes discovered later (e.g. while writing the migration guide) are added too, so the changelog stays a
  complete record. The [migration guide](docs/docs/migration.md) explains them; the changelog lists them.
* **Changelog and migration guide divide the work.** The changelog is the concise record: one line per change, what
  changed and what replaces it. The migration guide holds the explanations, examples and full rename tables. Don't
  copy guide content into the changelog; link to the guide instead. When the two disagree, check the code and fix
  whichever is wrong.
* Edit only the root `CHANGELOG.md`. `docs/docs/CHANGELOG.md` is a generated copy (`copyChangelog`, git-ignored).

## Documentation

The manual is an [MkDocs Material](https://squidfunk.github.io/mkdocs-material/) site in `docs/`, published to
<https://a-sit-plus.github.io/signum/>, together with the Dokka API docs.

### The Golden Rule: No Code in Markdown

**Code never appears verbatim in the manual or the README.** Every code block is included from a named region of a
compiled and executed test source. So every snippet a reader sees has compiled and run on every documented target in
CI, and an API change that breaks a snippet breaks the build instead of silently rotting the docs.

* A fence in `docs/docs/*.md` contains nothing but `--8<--` include lines:

  ````markdown
  ```kotlin
  --8<-- "at/asitplus/signum/examples/supreme/SymmetricExamples.kt:supreme-sym-gcm"
  ```
  ````

* The include path is relative to the source root (`<module>/src/<sourceSet>/kotlin`), and the region id follows the
  colon.
* No Gradle/Maven dependency fences either: coordinates go inline or into a table, with the version as a placeholder
  named after its property in `gradle.properties` (`` `at.asitplus.signum:supreme:<supremeVersion>` ``), never a
  number that drifts. The overview's module table shows the latest release of each module.
* `CHANGELOG.md` is exempt; it is not a manual page.
* The README has exactly one code block, generated from region `readme-slice` between the
  `<!-- readme-slice:start -->` / `<!-- readme-slice:end -->` markers. Never edit it by hand. Run
  `./gradlew syncReadmeSnippets` (annotation markers are stripped for GitHub).

### Documentation Examples

Examples are ordinary [TestBalloon](https://github.com/infix-de/testBalloon) test suites:

* **Location:** package `at.asitplus.signum.examples.<module>` in a module's test source sets (`commonTest` by
  default; `jvmTest`, `androidDeviceTest` or `iosTest` for platform-specific code). The package is what makes a file
  an example. Every source root that holds examples must be listed under `pymdownx.snippets` → `base_path` in
  `docs/mkdocs.yml` (the checker enforces this).
* **Regions:** mark the shown part with `// --8<-- [start:<id>]` and `// --8<-- [end:<id>]`. Ids are globally unique
  and prefixed with the page or module (`supreme-sym-gcm`, `pkix-csr`, `migration-…`, `legacy-…`).
* **What goes inside a region:** only what a reader should copy. Setup the reader doesn't need (fixtures, keys from
  elsewhere) stays above the region, and checks that only guard the test (randomness, negative cases) go below it.
  An assertion may stay inside the region when it shows the reader the outcome (`decrypted shouldBe message`,
  `shouldThrow<InvalidSignature> { … }`). The migration guide is the exception: no assertions there at all.
* **Every example asserts its documented behaviour**, so a passing test means the manual is right.
* **Annotations:** Material code annotations are written as a `/* (n)! */` comment at the **start** of the line
  (after the indentation), never at the line end. The page follows the fence with a numbered list of exactly as many
  items as there are markers.
* **Annotation indentation:** a rendered marker takes four columns, so an annotated line is indented **four spaces
  less** in the source than its code requires, to line up with its neighbours on the page. Where that is impossible
  (the annotated line already starts at the region's base indentation, e.g. a top-level declaration), every other
  line of the region is indented four spaces more instead. The source then looks off by four; that is intended, so
  don't let the IDE reformat example regions. The README sync puts the four spaces back when it strips the markers.
* **Targets:** by default examples run on JVM, iOS simulator and the pixelAVD Android device. A module can declare
  different targets with `signumConventions { docsExampleTargets(...) }` (e.g. JS for `examples-cryptography-kotlin`).
  The data modules see _Supreme_ in their examples through `kotlin { useSupremeForDocsExamples() }`.
* Never change an existing region to suit a new page in a way that breaks the page using it. Add a new region.
  Delete regions no page uses anymore. The strict checker fails on unreferenced regions.

### Migration Guide

`docs/docs/migration.md` compares Signum 3.x / Supreme 0.x with the current API in linked content tabs
(`=== "Signum 3.x / Supreme 0.x"` first, then the current version).

* Legacy snippets live in the standalone build `docs/migration-legacy` (package `at.asitplus.signum.legacy.*`, region
  ids `legacy-…`). It pins the released Signum 3.26.0 / Supreme 0.16.0 artifacts from Maven Central and must never
  include the root build or use `mavenLocal()`. `LegacyGuardTest` fails if the build accidentally resolves current
  sources; never weaken it.
* Both tabs of a pair are functionally equivalent: same data, key types and sizes, same formatting, annotations on the
  same lines, named arguments on both sides or neither. No assertions and no built-in curve constants in either tab.
* The guide has two audiences: people, and the coding assistants they hand the migration to. So it states everything
  outright: the fate of every old name (the status words **Breaks**, **Deprecated** / **Deprecated alias** and
  **Compiles**, defined in "Reading This Guide"), the package of every moved type, and every behaviour change the
  compiler does not catch. It never relies on an IDE quick fix. The folded box "For LLMs and agents" explains how the
  Markdown source embeds code, tabs and folded tables; keep it in step when the page's structure changes.

### Gradle Tasks

| Task | What it does |
|------|--------------|
| `docsExamples` | Runs every module's examples on all its declared targets, plus `migrationLegacyExamples`. Requires macOS with Apple targets and an Android SDK. |
| `:<module>:docsExamplesJvmTest` | Runs only that module's examples on the JVM: the fast inner loop. Also `…IosSimulatorArm64Test`, `…PixelAVDAndroidDeviceTest`, `…JsNodeTest` where declared. |
| `migrationLegacyExamples` | Builds and tests `docs/migration-legacy` (JVM tests, Android and iOS compilation). |
| `syncReadmeSnippets` | Regenerates the README code block from region `readme-slice`. |
| `checkDocsSnippets` | Runs `docs/tools/check_docs_snippets.py --strict`: fails on verbatim fences, unknown or misplaced includes, unused regions, missing `base_path` entries, annotation count mismatches, and a stale README slice. `-Psignum.docs.strictSnippets=false` reports without failing (local use only). |
| `mkDocsPrepare` | All of the above plus `dokkaGenerate`, copies the API docs and the changelog into `docs/docs`. |
| `mkDocsBuild` | `mkDocsPrepare` plus `mkdocs build --strict`. This is what CI runs. |
| `mkDocsSite` | Alias of `mkDocsBuild`, used for publishing. |

Requesting any `docsExamples*` or `mkDocs*` task switches the build into **docs mode**: all test tasks are filtered to
`at.asitplus.signum.examples.*` and always re-run (never up to date). `-Psignum.docs.examplesOnly=true` does the same
for any other task.

Examples are ordinary tests, so Test Everything (`.github/workflows/test-everything.yml`) runs them on every target
for every PR. The docs check (`.github/workflows/docs-check.yml`) therefore runs `mkDocsBuild` on macOS with
`-Psignum.docs.examplesVerified=true`, which skips the example runs (but not `migrationLegacyExamples`) and only builds
the manual. Publishing the pages (`publish-pages-only.yml`) runs the pixelAVD examples on Linux first, then builds on
macOS with `-Psignum.docs.androidDeviceExamplesVerified=true`, which skips only the already-verified device run. Its
checkbox "Skip the iOS simulator examples" adds `-Psignum.docs.skipIosSimulatorExamples=true`, which also skips the
iOS simulator run: linking the iOS test binaries is the slowest part of the build, and Test Everything has run the same
examples for the PR. Don't pass any of these flags locally.

### Building the Manual Locally

```shell
python3 -m venv ~/.venvs/mkdocs && ~/.venvs/mkdocs/bin/pip install 'mkdocs-material[imaging]==9.5.40'
brew install cairo freetype libffi libjpeg libpng zlib   # for social cards (imaging)
export MKDOCS=~/.venvs/mkdocs/bin/mkdocs DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib
./gradlew mkDocsBuild          # full build, as in CI
(cd docs && $MKDOCS serve)     # live preview, after one mkDocsPrepare
```

For text-only changes, after one `mkDocsPrepare`, running `python3 -I docs/tools/check_docs_snippets.py --strict` and
`mkdocs build --strict` in `docs/` is enough.

### Writing Style

The manual reads as one voice. Before editing a page, read it and one or two neighbouring pages.

The voice is that of the people who built _Signum_, explaining it to a colleague: "we" for the authors, "you" for the
reader. It is opinionated where we have an opinion, and it says why. The base is plain prose, neither a
specification nor a show. Two examples of the difference:

* Flat: "Registering providers after startup is supported on a best-effort basis." Ours: "So yes, you can register
  providers after startup. Please don't. Late registration works on a best-effort basis only."
* Flat: "The Secure Enclave supports the following algorithms: P-256, ML-DSA-65, ML-DSA-87." Ours: "Officially,
  P-256 for EC keys, plus ML-DSA-65 and ML-DSA-87 on iOS 26 and later. That's it."

The rules:

* **Tone:** direct and confident. Short paragraphs (1–4 sentences), one idea each, active voice ("_Supreme_ generates
  the nonce", not "a nonce is generated").
* **Wit is rare and earned.** A wry remark belongs where a platform quirk or a design choice earns it, about one per
  section at most ("P-256, and that's it."). Playful example data is welcome. Wit never obscures a fact, never
  replaces an explanation, and never makes an unbacked claim ("the best", "in the known universe"). Emoji and
  "magic" are out; "just works" may appear once in the whole manual.
* **No stock phrases.** Formulaic emphasis reads as filler: "and nothing else", "not a byte more", "the very same",
  "exactly" where nothing is measured, "fare well/worse", "for good", "is gone", staccato triplets ("Overwrite it,
  reuse it, drop it."). Say the fact plainly instead ("`coseKey` only sets the key type, curve and coordinates").
* **Contractions** belong to the voice's asides, imperatives and punchlines ("That's it.", "Please don't.",
  "Don't re-encode the protected header"). Explanations and statements of fact spell them out ("does not", "cannot",
  "is not").
* **Lead with the point.** A section opens with what the reader gets or can do, then shows how. Explain the reasoning
  behind design decisions and trade-offs ("we keep the signature input because you need it again to serialize").
* **Be honest about limits.** Name what a platform cannot do and what _Signum_ does about it, plainly ("iOS has no key
  attestation, so we build one on App Attest").
* **Warnings** carry a descriptive title that states the pitfall (`!!! warning "The Secure Enclave knows few
  algorithms"`), not the bare admonition type. The body says what goes wrong and what to do instead. Bold marks the
  single thing a reader must not miss, at most once per paragraph. Exclamation marks are rare.
* **Annotations** (the numbered lists under code) say what a line does and why, in one or two sentences. They do not
  repeat the code in words.
* **Avoid:** "simply", "just" as a minimizer, "straightforward", "it is possible to", "note that", "as can be seen",
  "utilize", "in order to", and "here" or "click here" as link text: a link names its target. No dates ("as of 2025")
  and no "currently" for things that are not about to change.
* **Spelling:** British English with Oxford `-ize` (initialize, serialization; but behaviour, colour, licence as a
  noun, analyse). Never respell identifiers, product names or spec titles.
* **Names:** module names in italics in prose: _Supreme_, _Indispensable_, _Indispensable PKIX_, _Indispensable
  Josef_, _Indispensable Cosef_. _Warden Supreme_ in full. awesn1 in lower case. Identifiers always in backticks.
  kotlinx.serialization in full in prose, never "kotlinx" alone. An admonition about it may introduce
  "kotlinx.serialization (kxs)" at its first mention and use kxs for the rest of that admonition.
* **Terminology:** *semantic class*, *representation*, *wire model*, *platform type*, as defined in
  [Semantic Data Classes vs. Representations](docs/docs/indispensable.md#semantic-data-classes-vs-representations).
  Providers are qualified by what they contribute: *semantic type provider*, *representation provider*,
  *operation provider* and *platform mapping provider*, as defined in the [Terminology](docs/docs/extensibility.md#terminology)
  section of the extensibility page. An unqualified *provider* can be any combination of these.
* **Headings** in Title Case (with lower-case short words: "Using it in your Projects"). Renaming a heading changes
  its anchor, so check incoming links.
* **Admonitions:** `tip` (pointers, recommended practice), `note`, `info` (background), `warning` (pitfalls,
  platform limits), `danger` (insecure demonstration code), `bug` (platform bugs), `abstract` (folded reference
  material, see below). `inline end` variants sit directly before the fence they accompany. An admonition body is no
  wall of text: past three sentences, split it into short paragraphs or a list.
* **Folded reference material:** exhaustive tables that a reader looks things up in rather than reads (every rename,
  every moved package, every changed function) go into a collapsed `??? abstract` admonition. A short visible summary
  precedes it, naming the changes most readers will meet, so that the page reads well with every box closed. The
  title says what is inside ("Every moved type, from its old package to its new one"), never "Full list" or
  "Details".
* **Table layout:** a table whose first column carries the content and whose other columns are short goes inside
  `<div class="sg-table-fill" markdown>`, which stretches it to the content width and gives the first column the
  extra space. `<div class="sg-nowrap-code" markdown>` keeps code in table cells from breaking mid-word.
* **Links:** relative Markdown links between pages (`features.md#built-in-algorithms`), and
  `dokka/<module>/index.html`-relative links into the API docs. Both must resolve under `--strict`.
* **Present tense** for current behaviour; past tense only for legacy behaviour in the migration guide.
* Theme: the site is dark only (`asp-dark` in `docs/mkdocs.yml`); there is no light scheme. Styles are in
  `docs/docs/stylesheets/extra.css`. Headings, tabs, navigation and buttons use Play (bundled in `docs/docs/fonts`,
  SIL Open Font License), body text Roboto, code Fantasque. Keep it flat: rounded corners, no shadows, glows or
  gradients. A top-level heading gets a rounded underline unless the page opens with a module logo.
  A page may open with one lead paragraph, marked `{ .sg-lead }`, set slightly larger. Long introductions are split
  under `###` headings rather than packed into bold-led paragraphs.
* Every new page needs a hand-made social card (1280 x 640), `docs/docs/assets/images/social/<page>.png`. Without one,
  it gets a generated card in the theme's default look. `docs/tools/social_cards_hook.py` puts the hand-made cards in place
  during the MkDocs build, so that they also survive the rebuild by `mike deploy`, whatever the social plugin's version.
* The landing page `docs/docs/index.md` is not in the nav. It hides navigation and table of contents and loads
  `docs/docs/stylesheets/landing.css`. The manual starts at `overview.md`.

### Checklist for a Pull Request

* [ ] `CHANGELOG.md` entry under `## NEXT` for every user-visible change.
* [ ] New or changed API has KDoc.
* [ ] Affected manual pages are updated; new code shown in the manual comes from example regions.
* [ ] `./gradlew :<module>:docsExamplesJvmTest` for every touched module, and `checkDocsSnippets` passes.
* [ ] Breaking changes are covered in the migration guide.

## Release Process

Both `main` and `development` are branch-protected against direct commits.
When finalizing a new release version (with `main` catching up to `development`), proceed as follows.
If any of these steps fail unexpectedly, please consult with your fellow developers instead of making potentially-breaking changes to the Git tree.

1. Create a new feature pull request against `development`, which updates `CHANGELOG.md` (removing the "NEXT" marker) and `gradle.properties` (to the release version).
2. Merge this pull request as usual.
3. Create a pull request from `development` against `main`. **Do not merge this pull request using the GitHub UI**, since doing so [breaks](https://stackoverflow.com/questions/60597400/how-to-do-a-fast-forward-merge-on-github) the linear relationship between `main` and `development`.
4. Once this pull request has been approved, **manually** merge it:
```shell
# make sure your local copy of the remote state is up-to-date
git fetch origin

# switch to your local main branch
git checkout main

# make sure your local main branch matches the remote main branch
git reset --hard origin/main 

# update your local main branch to the development branch without creating a merge commit
git merge --ff-only origin/development

# push your local main branch to the remote
git push origin main
```
5. GitHub recognizes that your push is closing the pull request that you created, and will permit it despite the branch protection rule.
6. Create a new tag for the release
7. Publish the release, then the manual with "Publish Pages" (see [Publishing](#publishing))
8. Create a new feature pull request against `development`, which adds the next snapshot version to `CHANGELOG.md` and `gradle.properties`.
9. Merge this pull request as usual.

### Creating a New Release

Create a release branch and do the usual commits, i.e. setting the version number and so on. Push it to Github. Run the workflow "Build iOS Framework", and attach the artefacts to the release info page on GitHub. Use the link from there to update the [Swift Package](https://github.com/a-sit-plus/swift-package-signum), modifying `Package.swift` and entering the URLs. The checksum is the output of `sha256sum *framework.zip`.

## Publishing

"Publish Indispensable" publishes the data modules, `indispensable-mldsa` and the bridges `josef-mldsa` and
`cosef-mldsa` (after their carriers) included; "Publish Supreme" publishes
`supreme` and `supreme-mldsa`, which depend on the Indispensable version in `gradle.properties`, so publish
Indispensable first. "Publish" publishes everything, Indispensable first. All three publish one module per Gradle run,
each into its own staging repository, as awesn1 does. Published `javadoc` jars only contain a README that links to the
hosted API docs, so publishing never runs Dokka.

None of them publishes the manual. Run "Publish Pages" by hand afterwards: it asks for the documentation version
(for example `4.0.0-alpha`) and whether that version becomes `latest`, the version the site opens with. Leave
`latest` unticked for a version that should not replace the current one, such as a pre-release. Tick "Skip the iOS
simulator examples" to save the long iOS link when Test Everything has passed for the commit.

`gradle.properties` holds three versions: `indispensableVersion` for the data modules, `supremeVersion` for
`supreme`, and `mldsaVersion` for `indispensable-mldsa`, `supreme-mldsa`, `josef-mldsa` and `cosef-mldsa`. A module selects its version
family in the convention plugin (`signumConventions { versionFamily = VersionFamily.MLDSA }`; `supreme = true` is a
shorthand for `VersionFamily.SUPREME`; the default is `VersionFamily.INDISPENSABLE`). The ML-DSA modules therefore
publish under `mldsaVersion`, with dependencies on `indispensable`, `indispensable-josef`, `indispensable-cosef` and
`supreme` at their own versions. Through modulator,
`indispensable-josef` and `indispensable-cosef` announce their bridge in their Gradle module metadata. The publish dry
run checks all of this with `.github/scripts/check-mldsa-publications.py`.

Create a GPG key with `gpg --gen-key`, and export it with `gpg --keyring secring.gpg --export-secret-keys > ~/.gnupg/secring.gpg`. Be sure to publish it with `gpg --keyserver keyserver.ubuntu.com --send-keys <your-key-id>`. See also the information in the [Gradle docs](https://docs.gradle.org/current/userguide/signing_plugin.html).

Create a user token for your Nexus account on <https://s01.oss.sonatype.org/> (in your profile) to use as `sonatypeUsername` and `sonatypePassword`.

Configure your `~/.gradle/gradle.properties`:

```properties
signing.keyId=<last-8-chars>
signing.password=<private-key-password>
signing.secretKeyRingFile=<path-of-your-secring>
sonatypeUsername=<user-token-name>
sonatypePassword=<user-token-password>
```

To run the pipeline from GitHub, export your GPG key with `gpg --export-secret-keys --armor <keyid> | tee <keyid>.asc` and set the following environment variables:

```shell
ORG_GRADLE_PROJECT_signingKeyId=<last-8-chars>
ORG_GRADLE_PROJECT_signingKey=<ascii-armored-key>
ORG_GRADLE_PROJECT_signingPassword=<private-key-password>
ORG_GRADLE_PROJECT_sonatypeUsername=<user-token-name>
ORG_GRADLE_PROJECT_sonatypePassword=<user-token-password>
```

Actually, these environment variables are read from the repository secrets configured on Github.

Publish with:

```shell
./gradlew clean publishToSonatype
```

To also release the artifacts to Maven Central run:

```shell
./gradlew clean publishToSonatype closeAndReleaseSonatypeStagingRepository
```

To publish locally for testing, one can skip the signing tasks:

```shell
./gradlew clean publishToMavenLocal -x signJvmPublication -x signKotlinMultiplatformPublication -x signIosArm64Publication -x signIosSimulatorArm64Publication -x signIosX64Publication
```

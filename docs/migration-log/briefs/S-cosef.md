# S-cosef brief: `indispensable-cosef.md` and COSE examples

> Self-contained: read this file completely, then only the files it names. If anything here conflicts with
> `DOCS_MIGRATION_PLAN.md`, the plan wins: stop and ask the orchestrator through the *Requests* section of your log.

## 0. Context

* Signum is a Kotlin Multiplatform crypto/PKI library. Its manual (`docs/docs/**`, mkdocs-material) is outdated. The
  migration rewrites it so that **every code sample is included from compiled, executed and asserted test code**.
* **No verbatim code in the manual (D-2):** fences contain only `--8<-- "at/asitplus/signum/examples/…:<region-id>"`
  include lines. Regions live in test sources under the package `at.asitplus.signum.examples.<module>`.
* Work in your own git worktree on branch `docs/overhaul-S-cosef`, created from the current `docs/overhaul` HEAD
  (the orchestrator usually creates it; otherwise:
  `git worktree add ../signum-wt-S-cosef -b docs/overhaul-S-cosef docs/overhaul`). Never commit to other branches.
* `docs/overhaul` is based on the library branch `fix/providerizedEnum-review` @ `8ab652651`. That source code is the
  only source of truth (D-1).
* The orchestrator merges your branch at each gate (G1 after Phase 1, G2 after Phase 2, G3 after Phase 3).

## 1. Goal and definition of done

* **Phase 1:** capability inventory, stale-claim list, semantic types ↔ representations table and catalogue check;
  the `:supreme` test-dependency request filed. **Done when** E7, E8 and every `cose-*` entry are verified or flagged.
* **Phase 2:** E7, E8 and every `cose-*` region, green on JVM, iOS simulator and pixelAVD.
* **Phase 3:** `docs/docs/indispensable-cosef.md` (currently 28 lines) written out. **Done when** a strict mkdocs build of
  the page passes and the checker reports no violations for it.

## 2. Files you own / may request / must never touch

From plan §4.1 (verbatim):

| Agent    | Pages owned | Code owned | May request (via log) |
|----------|-------------|------------|-----------------------|
| S-cosef  | `indispensable-cosef.md` | `indispensable-cosef/src/*Test/kotlin/at/asitplus/signum/examples/cosef/**` | `:supreme` test dep |

**Must never touch:**
* `*Main` source sets of any module (no library code changes; defects go to the log, see §8).
* Shared files owned by the orchestrator: `docs/mkdocs.yml`, `docs/tools/**`, `docs/migration-log/README.md`,
  `CHANGELOG.md`, every `build.gradle.kts`, `settings.gradle.kts`, `buildlogic/**`, `.github/workflows/**`.
  Request changes (test dependencies, `pymdownx.snippets.base_path` entries, `nav`) in your log's *Requests*.
* Other agents' pages and example directories (plan §4.1).
* `DOCS_MIGRATION_PLAN.md`, `DOCS_ORCHESTRATOR_BRIEF.md`, other agents' logs and snapshots.
* The user's untracked files: `.codex/`, `repo/`, `review/`, `buildlogic/gradle.properties`, `demoapp/main.json`, `demoapp/composeApp/src/jvmMain/.../App.jvm.kt`, `docs/.cache/`, `docs/provider-opening/`, `docs/OVERHAUL_PLAN.md`, `mergeplan.md`, and every `*_PLAN.md` other than `DOCS_MIGRATION_PLAN.md`. Never read those plan files for guidance either.

## 3. Settled inputs you implement

Lists are **settled**: verify each entry or flag it `not feasible`; never add, drop or redesign.

**Examples (plan §5.1, verbatim):**

| # | Example | Content | Owner | Status |
|---|---------|---------|-------|--------|
| E7 | **COSE_Sign1 as a CWT** | CBOR payload, CWT claims and `x5chain` in the protected header; sign, serialize, verify. Shows that received protected-header bytes are retained for verification. | S-cosef | settled |
| E8 | **COSE_Mac0** | Same flow with an HMAC key. | S-cosef | settled |

**General-documentation snippets (plan §5.1.1, verbatim):**

**`indispensable-cosef.md`** (S-cosef)

| Section | Snippets |
|---|---|
| COSE_Key | `cose-key-{from-key,to-key,symmetric}` |
| Algorithm mapping | `cose-alg-mapping` |
| COSE_Sign1 | `cose-sign1-{prepare,create,verify}` (E7 adds CWT) |
| Headers | `cose-header-{x5chain,x5t,crit}` |
| Protected-header retention | `cose-raw-protected-header` |
| COSE_Mac0 | none here; E8 covers it |

Decisions behind this list (user, 2026-11-30): **G-1** tiny runnable custom validator; **G-2** keep minimal general
snippets even where an example goes deeper; **G-3** attestation request and read only; **G-4** explicit-nonce API
mentioned, no snippet; **G-5** HPKE base mode only; **G-6** one annotated key-generation snippet per platform tab.

**Extensibility row you write about (plan §2.1, verbatim):**

| Area | Extensible by a custom provider? | Hooks (interfaces) | Dispatch evidence |
|------|----------------------------------|--------------------|-------------------|
| COSE (`indispensable-cosef`) | **no**: `CoseAlgorithm` is a sealed interface, external curves are rejected by COSE mapping | — | `CoseAlgorithm.kt`, `ExternalCurveInitializationTest.kt` |

**Representation scope (plan §5.3.1, verbatim excerpts):**

| S5 | JWK/COSE_Key and JCA/SecKey conversions exist but retain no source | `JcaExtensions.kt` (no `decodeFrom`), josef/cosef `SourceRepresentationIsolationTest` | — |
| S13 | JOSE/COSE decoding does not write the semantic source slot | josef/cosef `SourceRepresentationIsolationTest` | — |
| S14 | JOSE/COSE keep received bytes in their own wire models (`JwsRaw`/`.Raw`, `CoseBytes.rawProtectedHeader`) so signatures verify over what was received | josef `JwsVerifierTest`, cosef `CoseProtectedHeaderVerificationTest` | — |

**Rejected example topics (plan §5.1, verbatim; must not reappear):**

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

## 4. Rules (inlined from the plan)

| ID | Decision |
|----|----------|
| D-1  | The **source code on this branch is the only source of truth**. Main sources are authoritative for API. Test sources are authoritative for behaviour. Existing docs are authoritative only for *wording and tone*. |
| D-2  | **No verbatim code in the manual.** The only exceptions are inline identifiers in prose (`` `CryptoPublicKey` ``, `` `Signer.sign()` ``) and Maven coordinates written as inline code in prose or tables. Every fenced block contains only `--8<--` includes. This also covers Gradle, Swift, plist and manifest snippets: drop them, write the content as prose or a table, or include them from a real file that CI builds (e.g. the showcase app's `Info.plist`/`AndroidManifest.xml`). The only fence outside the manual is the README's generated `readme-slice` (D-12). |
| D-3  | Assertions live **outside** the included regions, in the same test, right after the region's end marker. |
| D-4  | Examples live in the **test sources of the owning module**. Each module has its own package, `at.asitplus.signum.examples.<module>`. Common code goes in `commonTest`. JCA-specific code goes in `jvmTest`, iOS-specific code in `iosTest`, and Android-specific code in `androidDeviceTest`. Cross-module examples go in the module that already has every needed test dependency (e.g. pkix and josef tests already depend on `:supreme`). Adding a *test-only* project dependency is allowed when it's needed and must be logged. Example agents never edit `*Main` sources. |
| D-5  | The docs build **runs** all examples on three targets: **JVM**, **iOS simulator** and **Android device**. The Android device target is the Gradle managed device `pixelAVD` (Pixel 9 Pro, API 35, `aosp-atd`, defined in `buildlogic/…/SignumConventionsPlugin.kt`) via `pixelAVDAndroidDeviceTest`. `commonTest` is part of the device-test source-set tree, so common examples run on Android as well. **An example is done only once it's green on all three.** The docs build does **not** run the full test suites. Locally, `./gradlew mkDocsBuild` on a Mac runs everything. For CI, see §3.5. |
| D-9  | **Semantic data classes vs. representations** is explained once, precisely, in `indispensable.md`. `index.md` summarises it, and every module page lists its own semantic types and their representations. All of these cross-reference `extensibility.md#representations-and-encoding`. |
| D-10 | **Wording:** keep the existing wording. Allowed light polish: shorter overly long sentences, consistent British English in **Oxford spelling** (`-ize`/`-ization` kept, but `behaviour`, `colour`, `licence` (noun), `centre`; decided 2026-11-30, Q-6) **in prose only**. Identifiers, library names and API terms (`kotlinx.serialization`, `Serializer`, `initialize()`) are never respelled. Anything beyond that goes in the agent's *Wording changes beyond polish* log section for the user to review (§7). The tongue-in-cheek tone is kept but only sprinkled: no more than about one wink per page section, never in reference tables. |
| D-13 | **Warden → Warden Supreme** everywhere (<https://a-sit-plus.github.io/warden-supreme/>). Old WARDEN repo links go. |
| D-16 | Nothing is pushed or published. Subagents commit only on their own worktree branches. The orchestrator merges into `docs/overhaul`, which is based on `fix/providerizedEnum-review` (`8ab652651` at handover). Existing untracked files in the main checkout are never touched. |
| D-8  | Every module page gets the **extensibility admonition** right after its overview and *Using it in your Projects* (coordinates) section. The exact text is fixed in §5.3. |
| D-11 | Release naming: coordinates in the manual use **Indispensable 4.0.0 / Supreme 1.0.0**. The CHANGELOG heading stays `## NEXT`. Don't change project versions in Gradle. |
| D-17 | **Examples show creation, not validation, and no hand-assembled protocols** (user, 2026-11-30). Certificate chains are only *created* in examples. `indispensable-pkix.md` describes the `CertificateValidator`/`CertificateChainValidator` interfaces as extension points, illustrated by one tiny, runnable custom `CertificateValidator` in the general docs (user, 2026-11-30). That is an interface demo, not a chain-validation example. No example may compose primitives into a protocol a user could copy instead of a vetted construction: no ECDH+KDF+AEAD, no envelope encryption or key wrapping (CMS), no hand-written KDF chains for JOSE. The settled catalogue is in §5.1. |
| D-18 | **Document exactly what a custom provider can and cannot extend in this release** (user, 2026-11-30). The verified matrix in §2.1 is the factual base, and docs must not claim more or less than it. Full providerization of the "not extensible" rows is planned, but **not** part of the release these docs target. Docs say so plainly, without promising a version. Where it appears: the matrix as a table in `extensibility.md` (a *What can be extended* section, plus *Current limitations* for the "no" rows; the existing *Encryption and key agreement* section must be reworded, not just annotated); one limitation line in the extensibility admonition of affected module pages (§5.3); an extensibility row/column in `features.md`; E11 stays within X.509/ASN.1. |

**Region rules (plan §3.1–3.2, binding):**
* Package `at.asitplus.signum.examples.<module>`; the `package` declaration must match (selection is by package,
  not directory). Platform files use the same package in their platform source set.
* File names: `<Topic>Examples.kt` for general-documentation snippets, `<UseCase>Example.kt` for `examples.md`
  workflows. File names are unique across the repo. One top-level TestBalloon suite per file, named like the file
  (`val CertificateChainExample by testSuite { … }`).
* Region IDs: `<module>-<topic>-<detail>` in kebab case, globally unique. Markers: `// --8<-- [start:id]` /
  `// --8<-- [end:id]`. Nest regions only when both are referenced.
* Regions contain only code a user would actually write: no test scaffolding, assertions, `println`, `!!` as a
  shortcut, `TODO`, `@Suppress` or placeholder ellipses.
* Assertions go **after** `[end:…]` in the same test (D-3). Every behavioural region is executed and asserted.
  Declaration-only regions are exercised by a test that uses them.
* Annotations: `/* (n)! */` markers inside the region; the numbered list goes directly after the fence on the
  page. Marker count = list length (the checker enforces it). Annotation text lives on the page.
* Required opt-ins (`@OptIn(...)`) are visible in the region or stated in the prose.
* Deterministic: fixed clocks/instants and test vectors, temporary keystores, platform keys deleted in a `finally`
  or teardown. No network. No dependence on the host trust store.
* Every region is used by at least one page.

**Style essentials (from `docs/migration-log/STYLE_GUIDE.md`, binding):**
* Edit existing correct prose **in place**; keep the existing voice (direct, informal, confident; second person for
  instructions, "we" for the authors), exclamation marks, bold warnings, `&rarr;` pointer bullets, short paragraphs,
  Title Case headings with lower-case *it*/*in*/*your* ("Using it in your Projects"). Keep existing headings where
  the topic still exists (anchors are linked from elsewhere).
* Names: `_Supreme_`, `_Indispensable_`, `_Indispensable Josef_`, `_Indispensable Cosef_`, `_Indispensable PKIX_`
  (italic); awesn1 in lower case (*Awesome Syntax Notation 1 (awesn1)* on first mention per page); _Warden Supreme_.
  Identifiers always as inline code and never respelled. Coordinates inline or in a table, never as a fence.
* Admonition vocabulary only: `!!! tip`, `!!! warning`, `!!! note`, `!!! info`, `!!! bug`, `!!! abstract`
  (with `inline end` where it sits next to a listing). No new types without logging them.
* **Oxford spelling** in prose: keep `-ize`/`-ization` (initialize, serialization), but `-yse` (analyse), `-our`
  (behaviour, colour), `-re` (centre), `licence` (noun)/`license` (verb), `-ll-` (modelling, labelled), `defence`.
  Respell the few existing `-ise` forms to `-ize`. Never respell identifiers, library/product names, RFC titles or quotes.
* Tongue in cheek: **at most about one wink per section**; never in tables, reference lists, warnings or
  security-relevant statements. Keep existing winks if their statement is still true.
* **Light polish (no logging):** splitting sentences over ~35 words, removing a redundant clause, spelling/typos/
  grammar, fixing a fact with the smallest wording change (fact goes in *API facts*), replacing a fence with an
  include plus its annotation list. **Everything else** (rewording correct sentences, reordering or merging
  sections, new tone, adding/removing jokes, new intros longer than two sentences) goes into *Wording changes
  beyond polish* as page → before → after → reason.

## 5. Steps

### Phase 1: sweep and catalogue check

Produce in your main log (one snapshot per deliverable):
* **Capability inventory:** each public capability of your module(s) → the test file(s) that exercise it → the
  target(s) covered.
* **Stale-claim list:** every statement on your page(s) checked as `correct` / `outdated` / `wrong` /
  `removed API`, each with evidence (`path:line`).
* **Semantic types ↔ representations table** for your module, with a **"retains source"** column (yes only for
  `indispensable`/`indispensable-pkix` ASN.1 representations; JWK, COSE_Key and platform types never retain a source).
* **Catalogue check:** for every settled entry you own (§3), confirm the API and behaviour in sources and tests
  (`path:line`, target source set, the test the snippet will be derived from) or flag it `not feasible` with
  evidence. Never add, drop or redesign entries.

Test sources to sweep (plan §5.1, verbatim; `find` the rest):

* **S-cosef**: `CoseSerializationTest`, `CoseHeaderSerializationTest`, `CoseKeySerializationTest`,
  `CoseProtectedHeaderVerificationTest`, `CoseEqualsTest`, `CborNumericDate*`, `ConversionTests`, `ByteStringWrapperTest`.

1. **First**, file a *Request* for `:supreme` as a **test-only** dependency of `indispensable-cosef` (signing
   examples need Supreme's in-memory signers; plan §4.1 lists it). You don't edit build files. Done means: request
   filed and snapshotted.
2. Read all `indispensable-cosef` test sources and the public API in `indispensable-cosef/src/commonMain`
   (`CoseSigned`/`CoseMac` `create`/`deserialize`/`serialize`, `prepareCoseSignatureInput`/`prepareCoseMacInput`,
   `CoseHeader` incl. `certificateChain`/x5chain, `certificateHash` (x5t), `certificateUrl` (x5u), `cwtClaims`, crit,
   `CoseBytes.rawProtectedHeader`, `CoseKey`/`toCoseKey`, `CborWebToken`, `CoseAlgorithm`). Done means: capability
   inventory logged.
3. Stale-claim list for `docs/docs/indispensable-cosef.md`. Done means: logged.
4. Semantic types ↔ representations table (COSE_Key retains no source, S5/S13). Done means: logged.
5. Catalogue check for E7, E8 and every `cose-*` entry. Done means: each verified or flagged.
6. Snapshot after each step; G1 waits for the orchestrator.

### Phase 2: examples (after the orchestrator has added the test dependency)

7. Write the regions in `indispensable-cosef/src/commonTest/kotlin/at/asitplus/signum/examples/cosef/` (use `jvmTest`
   only for genuinely JVM-only code). Suggested files: `CwtSign1Example.kt` (E7), `CoseMac0Example.kt` (E8),
   `CoseExamples.kt` (general `cose-*`). E7 must assert that verification uses the **received** protected-header
   bytes (e.g. a differently encoded but equivalent protected header still verifies after a round trip). Verification
   failures assert `InvalidSignature`. Request `base_path` entries for the source roots you use. Done means: files compile.
8. Run:
```bash
./gradlew :indispensable-cosef:docsExamplesJvmTest
./gradlew :indispensable-cosef:docsExamplesIosSimulatorArm64Test        # with the device lock (§6)
./gradlew :indispensable-cosef:docsExamplesPixelAVDAndroidDeviceTest    # with the device lock (§6)
```
   Then once, separately: `./gradlew :indispensable-cosef:jvmTest`. Done means: all green on every declared target;
   log commands and region inventory.

### Phase 3: the page

9. Write out `docs/docs/indispensable-cosef.md` (keep its existing title, banner and coordinates wording).
   Page structure (plan §5.3, verbatim):

* **Structure of each module page:** banner/badge → title → overview bullets → *Using it in your Projects*
  (coordinates as inline code/table, D-2) → **extensibility admonition** → *Semantic types and representations*
  (table from Phase 1 plus a one-paragraph link to `indispensable.md#…` and `extensibility.md#representations-and-encoding`)
  → general documentation (platform tabs where needed) → links to the relevant `examples.md` sections.

   Extensibility admonition (fixed text; you only fill in `<what>`, and the limitation line where required):

  ```
  !!! tip "Extensible by design"
      Signum is open for extension: third-party libraries can add <what> that integrate with the rest of Signum just like the built-ins do.
      See [Extensibility](extensibility.md) for how this works, and the [cursory signature scheme](examples.md#bring-your-own-signature-scheme) for a complete walkthrough.
      <limitation line, only on affected pages (D-18), e.g.: "Symmetric and asymmetric encryption, HPKE, and key-agreement schemes other than ECDH cannot yet be extended by custom providers; see [current limitations](extensibility.md#current-limitations).">
  ```

  Affected pages and their limitation line (§2.1 "no" rows): `supreme.md` (symmetric/asymmetric encryption, HPKE,
  non-ECDH key agreement), `indispensable.md` (the corresponding encryption/agreement types), `indispensable-josef.md`
  (JOSE algorithms are a closed set), `indispensable-cosef.md` (COSE algorithms are a closed set).

   Suggested `<what>` for `indispensable-cosef.md`: nothing COSE-specific in this release (COSE algorithms are a closed set); keep the generic sentence and let the limitation line say what is not extensible, or ask the orchestrator for different wording.
   Limitation line for this page: COSE algorithms are a closed set, e.g. "COSE algorithms (`CoseAlgorithm`) are a closed set in this release; see [current limitations](extensibility.md#current-limitations)."

   Done means: every section of §3 covered by includes plus annotations; COSE_Key retains no source; the
   protected-header retention (RFC 9052 §4.4 behaviour) explained with `cose-raw-protected-header`.
10. Check:
    ```bash
    python3 -I docs/tools/check_docs_snippets.py | grep -E 'indispensable-cosef|examples/cosef' || true
    ./gradlew --stop; source ~/pyenv/mkdocs-material/bin/activate; cd docs && mkdocs build --strict -d "$TMPDIR/site-S-cosef"
    ```
    Done means: no violations for your page/regions; strict build passes apart from issues logged against other pages.

## 6. Device-run lock

pixelAVD and the iOS simulator are shared by every worktree on this machine (one managed AVD, one simulator, one
Keychain). Serialize every device run:

```bash
until mkdir ~/.signum-docs-device.lock 2>/dev/null; do sleep 30; done
```
then run **one** `docsExamplesIosSimulatorArm64Test` or `docsExamplesPixelAVDAndroidDeviceTest` invocation, then
```bash
rmdir ~/.signum-docs-device.lock
```
Release the lock even when the run fails. JVM runs, the checker and mkdocs need no lock.

## 7. Logging and snapshots

**Main log:** `docs/migration-log/S-cosef.md`, on your branch. Append; never rewrite history. Anything that isn't in
the log counts as not done, and claims without evidence are rejected at the gate. Template:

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

**Snapshots:** after **every completed task** (one catalogue item, one region file, one page section, one gate fix),
and never mid-task, write `docs/migration-log/snapshots/S-cosef/<NNN>-<kebab-task>.md` (`NNN` zero-padded,
increasing) and overwrite `docs/migration-log/snapshots/S-cosef/LATEST.md` with a copy. Commit the snapshot
**together with** the work it describes, in one commit with the message `snapshot(S-cosef): <NNN> <task>`. The
working tree must be clean afterwards. Template (all fields required, no padding):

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

## 8. Stop and escalate when …

Write the issue under *Requests* (for the orchestrator) or *Defects found* (library bugs, with a minimal
reproducer), snapshot, and **stop that thread** (continue with independent work if there is any) when:
* an API named in your settled inputs doesn't exist or doesn't behave as described → flag the entry `not feasible`
  with `path:line` evidence; never redesign the entry yourself;
* an example doesn't pass on one of its targets after a reasonable fix inside your example code;
* a statement you are asked to write can't be evidenced in the source or tests;
* fixing something would need a `*Main` change (never make it yourself);
* you need a shared file changed (test dependency, `base_path`, `nav`, build logic, workflows);
* the docs-mode guard reports a target task as unavailable for your module;
* the `:supreme` test dependency has not been added when you reach Phase 2;
* the CWT claims or `x5chain` header API cannot express E7 as settled;
* the extensibility admonition's `<what>` cannot be filled truthfully for this page.

## 9. Gotchas

* TestBalloon filter patterns need a **trailing `*`** (`--tests "pkg.Suite*"`); without it, zero tests run and the
  task still passes.
* Example suites are selected by their **`package` declaration**, not their directory.
* **Docs mode** (any `docsExamples*`/`mkDocs*` task) filters all test tasks to `at.asitplus.signum.examples.*` and
  **refuses to run together with plain test tasks** (`jvmTest`, `jsNodeTest`, `iosSimulatorArm64Test`,
  `pixelAVDAndroidDeviceTest`, `allTests`, `check`). Run the full `jvmTest` in a separate invocation.
* The `docsExamples*` alias tasks exist only for modules that have an `examples` directory, and only after
  evaluation. Call them by name (`./gradlew :module:docsExamplesJvmTest`).
* The Gradle daemon keeps the PATH it started with. Before mkdocs work: `./gradlew --stop`, then
  `source ~/pyenv/mkdocs-material/bin/activate` (or `export MKDOCS=~/pyenv/mkdocs-material/bin/mkdocs`).
* `./gradlew mkDocsBuild` currently fails only on two pre-existing dead dokka links in `indispensable-asn1.md`
  (A-asn1 removes them in Phase 3). For page checks before then, run mkdocs directly:
  `cd docs && mkdocs build --strict -d "$TMPDIR/site-<agent-id>"`.
* `checkDocsSnippets` is in report-only mode until G4; you must still clear every violation on your own pages.
* Result files: JVM `build/test-results/jvmTest/TEST-suite_<fqcn>.xml`, iOS `build/test-results/iosSimulatorArm64Test/`,
  pixelAVD `build/outputs/androidTest-results/managedDevice/androidmain/pixelAVD/`. Check them to prove which suites ran.
* `indispensable-cosef` tests do **not** depend on `:supreme` today; Phase 2 depends on the orchestrator adding it.
* `CoseSigned`/`CoseMac` equality and serialization use the **received** protected-header bytes (`CoseBytes.rawProtectedHeader`), not a re-encoding; don't describe it otherwise.
* External curves are rejected by the COSE mapping (`extensibility-test/.../ExternalCurveInitializationTest.kt`).

## 10. Resume protocol

A new or switched model resumes like this, and only like this:
1. Read this brief completely.
2. Read `docs/migration-log/S-cosef.md` (your main log).
3. Read `docs/migration-log/snapshots/S-cosef/LATEST.md` and the files in its *Resume reading list*.
4. `git status` must be clean and `HEAD` must match the snapshot's *Branch / commit* line (+ the snapshot commit).
   If not, stop and report to the orchestrator.
5. Continue at *Next step*, and nowhere else.

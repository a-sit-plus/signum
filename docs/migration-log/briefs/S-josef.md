# S-josef brief: `indispensable-josef.md` and JOSE examples

> Self-contained: read this file completely, then only the files it names. If anything here conflicts with
> `DOCS_MIGRATION_PLAN.md`, the plan wins: stop and ask the orchestrator through the *Requests* section of your log.

## 0. Context

* Signum is a Kotlin Multiplatform crypto/PKI library. Its manual (`docs/docs/**`, mkdocs-material) is outdated. The
  migration rewrites it so that **every code sample is included from compiled, executed and asserted test code**.
* **No verbatim code in the manual (D-2):** fences contain only `--8<-- "at/asitplus/signum/examples/…:<region-id>"`
  include lines. Regions live in test sources under the package `at.asitplus.signum.examples.<module>`.
* Work in your own git worktree on branch `docs/overhaul-S-josef`, created from the current `docs/overhaul` HEAD
  (the orchestrator usually creates it; otherwise:
  `git worktree add ../signum-wt-S-josef -b docs/overhaul-S-josef docs/overhaul`). Never commit to other branches.
* `docs/overhaul` is based on the library branch `fix/providerizedEnum-review` @ `8ab652651`. That source code is the
  only source of truth (D-1).
* The orchestrator merges your branch at each gate (G1 after Phase 1, G2 after Phase 2, G3 after Phase 3).

## 1. Goal and definition of done

* **Phase 1:** capability inventory, stale-claim list, semantic types ↔ representations table and catalogue check.
  **Done when** E4–E6 and every `josef-*` entry are verified or flagged (including the `JsonWebKeySet` API for E6).
* **Phase 2:** E4, E5, E6 and every `josef-*` region, green on JVM, iOS simulator and pixelAVD.
* **Phase 3:** `docs/docs/indispensable-josef.md` rewritten. **Done when** a strict mkdocs build of the page passes
  and the checker reports no violations for it.

## 2. Files you own / may request / must never touch

From plan §4.1 (verbatim):

| Agent    | Pages owned | Code owned | May request (via log) |
|----------|-------------|------------|-----------------------|
| S-josef  | `indispensable-josef.md` | `indispensable-josef/src/*Test/kotlin/at/asitplus/signum/examples/josef/**` | test deps |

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
| E4 | **Issue and verify a JWT** | ES256 compact JWS, typed payload and custom header via `JwsSigner`, then verification. | S-josef | settled |
| E5 | **Multi-signer JWS** | Flattened/general JSON with two signers. Unprotected-header changes keep it valid, while payload or protected-header tampering fails (cf. `JwsVerifierTest`). | S-josef | settled |
| E6 | **JWKS and key rotation** | Publish a JWKS from Signum keys, use the RFC 7638 thumbprint as `kid`, select by `kid` and verify, reject an unknown `kid`. Phase 1 must confirm the `JsonWebKeySet` API. | S-josef | settled |
| E12 | ~~JWE~~ | **No JWE example** (Q-8 resolved). Josef models and parses JWEs (incl. `epk`/`apu`/`apv` and `HPKE-*` identifiers) but ships no JWE encryption flow. ECDH-ES needs the RFC 7518 Concat KDF, which lives in VC-K, not Signum. `indispensable-josef.md` describes exactly this scope. | S-josef | settled: dropped |

> **JWE wording for the docs:** describe exactly what ships: JWE modelling and parsing (headers incl.
> `epk`/`apu`/`apv`, `HPKE-*` identifiers), but **no JWE encryption flow**; ECDH-ES is **not supported**. Do **not**
> name other projects (the "VC-K" note above is internal background).

**General-documentation snippets (plan §5.1.1, verbatim):**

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

Decisions behind this list (user, 2026-11-30): **G-1** tiny runnable custom validator; **G-2** keep minimal general
snippets even where an example goes deeper; **G-3** attestation request and read only; **G-4** explicit-nonce API
mentioned, no snippet; **G-5** HPKE base mode only; **G-6** one annotated key-generation snippet per platform tab.

**Extensibility row you write about (plan §2.1, verbatim):**

| Area | Extensible by a custom provider? | Hooks (interfaces) | Dispatch evidence |
|------|----------------------------------|--------------------|-------------------|
| JOSE (`indispensable-josef`) | **no**: `JwsAlgorithm`/`JweAlgorithm` are sealed, `entries` are static closed sets, external curves are rejected by JWK mapping | — | `JwsAlgorithm.kt` ("static (closed) set"), `ExternalCurveInitializationTest.kt` |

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

* **S-josef**: every `Jws*`, `Jwk*`, `JsonWebKey*`, `Jwe*`, `NumericDate*`, `ConversionTest`, `JwsSignerTest`,
  `JwsVerifierTest`, `JwsCompactVectorTest`.

1. Read all `indispensable-josef` test sources and the public API in `indispensable-josef/src/commonMain` (`JwsSigner`,
   `JwsCompact`/`JwsFlattened`/`JwsGeneral` and their `.Raw` forms, `typed`, `toCompact`/`toFlattened`/`toGeneral`,
   `JwsHeader`/`JwsHeaderWrapped`, `JsonWebKey` incl. `jwkThumbprint`, `JsonWebKeySet`, `JwtPayload`, `JweEncrypted`,
   `JweHeader`, `JwsAlgorithm`/`JweAlgorithm`). Done means: capability inventory logged.
2. Stale-claim list for `docs/docs/indispensable-josef.md`. Removed API must be called out: `JwsSigned` (use
   `JwsCompact`), the monolithic `JwsHeader` implementation, `JsonWebToken` and the related JWT/attestation models
   (check the CHANGELOG's `## NEXT` and the source). Remove the page's *Migration* section in Phase 3 and describe
   current APIs in their corresponding sections. Done means: logged.
3. Semantic types ↔ representations table (JWK retains no source, S5/S13). Done means: logged.
4. Catalogue check for E4–E6 and every `josef-*` entry. Done means: each verified or flagged.
5. Snapshot after each step; G1 waits for the orchestrator.

### Phase 2: examples

6. Write the regions in `indispensable-josef/src/commonTest/kotlin/at/asitplus/signum/examples/josef/` (use `jvmTest`
   only for genuinely JVM-only code). Suggested files: `JwtExample.kt` (E4), `MultiSignerJwsExample.kt` (E5),
   `JwksRotationExample.kt` (E6), `JoseExamples.kt` (general `josef-*`). Verification failures assert
   `InvalidSignature` (`at.asitplus.signum.indispensable.sign.InvalidSignature`). Request `base_path` entries for the
   source roots you use. Done means: files compile.
7. Run:
```bash
./gradlew :indispensable-josef:docsExamplesJvmTest
./gradlew :indispensable-josef:docsExamplesIosSimulatorArm64Test        # with the device lock (§6)
./gradlew :indispensable-josef:docsExamplesPixelAVDAndroidDeviceTest    # with the device lock (§6)
```
   Then once, separately: `./gradlew :indispensable-josef:jvmTest`. Done means: all green on every declared target;
   log commands and region inventory.

### Phase 3: the page

8. Rewrite `docs/docs/indispensable-josef.md` in place.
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

   Suggested `<what>` for `indispensable-josef.md`: nothing JOSE-specific in this release (JOSE algorithms are a closed set); keep the generic sentence and let the limitation line say what is not extensible, or ask the orchestrator for different wording.
   Limitation line for this page: JOSE algorithms are a closed set, e.g. "JOSE algorithms (`JwsAlgorithm`, `JweAlgorithm`) are a closed set in this release; see [current limitations](extensibility.md#current-limitations)."

   Done means: every fence replaced by includes plus annotations; stale claims fixed; JWE scope stated as above; the
   semantic types ↔ representations table says JWK retains no source.
9. Check:
    ```bash
    python3 -I docs/tools/check_docs_snippets.py | grep -E 'indispensable-josef|examples/josef' || true
    ./gradlew --stop; source ~/pyenv/mkdocs-material/bin/activate; cd docs && mkdocs build --strict -d "$TMPDIR/site-S-josef"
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

**Main log:** `docs/migration-log/S-josef.md`, on your branch. Append; never rewrite history. Anything that isn't in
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
and never mid-task, write `docs/migration-log/snapshots/S-josef/<NNN>-<kebab-task>.md` (`NNN` zero-padded,
increasing) and overwrite `docs/migration-log/snapshots/S-josef/LATEST.md` with a copy. Commit the snapshot
**together with** the work it describes, in one commit with the message `snapshot(S-josef): <NNN> <task>`. The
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
* the `JsonWebKeySet` API cannot express E6 (publish, select by `kid`, reject unknown `kid`);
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
* `indispensable-josef` tests already depend on `:supreme`, so Supreme signers are available in examples.
* `JwsVerifierTest` shows the exact tamper semantics for E5: unprotected-header changes keep a flattened JWS valid; payload or protected-header changes fail.
* External curves are rejected by the JWK mapping (`extensibility-test/.../ExternalCurveInitializationTest.kt`); don't imply otherwise.

## 10. Resume protocol

A new or switched model resumes like this, and only like this:
1. Read this brief completely.
2. Read `docs/migration-log/S-josef.md` (your main log).
3. Read `docs/migration-log/snapshots/S-josef/LATEST.md` and the files in its *Resume reading list*.
4. `git status` must be clean and `HEAD` must match the snapshot's *Branch / commit* line (+ the snapshot commit).
   If not, stop and report to the orchestrator.
5. Continue at *Next step*, and nowhere else.

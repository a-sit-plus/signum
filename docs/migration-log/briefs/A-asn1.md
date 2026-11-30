# A-asn1 brief: awesn1 notice page (`indispensable-asn1.md`)

> Self-contained: read this file completely, then only the files it names. If anything here conflicts with
> `DOCS_MIGRATION_PLAN.md`, the plan wins: stop and ask the orchestrator through the *Requests* section of your log.

## 0. Context

* Signum is a Kotlin Multiplatform crypto/PKI library. Its manual (`docs/docs/**`, mkdocs-material) is outdated. The
  migration rewrites it so that **every code sample is included from compiled, executed and asserted test code**.
* **No verbatim code in the manual (D-2):** fences contain only `--8<-- "at/asitplus/signum/examples/…:<region-id>"`
  include lines. Regions live in test sources under the package `at.asitplus.signum.examples.<module>`.
* Work in your own git worktree on branch `docs/overhaul-A-asn1`, created from the current `docs/overhaul` HEAD
  (the orchestrator usually creates it; otherwise:
  `git worktree add ../signum-wt-A-asn1 -b docs/overhaul-A-asn1 docs/overhaul`). Never commit to other branches.
* `docs/overhaul` is based on the library branch `fix/providerizedEnum-review` @ `8ab652651`. That source code is the
  only source of truth (D-1).
* The orchestrator merges your branch at each gate (G1 after Phase 1, G2 after Phase 2, G3 after Phase 3).

## 1. Goal and definition of done

* **Phase 1:** a verified feature-comparison table (indispensable-asn1/indispensable-oids 3.26.0 → awesn1 0.10.1),
  the stale-claim list for the old page, and the list of ASN.1-engine passages on other pages that must go.
  **Done when** every 3.26.0 public declaration is mapped with evidence, `dropped` rows (if any) are escalated, and the
  removal list is filed as *Requests*.
* **Phase 2:** the three seam examples (`asn1-seam-tlv`, `asn1-seam-builder`, `asn1-seam-kxs`) in `Asn1Interop*`
  files. **Done when** they pass on JVM, iOS simulator and pixelAVD, and the region inventory is logged.
* **Phase 3:** `docs/docs/indispensable-asn1.md` rewritten to the settled spec, the two dead dokka links gone.
  **Done when** a strict mkdocs build of the page passes and the checker reports no violations for this page.

## 2. Files you own / may request / must never touch

From plan §4.1 (verbatim):

| Agent    | Pages owned | Code owned | May request (via log) |
|----------|-------------|------------|-----------------------|
| A-asn1   | `indispensable-asn1.md` | `indispensable/src/*Test/**/examples/core/Asn1Interop*` | removals in other pages (listed in the log, applied by the page owner) |

Concretely: `docs/docs/indispensable-asn1.md`; `indispensable/src/commonTest/kotlin/at/asitplus/signum/examples/core/Asn1Interop*.kt`
(package `at.asitplus.signum.examples.core`; use `jvmTest` only if a seam is genuinely JVM-only). The rest of
`examples/core/` belongs to S-core.

**Must never touch:**
* `*Main` source sets of any module (no library code changes; defects go to the log, see §8).
* Shared files owned by the orchestrator: `docs/mkdocs.yml`, `docs/tools/**`, `docs/migration-log/README.md`,
  `CHANGELOG.md`, every `build.gradle.kts`, `settings.gradle.kts`, `buildlogic/**`, `.github/workflows/**`.
  Request changes (test dependencies, `pymdownx.snippets.base_path` entries, `nav`) in your log's *Requests*.
* Other agents' pages and example directories (plan §4.1).
* `DOCS_MIGRATION_PLAN.md`, `DOCS_ORCHESTRATOR_BRIEF.md`, other agents' logs and snapshots.
* The user's untracked files: `.codex/`, `repo/`, `review/`, `buildlogic/gradle.properties`, `demoapp/main.json`, `demoapp/composeApp/src/jvmMain/.../App.jvm.kt`, `docs/.cache/`, `docs/provider-opening/`, `docs/OVERHAUL_PLAN.md`, `mergeplan.md`, and every `*_PLAN.md` other than `DOCS_MIGRATION_PLAN.md`. Never read those plan files for guidance either.

## 3. Settled inputs you implement

The spec and snippet list are **settled**. Verify every fact or flag it `not feasible`; never add, drop or redesign.

**Your snippets (plan §5.1.1, "Elsewhere", verbatim):**

* `indispensable-asn1.md` (A-asn1): `asn1-seam-tlv` (Signum object → `.asn1.toTlv()` → DER and back),
  `asn1-seam-builder` (awesn1 builder embedding a Signum public key), `asn1-seam-kxs` (`@Serializable` model with a
  Signum type, encoded through `Signum.Der`).

**Page spec (plan §5.3.2, verbatim):**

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

**Phase 1 task from plan §5.1 (verbatim; note the correction below):**

* **A-asn1**: get the public API of `indispensable-asn1` at **3.26.0** (`git show 3.26.0:indispensable-asn1/…`) and
  the 3.26.0 version of `indispensable-asn1.md`. Compare them against awesn1 **0.10.1** (the catalogue version),
  using `../awesn1` sources/docs for reading only. Produce the **feature-parity table**: indispensable-asn1
  feature → awesn1 equivalent (module, type, docs link) → status (`same`, `renamed`, `improved`, `moved to
  Signum`, `dropped`). **Any `dropped` row blocks G1** and goes to the user. Also list every ASN.1-engine
  passage on the other pages that has to go (index demo reel, `indispensable.md` *ASN.1 Engine Addons*, README),
  with a proposed replacement sentence.

> **Correction that wins over "using `../awesn1` sources/docs" above:** the comparison base is the awesn1 **0.10.1
> source jars** in `~/.gradle/caches/modules-2/files-2.1/at.asitplus.awesn1/*/0.10.1/`, **not** the local `../awesn1`
> checkout (0.11.0-SNAPSHOT). Use `../awesn1/docs` only to find candidate anchors, and verify anchors against the
> **published** docs at <https://a-sit-plus.github.io/awesn1/>.

**Admonition:** `indispensable-asn1.md` is a notice page, not a module page, so it does **not** get the extensibility
admonition (if you think it should, ask in *Requests*).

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
| D-6  | `indispensable-asn1.md` stays at its URL as a **notice page**: *ASN.1 is now handled by Awesome Syntax Notation 1 (awesn1)*, linking to <https://a-sit-plus.github.io/awesn1/>. It has a feature-parity table and a few compiled snippets *only where awesn1 meets Signum*. It doesn't replicate awesn1's own examples. It links to them instead. |
| D-7  | **No examples that Warden Supreme or awesn1 already cover.** The existing "Issuing Binding Certificates" attestation example is **deleted**. End-to-end attestation is Warden Supreme's job, and the docs link there. A CSR → certificate issuance example *without* attestation may stay as a pkix example if the sweep supports it. |
| D-11 | Release naming: coordinates in the manual use **Indispensable 4.0.0 / Supreme 1.0.0**. The CHANGELOG heading stays `## NEXT`. Don't change project versions in Gradle. |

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

### Phase 1: feature comparison and removals

1. Set up the comparison sources outside the repo:
   ```bash
   mkdir -p "$TMPDIR/awesn1-0.10.1" && cd "$TMPDIR/awesn1-0.10.1"
   for j in $(find ~/.gradle/caches/modules-2/files-2.1/at.asitplus.awesn1 -path '*/0.10.1/*' -name '*-0.10.1-sources.jar' \
       | grep -E '/(core|kxs|io|kxs-io|crypto|oids)/0.10.1/'); do d=$(basename "$j" -0.10.1-sources.jar); mkdir -p "$d"; unzip -qo "$j" -d "$d"; done
   ls
   ```
   Done means: `core`, `kxs`, `io`, `kxs-io`, `crypto` and `oids` sources are unpacked (log the list).
2. List the 3.26.0 surface:
   ```bash
   git ls-tree -r --name-only 3.26.0 -- indispensable-asn1/src/commonMain indispensable-oids/src/commonMain
   git show 3.26.0:docs/docs/indispensable-asn1.md > "$TMPDIR/asn1-page-3.26.0.md"
   ```
   For each file, `git show 3.26.0:<path>` and record every public top-level declaration (class, interface, object,
   function, extension, property). Done means: a complete declaration list in the log (file → declarations).
3. Map each declaration to awesn1 0.10.1 (grep the unpacked sources) with a status of `same`, `renamed`, `improved`,
   `moved to Signum` or `dropped`, plus the awesn1 module and type, and a published docs anchor. Group rows by the old
   page's headings: decoding, encoding, custom tagging, OIDs, integer, real, builder DSL, pretty-printing, PEM,
   known OIDs. Done means: every declaration has a row with evidence; **any `dropped` row is filed under *Requests* as
   a G1 blocker**.
4. Stale-claim list for the current `docs/docs/indispensable-asn1.md` (every statement → verdict → evidence).
   Done means: complete list in the log.
5. Removal list: find every ASN.1-engine passage on other pages and in the README (index demo reel "ASN.1 Parsing and
   Encoding"/"ASN.1 Builder DSL", `indispensable.md` *ASN.1 Engine Addons*, README ASN.1 sections, any `indispensable-asn1`
   mentions), each with a proposed replacement sentence pointing to awesn1. File them as *Requests* to the page owner
   (F-front for `index.md`/`README.md`, S-core for `indispensable.md`, S-ext for `extensibility.md`). Done means: list
   filed; you edit none of those pages.
6. Catalogue check for `asn1-seam-*`: confirm `.asn1.toTlv()`/`toDer()`/`fromAsn1(...)`, the awesn1 builder and
   `Signum.Der` with a `@Serializable` model exist and work as described (`path:line`). Done means: each seam verified or
   flagged.
7. Snapshot after each step; G1 waits for the orchestrator.

### Phase 2: seam examples

8. Write `indispensable/src/commonTest/kotlin/at/asitplus/signum/examples/core/Asn1InteropExamples.kt` (one suite,
   regions `asn1-seam-tlv`, `asn1-seam-builder`, `asn1-seam-kxs`; assertions after each region: round-trip equality,
   exact DER bytes where stable). Request a `base_path` entry if `indispensable/src/commonTest/kotlin` is not yet in
   `docs/mkdocs.yml` (it is, as of 2026-11-30). Done means: file compiles.
9. Run on all three targets:
```bash
./gradlew :indispensable:docsExamplesJvmTest
./gradlew :indispensable:docsExamplesIosSimulatorArm64Test        # with the device lock (§6)
./gradlew :indispensable:docsExamplesPixelAVDAndroidDeviceTest    # with the device lock (§6)
```
   Then once, separately: `./gradlew :indispensable:jvmTest`. Done means: all green; result files show your suite on
   each target; log the commands and the region inventory.

### Phase 3: the page

10. Rewrite `docs/docs/indispensable-asn1.md` to §5.3.2: notice → what changes → why awesn1 → comparison table →
    seam includes with annotations → further reading. Use the approved tone samples; exactly one wink on the page.
    Remove both dead links `dokka/indispensable-asn1/index.html` and
    `dokka/indispensable-asn1/at.asitplus.signum.indispensable.asn1.encoding/-asn1/index.html`. Leave versions as
    placeholders only if the orchestrator says so; otherwise take them from `gradle/libs.versions.toml`.
    Done means: page complete; the nav rename to "ASN.1 (awesn1)" is requested from the orchestrator.
11. Check:
    ```bash
    python3 -I docs/tools/check_docs_snippets.py | grep -E 'indispensable-asn1|Asn1Interop' || true
    ./gradlew --stop; source ~/pyenv/mkdocs-material/bin/activate; cd docs && mkdocs build --strict -d "$TMPDIR/site-A-asn1"
    ```
    Done means: no checker violation for your page or regions; mkdocs strict passes (or fails only on issues on other
    agents' pages, which you log).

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

**Main log:** `docs/migration-log/A-asn1.md`, on your branch. Append; never rewrite history. Anything that isn't in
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
and never mid-task, write `docs/migration-log/snapshots/A-asn1/<NNN>-<kebab-task>.md` (`NNN` zero-padded,
increasing) and overwrite `docs/migration-log/snapshots/A-asn1/LATEST.md` with a copy. Commit the snapshot
**together with** the work it describes, in one commit with the message `snapshot(A-asn1): <NNN> <task>`. The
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
* any 3.26.0 feature is `dropped` in awesn1 0.10.1 (G1 blocker);
* a published awesn1 docs anchor you need does not exist.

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
* Never compare against `../awesn1` (it is 0.11.0-SNAPSHOT; its newest tag is 0.9.0).
* There is no Maven relocation for `indispensable-asn1`/`indispensable-oids`: the page tells readers to swap coordinates; relocation is out of scope.
* `indispensable` already exposes awesn1 `crypto`, `oids` and `kxs-io` as `api` dependencies (`indispensable/build.gradle.kts:82-84`); verify before stating it.

## 10. Resume protocol

A new or switched model resumes like this, and only like this:
1. Read this brief completely.
2. Read `docs/migration-log/A-asn1.md` (your main log).
3. Read `docs/migration-log/snapshots/A-asn1/LATEST.md` and the files in its *Resume reading list*.
4. `git status` must be clean and `HEAD` must match the snapshot's *Branch / commit* line (+ the snapshot commit).
   If not, stop and report to the orchestrator.
5. Continue at *Next step*, and nowhere else.

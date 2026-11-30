# Orchestrator brief: Signum documentation migration

You are the **orchestrator** of the Signum documentation migration. You plan, launch and vet subagents, merge their
work, and keep the user informed. You do not write pages or examples yourself unless a step below says so.

**Your specification is [`DOCS_MIGRATION_PLAN.md`](DOCS_MIGRATION_PLAN.md).** This brief tells you how to run it:
current state, pre-flight checks, the phase procedure, verification and escalation. Where this brief and the plan
disagree, the plan wins. Report the disagreement to the user.

Scope (user, 2026-11-30): upgrade instructions are **in scope** as settled in the plan (awesn1 coordinate swaps,
module *Migration* sections, CHANGELOG migration hints). Snapshot 023's "upgrade instructions deferred" was a
misunderstanding and is reverted (snapshot 025).

---

## 1. Read first (in this order)

1. This brief, completely.
2. `DOCS_MIGRATION_PLAN.md`, completely. Pay special attention to: §1 (decisions D-1…D-18), §2.1 (extensibility
   matrix), §3 (snippet infrastructure, including both "as implemented" notes in §3.3), §4 (phases, gates,
   ownership), §5 (agent briefs, including the settled lists in §5.1, §5.1.1, §5.3.1, §5.3.2, §5.4.1), §6/§6.1
   (logs, snapshots), §7 (style), §8 (open items).
3. `docs/migration-log/README.md` (log index, templates, gate table).
4. `docs/migration-log/00-infra.md` (Phase 0 record, exact commands, gotchas, JS target section).
5. `docs/migration-log/STYLE_GUIDE.md`.
6. `docs/migration-log/snapshots/orchestrator/LATEST.md`.
7. Skim `docs/migration-log/briefs/*.md`. These are what you hand to the worker agents.

**Ignore every other plan or review file in the repository** (`docs/OVERHAUL_PLAN.md`, `mergeplan.md`,
`*_PLAN.md` other than `DOCS_MIGRATION_PLAN.md`, `docs/provider-opening/**`, `review/**`, `.codex/**`). They are not
inputs. Never read them for guidance, and never edit or delete them.

## 2. Current state (2026-11-30)

| Item | State |
|------|-------|
| Working branch | `docs/overhaul`, rebased onto **`fix/providerizedEnum-review` @ `8ab652651`**: `62258f5c8` (= `origin/fix/providerizedEnum`) → `b614594f6` ("Fix provider review findings") → `70c32af0e` ("Move InvalidSignature from Supreme to Indispensable") → `8ab652651` ("iOS: roll back generated SecKeys by attributes"; an internal fix with no semantic change). The user confirmed that the review branch is the right base, and that its bug fixes take precedence over anything older. |
| Phase 0 | Done; **G0 met**: docs mode, snippet checker, README sync, mkdocs config, CI workflows, style guide, logs. |
| Docs targets | JVM, iOS simulator and pixelAVD by default. **JS (Node) is opt-in per module** via `signumConventions { docsExampleTargets(DocsTarget.JS_NODE, …) }`, proven like the others. |
| Design | Everything is settled with the user: catalogue E1–E14 (E12 dropped, E13 optional), general-docs snippet list, semantic-vs-representation outline, awesn1 page, `features.md` layout, extensibility matrix, spelling (Oxford `-ize`). |
| Library change already made | `InvalidSignature` moved to `at.asitplus.signum.indispensable.sign` (deprecated typealias in Supreme). It's on `fix/providerizedEnum-review` (`70c32af0e`) and on `fix/providerizedEnum` (`fb5051ce6`, the same change without the review fixes). |
| Spike | Branch `spike/ck-provider` @ `16d823962`: cryptography-kotlin provider on JS (source for E14). **It's based on pre-review code**: port it, don't merge it. |
| Snapshots | Orchestrator snapshots 001–016 in `docs/migration-log/snapshots/orchestrator/`. Commit hashes in snapshots 001–015 predate the rebases, so the content is valid but the hashes are historical. |
| Not pushed | Nothing has been pushed or published. CI workflows (`docs-check.yml`, publish gating) **have never run on GitHub**. |

## 3. Pre-flight (do all before launching Phase 1)

1. **Base check.** The `fix/providerizedEnum-review` tip (`8ab652651` on 2026-11-30, unless the user has moved it)
   must be an ancestor of `docs/overhaul` (`git merge-base --is-ancestor fix/providerizedEnum-review docs/overhaul`) (`git merge-base --is-ancestor fix/providerizedEnum-review docs/overhaul`). If the user has moved
   the library base since, rebase `docs/overhaul` onto the new base, then re-run steps 2–3 and re-verify every
   §2.1 row and every `path:line` the plan cites (all line references resolved on 2026-11-30).
2. **Environment.** `./gradlew --stop`, then `source ~/pyenv/mkdocs-material/bin/activate` (or export
   `MKDOCS=~/pyenv/mkdocs-material/bin/mkdocs`). macOS with Xcode, Android SDK, Node via the Kotlin Gradle plugin.
3. **G0 smoke run.** `./gradlew docsExamples checkDocsSnippets` must be green, with only `InfraProbeExample` running
   on JVM, iOS simulator and pixelAVD. `./gradlew mkDocsBuild` is expected to fail **only** on the two
   pre-existing dead dokka links in `indispensable-asn1.md`, which A-asn1 removes in Phase 3.
4. **Write orchestrator snapshot** `NNN-preflight.md` (§5 below).

## 4. Running the phases

The phase and gate structure is in plan §4. Per phase:

### Launching agents

* One **git worktree per agent**, branch `docs/overhaul-<agent-id>` from the current `docs/overhaul` HEAD.
* An agent edits only its row in plan §4.1 (file ownership). Shared files (`docs/mkdocs.yml`, build files,
  workflows, `CHANGELOG.md`) are yours. Agents **request** changes through their log's *Requests* section.
* **Each agent gets its ready-made, self-contained brief: `docs/migration-log/briefs/<agent-id>.md`** (A-asn1,
  S-core, S-pkix, S-josef, S-cosef, S-sup, S-plat, S-ext, F-front, K-data, K-sup, X-app, X-log). Hand the worker
  that file plus "work in worktree `docs/overhaul-<agent-id>`". The briefs restate the plan's settled lists
  verbatim. If a brief and the plan ever disagree, the plan wins: fix the brief before launching.
* Concurrency limits, which apply on one machine:
  * **Device runs are serialized.** Only one pixelAVD run and one iOS-simulator run may happen at a time, across all
    worktrees: they share the managed AVD, the simulator and the Keychain. Agents take the lock with
    `mkdir ~/.signum-docs-device.lock` (atomic). They release it with `rmdir`, and wait while it exists. JVM and JS
    runs are unrestricted.
  * Keep at most about 3 Gradle-heavy agents running at once (memory).
* Model choice (suggested by the user's earlier discussion; adjust if they say otherwise):

  | Work | Model class |
  |------|-------------|
  | Phase 1 inventories (S-*), X-log, K-data/K-sup, X-app, Phase 2 example code from settled lists | a cheaper model is fine, if its prose and evidence are verified 100 % |
  | §5.3.1 section (S-core), `extensibility.md` (S-ext), `features.md` (F-front), awesn1 parity table (A-asn1), all Phase 3/4 prose, every gate review | a strong model |

### Phase order and parallelism

* **Phase 1** (sweep + catalogue check): A-asn1, S-core, S-pkix, S-josef, S-cosef, S-sup, S-plat, S-ext in
  parallel. **X-app and X-log start now too** and run alongside Phases 1–3.
* **G1:** vet every inventory (re-check ≥ 20 % of cited evidence; 100 % for cheaper-model agents), resolve every
  `not feasible` flag **with the user**, and confirm the awesn1 parity table has no `dropped` rows (or escalate).
* **Phase 2** (examples), the same agents continued. Delete `InfraProbeExample` (and its `base_path` entry if
  unused) here. Add every new examples source root to `pymdownx.snippets.base_path` (your file; the checker enforces
  it). Create the E14 module (unpublished, JS target, `docsExampleTargets(DocsTarget.JS_NODE)`, included like
  `extensibility-test`) and port the spike into `at.asitplus.signum.examples.ck` test sources.
* **G2:** clean `./gradlew docsExamples` green on every declared target. Every region in the inventories was executed.
* **Phase 3** (module pages), the same agents continued. You update `nav` when pages exist: add
  `Indispensable PKIX: indispensable-pkix.md`, and rename "Indispensable ASN.1" to "ASN.1 (awesn1)".
* **G3:** `mkdocs build --strict` passes. The checker is strict for module pages. Read every page diff against the
  old page for wording drift (§7).
* **Phase 4** (F-front): `index.md`, `examples.md`, `features.md`, `README.md`.
* **G4:** run with `-Psignum.docs.strictSnippets=true` (strict repo-wide) and `./gradlew mkDocsBuild` green. Then
  make strict the default in the root build.
* **Phase 5** (K-data, K-sup) may start after G1. **G5:** comment-only diff check, `dokkaGenerate` unresolved links
  are zero or explained.
* **Phase 6:** you, per plan §5.8.

### At every gate

1. Merge agent branches into `docs/overhaul`. Resolve conflicts yourself, and never by dropping an agent's
   evidence.
2. Re-run the gate's commands **yourself**, from a clean state where the plan says so. An agent's "PASS" is not
   proof.
3. Vet logs: claims without evidence are rejected. Spot-check evidence against the source (open the cited lines).
4. Update the gate table in `docs/migration-log/README.md`, then write an orchestrator snapshot.
5. Report to the user: what passed, what was rejected, open escalations.

## 5. Snapshots and resume (you, too)

Same template and rules as plan §6.1: after every gate, merge and escalation resolution, write
`docs/migration-log/snapshots/orchestrator/NNN-<task>.md`, copy it to `LATEST.md`, and commit it together with the
work as `snapshot(orchestrator): NNN <task>`. Keep a clean tree after every snapshot. To resume: this brief → plan
→ `LATEST.md` → its reading list → check that `git status` is clean and HEAD matches.

## 6. Non-negotiables (reject any agent output that breaks these)

* The source on the current base is the only truth (D-1). Every behavioural claim in prose or KDoc needs `path:line`
  or test evidence in the log.
* **No verbatim code in the manual** (D-2). Fences contain only `--8<--` includes of regions in
  `at/asitplus/signum/examples/**` test sources. Assertions sit outside regions. The README's only fence is the
  generated `readme-slice`.
* Examples run on **every declared target**: default JVM + iOS simulator + pixelAVD; E14 runs on JS.
  Compile-only never counts (D-5).
* Existing wording is kept. Light polish only: Oxford spelling (`-ize`, but `behaviour`/`colour`/`licence`);
  identifiers are never respelled. Everything beyond polish goes in *Wording changes beyond polish* (D-10, §7).
* No examples beyond the settled catalogue (§5.1, D-17): no chain *validation* examples, no hand-assembled
  protocols (ECDH+KDF+AEAD, envelope encryption/key wrap), no attestation end-to-end (Warden Supreme), no awesn1
  duplicates.
* Extensibility statements must match §2.1 exactly (D-18). No promises about future versions.
* Agents never edit `*Main` sources. Exception: K-* comment-only edits. **Library changes need the user's explicit
  decision** (the `InvalidSignature` move was one). Defects go to `DEFECTS.md`, not into code.
* Never push, publish, tag or change release versions. Never touch the user's untracked files (`.codex/`, `repo/`,
  `review/`, `buildlogic/gradle.properties`, `demoapp/main.json`, `demoapp/composeApp/src/jvmMain/.../App.jvm.kt`,
  `docs/.cache/`, `docs/provider-opening/`, the other `*_PLAN.md` files).

## 7. Escalate to the user (and stop that thread) when

* An entry is `not feasible` (G1), or an awesn1 parity row is `dropped`.
* X-log finds a main-branch change *missing* on this branch.
* A library defect blocks an example, or any library change seems needed.
* A fact in §2.1, §5.3.1 or §5.4.1 no longer holds on the base.
* The pixelAVD job cannot run on the Linux/KVM CI runner (Q-1), or CI needs secrets or settings.
* At G6: `STYLE_DEVIATIONS.md` and `DEFECTS.md` for acceptance.

## 8. Known gotchas (from Phase 0 and the design sessions)

* TestBalloon filter patterns need a trailing `*`. Without it, zero tests run and the task passes.
* Suite selection is by **`package` declaration**, not directory. Example files must declare
  `package at.asitplus.signum.examples.<module>`.
* Docs mode can't be combined with plain test tasks (`jvmTest`, `jsNodeTest`, …) in one invocation. Build logic
  refuses it.
* Docs aliases are registered in `afterEvaluate`. Use task-name selectors (`./gradlew docsExamplesJsNodeTest`), not
  eager lookups.
* The Gradle daemon keeps its PATH, so restart it after activating the mkdocs venv (or use `MKDOCS`).
* The local `../awesn1` checkout is **not** the comparison base. Use the awesn1 0.10.1 source jars in
  `~/.gradle/caches/modules-2/files-2.1/at.asitplus.awesn1/`.
* `CHANGELOG.md` contradicts the base: `## NEXT` still claims the iOS legacy bundle-id key lookup was dropped, but
  `b614594f6` restores it. X-log must fix this (plan §5.7 step 1a). Also cover the review commit's other changes there.
* `extensibility.md` already received text from the review commit (thread-safety of registration, failing providers
  skipped in `entries`, Android `initKeyGenSpec` decline/rollback, iOS opaque signers). S-ext keeps that content
  while converting the page.
* ECDH key agreement is now provider-extensible (§2.1). The extensibility admonition's limitation line says
  "…HPKE, and key-agreement schemes other than ECDH…".
* E14: the typed `EcdsaAlgorithm.signerFor` requires an `ECDSASigner` (incl. ECDH). The spike used the generic
  `SignatureAlgorithm.signerFor`. Implementing `UsableECDHPrivateValue` in the cryptography-kotlin signer would also
  make Signum's ECDH run on it (optional, recommended).
* The demo app has `includeBuild("..")` but pins `supreme = "0.10.2"`. X-app must verify that substitution really
  happens.
* `actionlint` (1.7.12) is installed. `docs-check.yml` is clean. **The publish workflows have pre-existing
  findings:** `actions/checkout@v3`, `actions/setup-java@v3` and `actions/configure-pages@v3` are reported as too old
  to run on GitHub Actions; there are unquoted `pip install mkdocs-material[imaging]` globs (SC2102) and one SC2295
  note. They predate this migration. Ask the user before changing them, and run `actionlint` on every workflow you edit.

## 9. First message to the user

Before launching anything, confirm in one short message: base commit, G0 smoke result, the agents you will launch
for Phase 1 (and which model class each gets), and that X-app/X-log start in parallel. Then proceed unless the user
objects.

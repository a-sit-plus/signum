# X-log brief: CHANGELOG vetting (`## NEXT`, missing release sections, port status of `main`)

> This brief is self-contained. If it conflicts with `DOCS_MIGRATION_PLAN.md`, the plan wins: stop, and ask the orchestrator through the *Requests* section of your log.

## 0. Context

* Repository: `/Users/bpruenster/Documents/0000_OSS/signum` (Kotlin Multiplatform crypto library *Signum*).
* Work only in your own git worktree on branch `docs/overhaul-X-log`, created by the orchestrator from the current
  `docs/overhaul` tip. The library base is `fix/providerizedEnum-review` @ `8ab652651`.
* You run **in parallel with Phases 1 to 3** of the documentation migration, and start when the orchestrator
  launches Phase 1.
* Facts from 2026-11-30: this branch forked from `main` at merge base **`2d0546d72`** (release 3.24.0). `main` has
  8 commits that aren't on this branch, including the **3.25.0** (`JsonWebToken.challenge`) and **3.26.0** (StrongBox
  `PREFERRED` fix, AndroidKeyStore security-level check, dependency bumps) releases. The branch `CHANGELOG.md` has no
  3.25.0/3.26.0 sections. Some `main` changes appear to have been carried over by hand (e.g.
  `AndroidKeyStorePreferenceTests.kt` exists here).
* You **never edit `CHANGELOG.md` directly.** You deliver a vetting report and a patch, and the orchestrator applies it.

## 1. Goal and definition of done

Make `CHANGELOG.md` complete and correct for the release being prepared: it matches what the code on the base
really does, the released 3.25.0/3.26.0 sections are present, and every change from `main` is accounted for.

Done means all of these hold, recorded in your log with exact commands:
1. `docs/migration-log/changelog-vet.md` contains the port-status table (§5 step 2), the `NEXT` vetting table
   (step 4), the breaking-marker check and the reverted-entry check, each row with evidence.
2. `docs/migration-log/changelog.patch` applies cleanly to the `docs/overhaul` tip (`git apply --check`) and is
   written in the existing CHANGELOG style.
3. The known contradiction (step 3) is resolved in the patch, in favour of the code.
4. Every *missing* port is listed under *Requests* for the user. None is fixed.
5. Snapshots are committed and the working tree is clean.

## 2. Files

**You own** (the plan's ownership row, verbatim):
`| X-log    | — | \`docs/migration-log/changelog-vet.md\` and a proposed CHANGELOG patch (\`docs/migration-log/changelog.patch\`) | — |`

Plus your log `docs/migration-log/X-log.md` and `docs/migration-log/snapshots/X-log/**`.

**You must never touch:** `CHANGELOG.md` itself (orchestrator-owned); any source file (`*Main`, `*Test`); any page
under `docs/docs/`; `docs/mkdocs.yml`, build files, workflows; other agents' logs; the user's untracked files
(`.codex/`, `repo/`, `review/`, `buildlogic/gradle.properties`, `demoapp/main.json`,
`demoapp/composeApp/src/jvmMain/kotlin/at/asitplus/cryptotest/App.jvm.kt`, `docs/.cache/`, `docs/provider-opening/`,
`docs/OVERHAUL_PLAN.md`, `mergeplan.md`, `COSEF_IMPLEMENTATION_PLAN.md`, `EXTERNAL_CURVE_TEST_PLAN.md`,
`PROVIDER_ENTRIES_PLAN.md`). Ignore all those plan files as inputs too.

## 3. Settled inputs (verbatim from plan §5.7)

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

**Commits on the base you must cover explicitly:**
* `b614594f6` "Fix provider review findings on top of providerized enums": step 1a.
* `70c32af0e` "Move InvalidSignature from Supreme to Indispensable": a `NEXT` entry already exists. Verify its
  wording against the commit (`InvalidSignature` now in `at.asitplus.signum.indispensable.sign`, deprecated
  typealias left in Supreme).
* `8ab652651` "iOS: roll back generated SecKeys by attributes": an internal fix of the rollback added in
  `b614594f6`. Decide whether it's user-visible. It most likely folds into the `b614594f6` rollback entry rather than
  needing its own line. Record the decision.

## 4. Rules

* **D-1:** the source on the base is the only source of truth. Each entry you add, change or keep needs evidence
  (commit hash, `path:line` or test name) in the vetting tables. When the code and an existing entry disagree, the
  **code wins**, and you say so in the table.
* **D-10 (wording and spelling):** keep the existing CHANGELOG wording and format: bullet style, nested bullets,
  `(**breaking**)` markers, backticked identifiers. Light polish only. Oxford-spelling British English in *new*
  prose (keep `-ize`/`-ization`, but `behaviour`, `colour`, `licence` (noun)). **Never respell identifiers, and never
  alter released sections (3.25.0, 3.26.0 and older)**, which are copied verbatim.
* **D-11:** the heading stays `## NEXT`. Never change project versions in Gradle files.
* **D-16:** never push, publish, tag or change versions. Commit only on `docs/overhaul-X-log`.
* Missing ports from `main` are **flagged, never fixed** (no code changes, no cherry-picks).
* Don't invent entries for changes that aren't user-visible. List those in the vetting table as "internal, no entry"
  with a reason.

## 5. Steps

1. **Set up.** In your worktree run `git log --oneline -1`. Record the tip, and confirm that
   `git merge-base --is-ancestor fix/providerizedEnum-review HEAD` succeeds.
   Done means: tip and base recorded in the log.
2. **Port status of `main`** (settled step 1). Run `git log --oneline HEAD..main` (expect 8 commits). For each one,
   `git show --stat <sha>` and `git show <sha>`, then search the base for the change: grep the changed symbols and
   tests, and compare files with `git diff <sha>^ <sha> -- <path>` against the base version of `<path>`. Classify as
   *ported* (with `path:line` showing the equivalent change), *superseded* (with the reason and evidence, e.g.
   `JsonWebToken` no longer exists: `git grep -n 'class JsonWebToken' HEAD` is empty), or *missing*.
   Done means: an 8-row table in `changelog-vet.md`, and every *missing* row copied to *Requests*.
3. **Known contradiction** (settled step 1a). Confirm in `supreme/src/iosMain/kotlin/at/asitplus/signum/supreme/os/IosKeychainProvider.kt`
   that `PRIVATE_KEY_LOOKUP`/`PUBLIC_KEY_LOOKUP` include the legacy tags (`git grep -n 'LEGACY_PRIVATE_KEYS\|PRIVATE_KEY_LOOKUP' HEAD -- supreme/src/iosMain`).
   In the patch, remove or rewrite the `NEXT` entry claiming the legacy fallback was dropped, and drop its
   `(**breaking**)` marker. Then add entries for each item listed in step 1a, checking each against
   `git show b614594f6`. Fold `8ab652651` in as decided (§3).
   Done means: contradiction resolved in the patch; one row per review-commit item in the table with evidence.
4. **Release sections** (settled step 2). Extract them with
   `git show main:CHANGELOG.md | sed -n '/^## 3.26.0/,/^## 3.24.0/p'` (stop before `## 3.24.0`, which the branch
   already has). Insert them verbatim below `## NEXT` and above `## 3.24.0` in the patch, newest first.
   Done means: the two sections in the patch, byte-identical to `main` (check with `diff`).
5. **Vet `## NEXT`** (settled step 3). Run `git log --oneline 2d0546d72..HEAD` and
   `git diff 2d0546d72..HEAD --stat -- '*/src/*Main/**'`. Look through public declaration changes, for example with
   `git diff 2d0546d72..HEAD -- '*/src/*Main/**' | grep -E '^[+-]\s*(public |open |abstract |sealed |data |inline |suspend |fun |val |var |class |interface |object |typealias )'`
   (anything not `private`/`internal` is public in Kotlin, so read the hunks, not just the grep). Map each
   user-visible commit or API change to an existing `NEXT` entry or mark it *missing*. Check every
   `(**breaking**)` marker: is the change really breaking for users of the previous release, and is every breaking
   change marked? Find entries describing changes that were later reverted or superseded on the branch (e.g. by
   searching later commits that touch the same files).
   Done means: the mapping table, the breaking-marker list and the reverted-entry list in `changelog-vet.md`; the
   *missing* entries and corrections written into the patch.
6. **Write the patch.** Edit a scratch copy of `CHANGELOG.md` outside the repo (e.g. `cp CHANGELOG.md /tmp/X-log-CHANGELOG.md`),
   then produce `docs/migration-log/changelog.patch` with
   `diff -u CHANGELOG.md /tmp/X-log-CHANGELOG.md | sed '1s#.*#--- a/CHANGELOG.md#;2s#.*#+++ b/CHANGELOG.md#' > docs/migration-log/changelog.patch`
   and verify with `git apply --check docs/migration-log/changelog.patch`. `CHANGELOG.md` in the repo stays unchanged
   (`git diff --quiet -- CHANGELOG.md`).
   Done means: `git apply --check` passes and `CHANGELOG.md` is unmodified.
7. **Hand-off.** Summarize in your log's *Status*: counts per category (ported, superseded, missing, entries
   added, changed, removed), and the open user decisions under *Requests*.
   Done means: the orchestrator can apply the patch and forward the *Requests* without re-reading your work.

## 6. Logging and snapshots

Main log `docs/migration-log/X-log.md`. Append, never rewrite history. Anything not in the log counts as not done,
and claims without evidence are rejected at the gate.
```
# X-log: CHANGELOG vetting
## Status            (phase, done / blocked, one line)
## Files touched     (path → why)
## Commands run      (exact command → result: PASS/FAIL + relevant output excerpt)
## Region inventory  (n/a for X-log)
## API facts         (CHANGELOG statement → evidence: commit, path:line or test name)
## Stale claims      (CHANGELOG line → verdict → evidence)
## Catalogue         (n/a for X-log)
## Wording changes beyond polish (entry → before → after → reason)
## Defects found     (symptom → reproducer → suspected location)
## Requests          (to orchestrator / user: missing ports, open decisions)
## Open questions
```

**Snapshots:** after every completed step above, write
`docs/migration-log/snapshots/X-log/<NNN>-<kebab-task>.md` (`NNN` zero-padded and increasing), copy it over
`docs/migration-log/snapshots/X-log/LATEST.md`, and commit the snapshot together with the work it describes in one
commit `snapshot(X-log): <NNN> <task>`. Leave the working tree clean after every snapshot (the user's untracked files
stay untracked and untouched). Never snapshot mid-task.
```
# X-log snapshot <NNN>: <task>
Branch / commit:     <branch> @ <sha of this commit's parent> (+ this commit)
Phase / gate:        <phase>, working towards <gate>
Completed:           <the task just finished, 1–3 lines, with files>
Verified by:         <exact commands run for this task → PASS/FAIL>
State of plan:       <checklist of this agent's tasks: [x] done / [ ] open, in order>
Next step:           <the single next action, concrete enough to start without re-reading the sources>
Decisions made:      <non-obvious choices + why (also mirrored in the main log)>
Pending on others:   <requests sent, to whom, status>
Gotchas:             <things that cost time and would cost the next model time too>
Resume reading list: <the minimal files to read to resume>
```

## 7. Stop and escalate when …

* A `main` change is *missing* on this branch: list it under *Requests* and continue with the rest. Never port it.
* You can't decide whether a change is user-visible or breaking from the code and tests alone.
* An existing entry contradicts the code and the fix would change its meaning materially (beyond step 1a).
* The patch doesn't apply cleanly to the current `docs/overhaul` tip (the orchestrator may have rebased; ask
  before rebasing your worktree).
* Anything would require editing `CHANGELOG.md`, sources or other agents' files directly.

## 8. Gotchas

* The merge base is `2d0546d72`, **not** a release tag on this branch's history. Released sections come from
  `main:CHANGELOG.md`, which isn't in this branch's history.
* The branch was rebased several times. Commit hashes in old orchestrator snapshots are historical, so always
  resolve commits by their subject or with `git log` on the current tip.
* `JsonWebToken`, `JwsSigned` and the indispensable ASN.1 engine were removed on this branch, so many `main`
  changes touching them are *superseded*, not *missing*. Prove it with a `git grep` on `HEAD`.
* `AndroidKeyStorePreferenceTests.kt` exists on this branch, which suggests the 3.26.0 StrongBox fix was carried
  over by hand. Verify the production code (`AndroidKeyStoreProvider.kt`), not just the test.
* Don't use the plan files that the user said to ignore (`docs/OVERHAUL_PLAN.md`, `mergeplan.md`, …) as sources.

## 9. Resume protocol

A new or switched model reads, in order: this brief → `docs/migration-log/X-log.md` →
`docs/migration-log/snapshots/X-log/LATEST.md` → the files in its *Resume reading list*. Then it checks that
`git status` is clean (apart from the user's untracked files) and that `HEAD` matches the snapshot's commit, and
continues at *Next step*, nowhere else.

# X-log: CHANGELOG vetting

## Status

Phases 1–3 in parallel. Set-up complete. Source audit starts at `aa8667a5d`.

## Files touched

- `docs/migration-log/X-log.md` records decisions, checks and requests.
- `docs/migration-log/snapshots/X-log/` holds the sequential checkpoints.

## Commands run

- `git status --short --branch` and `git rev-parse --show-toplevel` — PASS, clean assigned worktree on `docs/overhaul-X-log`.
- `git log --oneline -1` — PASS, `aa8667a5d adapt plan`.
- `git merge-base --is-ancestor fix/providerizedEnum-review HEAD` — PASS.
- `git rev-parse HEAD fix/providerizedEnum-review docs/overhaul main` — PASS, `aa8667a5d`, `8ab652651`, `aa8667a5d`, `7d758fe14` respectively.
- `git merge-base HEAD main` — PASS, `2d0546d7255d77d6835ff8f980b107a7a691b17f`.
- `mkdir -p docs/migration-log/snapshots/X-log` — sandbox denied the attached path, succeeded with narrowly scoped escalation.

## Region inventory

N/A.

## API facts

Audit pending.

## Stale claims

Audit pending.

## Catalogue

N/A.

## Wording changes beyond polish

Audit pending.

## Defects found

Audit pending.

## Requests

Port audit pending.

## Open questions

None raised at set-up.

## Worker handoff after snapshot 001

Paused during step 2 at the user's request. The set-up snapshot is the latest completed checkpoint. This working-log appendix preserves the incomplete port review for the replacement worker.

- `git log --oneline aa8667a5d..main` and `git rev-list --count 2d0546d72..aa8667a5d` — PASS. Eight main-only commits and 91 commits in the pinned branch range, including orchestration history.
- `for sha in $(git rev-list aa8667a5d..main); do git show --stat "$sha"; git show "$sha"; done` — PASS. Full output in `/private/tmp/signum-x-log.wrODAd/main-shows.txt`.
- `git log --name-only --format='%h %s' 2d0546d72..aa8667a5d` and `git diff 2d0546d72..aa8667a5d -- '*/src/*Main/**'` — PASS. Scratch copies are `branch-files.txt` and `main-api.diff` in the same directory. `api-declarations.txt` contains the first-pass declaration filter. Review of these materials for NEXT has yet to begin.
- `git show -s --format='%h %B' b614594f6 70c32af0e 8ab652651` and `git show --stat 89c42566f` — PASS. Commit messages captured for the explicit review items and the rollback refinement. The `89c42566f` revert touches substantial iOS and Android implementation and test code.
- `git show main:CHANGELOG.md | sed -n '1,/^## 3\.24\.0/p'` — both release sections found. Extraction and byte comparison remain pending.

### First-pass port evidence

| Main commit | Observation to carry into step 2 |
| --- | --- |
| `7d758fe14` | Wrapper version is already 9.7.1 at `gradle/wrapper/gradle-wrapper.properties:3`. Check the ASP pin and equivalent task-exclusion logic in current settings and module build files. The old ASN.1 module is no longer present in the build. |
| `84f24c5b9` | Android production code has a StrongBox fallback at `AndroidKeyStoreProvider.kt:150` and security-level accessors at lines 535–557. `AndroidKeyStorePreferenceTests.kt:45–104` exercises backing levels. Compare the full preference branches and their enforcement with main. This main commit also removes the Xcode setup from the Sonatype-close job. The base still has setup in `.github/workflows/publish.yml:44–46`. Compare the JS lockfile and convention change. |
| `ada6911f5` | Compare AGP, Kotlin, ASP and test dependency pins plus eager source-set opt-in and target setup. Main used `build-logic/` and the base uses `buildlogic/`. |
| `e763c0276` | 3.25.0 release history is absent from the base changelog and will be included verbatim. Compare release property values and treat release history separately from active version pins. |
| `be226043f` | `git grep -n -E 'class (JsonWebToken\|JwsSigned)' aa8667a5d -- '*/src/*Main/**'` returned exit 1 with no matches. Check the removal changeset and any replacement JWT models before closing the row. |
| `342f48841` | `git ls-tree --name-only aa8667a5d:.github/workflows` lacks `test-tcc-docker.yml`. Check for equivalent Kotlin canary Docker dispatch in tracked CI files. |
| `53d6ac43e` | Main guards the former `indispensable-asn1` parser and recursive structure operations. Verify module removal and the awesn1 replacement, and distinguish equivalent protections from the question of porting the old implementation. |
| `113d2c7a9` | All five main-touched publishing workflows on the base pin Xcode 26.4.1. `git grep -n -E 'xcode-version\|setup-xcode' aa8667a5d -- .github/workflows` gives locations. |

Resume with step 2. Compare each main diff against `aa8667a5d`, complete the eight-row table in `docs/migration-log/changelog-vet.md`, and copy verified missing ports into the log's Requests before snapshot 002. The X-log log has this intentional uncommitted handoff, ready to include with that snapshot.

## Final status after full audit

Audit complete at setup commit `55ccae032`; patch is proposed only and `CHANGELOG.md` remains unchanged. The 8-row main port audit records 3 fully ported changes, 2 superseded changes, 2 release-history changes represented in the patch (with the 3.25.0 API feature superseded), and 1 missing CI workflow. Commit `84f24c5b9` is partial: the StrongBox/security-level production fix is ported, while its Xcode removal from Sonatype-close is missing. The NEXT audit proposes 7 new API/behaviour bullets plus the grouped review-commit changes, 2 wording corrections, and removal of the false legacy-key breaking claim. Two released sections are inserted verbatim.

### Commands run for final audit

- `git log --oneline HEAD..main` — PASS, eight commits: `7d758fe14`, `84f24c5b9`, `ada6911f5`, `e763c0276`, `be226043f`, `342f48841`, `53d6ac43e`, `113d2c7a9`.
- `git merge-base --is-ancestor fix/providerizedEnum-review HEAD` — PASS.
- `git diff --unified=2 2d0546d72..HEAD -- '*/src/*Main/**'` — PASS, reviewed public declaration changes and mapped them in `changelog-vet.md`.
- `git grep -n 'PRIVATE_KEY_LOOKUP\|PUBLIC_KEY_LOOKUP\|LEGACY_PRIVATE_KEYS' HEAD -- supreme/src/iosMain` — PASS; legacy tags are in both lookup lists and lookup/deletion traversals.
- `git grep -n 'ASN1_MAX_RECURSION_DEPTH' HEAD` — PASS, no match; old ASN.1 recursion change is superseded by module removal.
- `git ls-tree --name-only HEAD:.github/workflows` — PASS; no `test-tcc-docker.yml`.
- `git apply --check docs/migration-log/changelog.patch` — PASS.
- `patch -s -p1 -d /private/tmp/xlog-patch-check < docs/migration-log/changelog.patch` — PASS.
- Python comparison of 3.26.0 and 3.25.0 blocks from `main:CHANGELOG.md` against the patched scratch changelog — PASS, byte-identical.
- `git diff --quiet -- CHANGELOG.md` — PASS; no direct changelog edit.

### Final Requests

- **To orchestrator/user:** main commit `342f48841` adds `.github/workflows/test-tcc-docker.yml`; it is absent from this branch. Decide whether to port the Kotlin-canary Docker workflow. It has not been ported here.
- **To orchestrator/user:** main commit `84f24c5b9` removes Xcode setup from the Sonatype-close job, but `.github/workflows/publish.yml:44-46` still sets up Xcode. Decide whether to apply that workflow cleanup. It has not been applied here.

No code changes or cherry-picks were made. No tests were run (not requested).

# X-log snapshot 002: changelog audit

Branch / commit: docs/overhaul-X-log @ 55ccae032 (+ this commit)

Phase / gate: phases 1–3, completed X-log deliverables for G6 review

Completed: port-status audit, NEXT vetting, breaking/stale-claim checks, release insertion, and proposed patch in `changelog.patch`; evidence and Requests are recorded in `changelog-vet.md` and `X-log.md`.

Verified by: `git log --oneline HEAD..main` (8 commits); `git merge-base --is-ancestor fix/providerizedEnum-review HEAD`; `git apply --check docs/migration-log/changelog.patch`; scratch `patch -p1`; byte comparison of release blocks; `git diff --quiet -- CHANGELOG.md` (all PASS).

State of plan:

- [x] Set up
- [x] Classify main ports
- [x] Resolve review findings
- [x] Capture releases
- [x] Vet NEXT
- [x] Verify patch
- [x] Hand off

Next step: orchestrator reviews `changelog-vet.md`, forwards the two CI Requests, and applies the patch if accepted.

Decisions made: restored iOS legacy lookup is described as continuing compatibility; no breaking marker. The `8ab652651` rollback refinement is combined with the user-visible rollback entry from `b614594f6`. `JsonWebToken.challenge` is retained as historical release text although the model is removed on this branch.

Pending on others: decide on missing Kotlin-canary workflow (`342f48841`) and Xcode setup removal from Sonatype-close (`84f24c5b9`).

Gotchas: release extraction from 3.26.0 through 3.24.0 includes 3.25.0; include that range only once.

Resume reading list: `docs/migration-log/briefs/X-log.md`, `docs/migration-log/changelog-vet.md`, `docs/migration-log/changelog.patch`, this snapshot.

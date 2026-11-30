# orchestrator snapshot 017: base description corrected; actionlint run
Branch / commit:     docs/overhaul @ f6c20585b (+ this commit "snapshot(orchestrator): 017 base-correction-actionlint")
Phase / gate:        Design complete; handover-ready
Completed:           Correction: fix/providerizedEnum-review = 62258f5c8 + b614594f6. It does NOT contain the InvalidSignature
                     move. docs/overhaul carries the move as 200b0c8db (same change as 87a0a4917 on fix/providerizedEnum).
                     Snapshot 016 and the brief wrongly said the review branch sits on 87a0a4917; the brief (§2 rows, §3
                     step 1, §8 actionlint) and plan (§2.1 header, §5.4.1 finding) are fixed. actionlint 1.7.12
                     (user-installed): docs-check.yml clean after quoting `mkdocs-material[imaging]`. The publish
                     workflows have pre-existing findings (checkout/setup-java/configure-pages @v3 "too old", SC2102,
                     SC2295), recorded in the brief and left untouched.
                     The user asked to purge the Opus co-author trailer from fix/providerizedEnum-review: that branch's
                     only commit (b614594f6) has no trailer. The trailer is on 87a0a4917 (fix/providerizedEnum,
                     refactor/invalid-signature) and 200b0c8db (docs/overhaul). Awaiting the user's choice.
Verified by:         `git log -4 fix/providerizedEnum-review`; `git merge-base --is-ancestor 87a0a4917 fix/providerizedEnum-review`
                     → not an ancestor; `git log --format=%B` trailer counts; `actionlint .github/workflows/docs-check.yml` EXIT 0.
State of plan:       [x] design  [x] brief (corrected)  [ ] trailer purge (user's choice)  [ ] Phase 1 … (orchestrator)
Next step:           Apply the user's choice on the InvalidSignature commit's trailer and branch placement, then rebase
                     docs/overhaul if its base changes.
Decisions made:      none
Pending on others:   User: where to purge the trailer, and whether the move belongs on fix/providerizedEnum-review.
Gotchas:             All rewritten commits are unpushed (origin/fix/providerizedEnum = 62258f5c8), so a rewrite is local only.
Resume reading list: DOCS_ORCHESTRATOR_BRIEF.md §2–3, this snapshot

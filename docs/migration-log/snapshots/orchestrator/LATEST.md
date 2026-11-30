# orchestrator snapshot 002: Q-6 resolved (Oxford spelling)
Branch / commit:     docs/overhaul @ 671e279a3 (+ this commit "snapshot(orchestrator): 002 q6-oxford-spelling")
Phase / gate:        Phase 0 done, G0 met; next: Phase 1 (sweep + catalogue), working towards G1
Completed:           User chose Oxford spelling (British English, -ize). Recorded in plan D-10 and Q-6,
                     STYLE_GUIDE.md §5 (rule table; existing -ise forms get respelled to -ize as light polish),
                     00-infra.md open questions; own text normalized (virtualisation → virtualization).
Verified by:         grep: no remaining "Pending user decision" or "-ise" decision text in plan/style guide.
State of plan:       [x] Phase 0  [x] Q-6  [ ] Phase 1 launch: A-asn1, S-core, S-pkix, S-josef, S-cosef, S-sup,
                     S-plat, S-ext (sweep+catalogue), X-app, X-log  [ ] G1 vetting  [ ] G1 user catalogue approval
                     [ ] Phase 2 … G6
Next step:           Create worktree branches docs/overhaul-<agent-id> off docs/overhaul HEAD and launch the ten
                     Phase 1 agents with briefs = plan §1, §3, §5.1 (+ §5.6 for X-app, §5.7 for X-log), §6, §6.1, §7
                     and STYLE_GUIDE.md; they write docs/migration-log/<agent-id>.md and snapshots, no page edits.
Decisions made:      Oxford spelling (user).
Pending on others:   User: go-ahead for Phase 1; OK to install actionlint (optional).
Gotchas:             As in 001 (trailing `*` in TestBalloon patterns; package-based selection; restart Gradle daemon
                     with the mkdocs venv active or set MKDOCS; InfraProbeExample must be deleted at G2).
Resume reading list: DOCS_MIGRATION_PLAN.md (§1, §3.3 note, §4, §5.1, §8), docs/migration-log/README.md,
                     docs/migration-log/00-infra.md, docs/migration-log/STYLE_GUIDE.md

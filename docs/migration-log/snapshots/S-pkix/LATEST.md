# S-pkix snapshot 002: stale claims
Branch / commit:     docs/overhaul-S-pkix @ 3a7fe2230 (+ this commit)
Phase / gate:        Phase 1, working towards G1
Completed:           Classified PKI-specific claims on indispensable.md, features.md and examples.md and routed required edits to page owners in docs/migration-log/S-pkix.md.
Verified by:         `nl -ba` on all cited page sections and source declarations → PASS (read-only); no Gradle/device commands.
State of plan:       [x] capability inventory; [x] preliminary stale-claim sweep; [ ] semantic types ↔ representations; [ ] catalogue check; [ ] G1 review
Next step:           Complete semantic type/representation mapping from PKIX declarations and source-retention behavior, then snapshot 003.
Decisions made:      The binding-certificate example is wholly removed under D-7/D-17; stale names in indispensable.md are reported to S-core without editing its page.
Pending on others:   S-core, F-front, page owner/orchestrator requests are pending; commonTest :supreme dependency request remains pending.
Gotchas:             The broad feature-table statements about parser leniency and DN validation need core API evidence from their owners; the current PKIX evidence does not justify repeating them as facts.
Resume reading list: docs/migration-log/briefs/S-pkix.md §§5,7; docs/migration-log/S-pkix.md; DOCS_MIGRATION_PLAN.md §§5.1,5.1.1.

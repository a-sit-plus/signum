# S-pkix snapshot 005: G1 responses
Branch / commit:     docs/overhaul-S-pkix @ pending (+ this commit)
Phase / gate:        Phase 1 complete; G1 responses received
Completed:           Recorded the approved Supreme shared-example source-set wiring and E3 foreign-chain fixture route in docs/migration-log/S-pkix.md; corrected the validator catalogue feasibility assessment.
Verified by:         Read-only inspection of commit 71ad0cefc (`useSupremeForDocsExamples()` in indispensable-pkix and its source-set wiring); user-provided fixture/OpenSSL verification; no builds run.
State of plan:       [x] capability inventory; [x] stale-claim list; [x] semantic types ↔ representations; [x] catalogue check; [x] G1 responses recorded; [ ] Phase 2 instructions
Next step:           Wait for Phase 2 instructions; do not create example code or edit pages before they arrive.
Decisions made:      E1, E2 and pkix-validator-custom use the approved `supremeExamplesTest` source set, shared by JVM, Android device and iOS tests. E3 reuses `xf-unknown-critical-ext.chain.pem` bytes in a fixture declaration outside included regions; record the source path and assert DER byte equality. Catalogue unchanged.
Pending on others:   Phase 2 instructions from orchestrator. Page-owner requests from snapshot 002 remain routed.
Gotchas:             `CertificateValidator` is still only a user-implemented per-certificate interface; no built-in chain/path validator. No Phase 2 work or Gradle/device commands performed.
Resume reading list: docs/migration-log/briefs/S-pkix.md §§3,5; docs/migration-log/S-pkix.md; DOCS_MIGRATION_PLAN.md §§5.1,5.1.1,5.2,5.3; commit 71ad0cefc and its snapshot.

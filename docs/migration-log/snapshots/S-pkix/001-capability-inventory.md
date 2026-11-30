# S-pkix snapshot 001: capability inventory
Branch / commit:     docs/overhaul-S-pkix @ aa8667a5dcb2f2f7eaa8067f847fdaf7cf92b55e (+ this commit)
Phase / gate:        Phase 1, working towards G1
Completed:           Added the initial public capability to test-source inventory and recorded the confirmed commonTest Supreme dependency blocker in docs/migration-log/S-pkix.md.
Verified by:         `git ls-files 'indispensable-pkix/src/*Test/**' 'indispensable-pkix/src/commonMain/**'` → PASS, source inventory (common/JVM sets); no Gradle/device commands run.
State of plan:       [x] capability inventory; [ ] stale-claim list; [ ] semantic types ↔ representations; [ ] catalogue check; [ ] G1 review
Next step:           Complete stale PKIX claim verification in docs/docs/indispensable.md, docs/docs/features.md and docs/docs/examples.md; append evidence and snapshot 002.
Decisions made:      E1, E2 and the custom validator demo are not feasible on all settled targets until :supreme is exposed to commonTest; this follows the fixed source-set and target rules, without changing the catalogue.
Pending on others:   Orchestrator: commonTest :supreme dependency request, pending.
Gotchas:             No Gradle or device commands in Phase 1. `DefaultValidationTest` concerns GeneralName validation, not chain/path validation. Existing untracked main log is an intentional handoff and is preserved.
Resume reading list: docs/migration-log/briefs/S-pkix.md §§5,7; docs/migration-log/S-pkix.md; indispensable-pkix/build.gradle.kts; DOCS_MIGRATION_PLAN.md §§2.1,5.1,5.1.1.

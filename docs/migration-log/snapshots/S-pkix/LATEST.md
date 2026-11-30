# S-pkix snapshot 004: catalogue check
Branch / commit:     docs/overhaul-S-pkix @ 5da03ef23 (+ this commit)
Phase / gate:        Phase 1, working towards G1
Completed:           Verified E1–E3 and all nine pkix-* entries against public API and test sources; recorded E1/E2 commonTest dependency and E3 fixture blockers in docs/migration-log/S-pkix.md.
Verified by:         Read-only source/test inspection (`nl -ba`, `rg`, `git ls-files`) → PASS as source audit; no Gradle/device commands.
State of plan:       [x] capability inventory; [x] stale-claim list; [x] semantic types ↔ representations; [x] catalogue check; [ ] G1 orchestrator review
Next step:           Wait for G1 ruling on commonTest :supreme dependency and portable E3 fixture; do not start Phase 2 before review.
Decisions made:      E1/E2 are API-supported but not feasible under current target wiring; E3's required common-target foreign PEM chain fixture is absent. The custom validator snippet remains feasible because it demonstrates only the user-implemented per-certificate interface.
Pending on others:   Orchestrator: commonTest :supreme dependency and E3 portable fixture/approved alternative; page owners: stale claim requests from snapshot 002.
Gotchas:             `CertificateValidator.validate` applies `check` over the anchored path; it is not a built-in path validator. Common PKIX tests contain single PEM certificates only; the chain bundles found are JVM test resources in the core module.
Resume reading list: docs/migration-log/briefs/S-pkix.md §§3,5,7,8; docs/migration-log/S-pkix.md; DOCS_MIGRATION_PLAN.md §§5.1,5.1.1,5.3; indispensable-pkix/build.gradle.kts; validate/CertificateValidator.kt.

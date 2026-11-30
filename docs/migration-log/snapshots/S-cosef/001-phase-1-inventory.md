# S-cosef snapshot 001: Phase 1 inventory

Branch / commit:     docs/overhaul-S-cosef @ awaiting this snapshot commit
Phase / gate:        Phase 1 complete; awaiting G1 review
Completed:           Capability inventory, stale-claim list, semantic-type/representation table, `:supreme` test dependency request, E7/E8 and all `cose-*` catalogue checks; details and path:line evidence are in `docs/migration-log/S-cosef.md`.
Verified by:         Source/test inspection only; no builds or tests run, as required for Phase 1.
State of plan:       [x] Phase 1 deliverables; [ ] G1; [ ] Phase 2; [ ] Phase 3
Next step:           Orchestrator reviews G1 and adds the requested test-only `:supreme` dependency before Phase 2.
Decisions made:      E7, E8 and every settled `cose-*` snippet are feasible based on current API/test evidence. COSE wire models retain received protected-header bytes, but do not retain semantic source representations. COSE algorithms are closed to custom providers.
Pending on others:   Add `:supreme` test dependency to `indispensable-cosef`; review G1. Target claim on the page needs exact reconciliation during Phase 3 because `indispensableTargets()` delegates the target set.
Gotchas:             `indispensable-cosef` currently declares no `docsExampleTargets(...)` override (`indispensable-cosef/build.gradle.kts:15-16`; convention default in `buildlogic/src/main/kotlin/at/asitplus/gradle/DocsExamples.kt:48-50`), so its Phase 2 docs targets are JVM, iOS simulator, and pixelAVD. The plan permits per-module exceptions, but none is configured here. JVM-only verification tests do not establish multiplatform execution.
Resume reading list: `docs/migration-log/briefs/S-cosef.md`; `docs/migration-log/S-cosef.md`; `DOCS_MIGRATION_PLAN.md` §§2.1, 3.3, 4.1, 5.1, 5.1.1, 5.2, 5.3, 5.3.1; `docs/migration-log/STYLE_GUIDE.md`.

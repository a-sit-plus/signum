# S-ext snapshot 001: phase-1-inventory
Branch / commit:     docs/overhaul-S-ext @ aa8667a5d (+ this commit)
Phase / gate:        Phase 1, working towards G1
Completed:           Completed capability inventory, stale-claim audit, and settled snippet/example catalogue in `docs/migration-log/S-ext.md`.
Verified by:         source inspection (`rg`, `nl`, `sed`, `git show 16d823962`) → PASS; no Gradle/device target run (prohibited in Phase 1).
State of plan:       [x] Phase 1 inventory [ ] G1 review [ ] Phase 2 examples [ ] G2 [ ] Phase 3 page [ ] G3
Next step:           G1 reviewer resolves catalogue evidence gaps in `docs/migration-log/S-ext.md` Requests before any source example or page edits.
Decisions made:      E13 is feasible in principle with public helpers; E14 spike port plan retains JS/WebCrypto and existing assertions; no settled catalogue item changed.
Pending on others:   G1 review: direct custom-provider test gaps for digest, MAC, KDF, JKS, JCA mapping, PKIX extension and PKIX attribute; orchestrator-owned E14 module needed before its Phase 2 port.
Gotchas:             No target was executed; configured target coverage is not test-report evidence. iOS and Android existing tests contain platform/internal implementation details unsuitable for verbatim public snippets.
Resume reading list: `DOCS_MIGRATION_PLAN.md` §§2.1, 5.1, 5.1.1, 5.1 Phase 1, 6, 6.1; `docs/migration-log/briefs/S-ext.md`; `docs/migration-log/S-ext.md`; `docs/docs/extensibility.md`; cited source files in the log.

# S-core snapshot 001: phase 1 inventory
Branch / commit:     docs/overhaul-S-core @ aa8667a5d (+ this commit)
Phase / gate:        Phase 1, working towards G1
Completed:           Appended capability inventory, stale-claim audit, semantic representation map, S1–S17 evidence notes and all owned catalogue checks to docs/migration-log/S-core.md.
Verified by:          `rg --files indispensable/src -g '*Test.kt'`; targeted `rg -n` source/test searches; `nl -ba` on Encodable.kt, SignatureCodecTest.kt, EncodingRegressionTest.kt, SignatureVerifier.kt and indispensable/build.gradle.kts → PASS (static inspection only; no test/build execution).
State of plan:        [x] Phase 1 inventory and stale claims; [x] semantic mapping; [x] owned catalogue checks; [ ] G1 review; [ ] Phase 2 examples after G1.
Next step:            Orchestrator reviews G1 and resolves the core-cert-signature-check provider/test-dependency question and JVM snippet base path.
Decisions made:       Scope byte-exact retention to retained encoded source/verified fixtures; record exact decodeFrom reuse guard rather than blanket guard. No definitive not-feasible flag.
Pending on others:    Orchestrator: provider/test dependency for certificate verifier and JVM snippet root; S-plat: owns iOS conversion catalogue rows.
Gotchas:              No Gradle/device commands are permitted in this phase. Existing main log was untracked handoff material and has been preserved/appended.
Resume reading list:  DOCS_MIGRATION_PLAN.md §5.1, §5.1.1, §5.3.1, §6.1; docs/migration-log/briefs/S-core.md; docs/migration-log/S-core.md; docs/migration-log/STYLE_GUIDE.md.

# Orchestrator snapshot 022: Supreme dependencies for data-module examples

Branch / commit: `docs/overhaul` @ `3d52b5a91` (+ this snapshot)

Phase / gate: Phase 1, G1 pending.

Completed: Connected test-only Supreme dependencies in Indispensable, PKIX, Josef and Cosef. Kept shared example files under `src/commonTest/kotlin` and compiled them through a source set for JVM, iOS and Android. Built a declaration inventory for the awesn1 comparison and matched all 2,759 old generated OIDs by value against 0.10.1. Of those, 2,737 also retain their names.

Verified by: `./gradlew :indispensable:docsExamplesJvmTest :indispensable:compileTestKotlinJs :indispensable-josef:compileTestKotlinJs :indispensable-pkix:compileTestKotlinJs :indispensable-cosef:compileTestKotlinJs --no-daemon --console=plain --no-watch-fs --max-workers=3 -Pkotlin.compiler.execution.strategy=in-process --continue` — PASS. The native and Android wiring was exercised with the shared-source-set probe in snapshot 021. The ASN.1 source comparison used the 3.26.0 published sources and pinned 0.10.1 source jars. Working data is under `/private/tmp/signum-A-asn1-audit/`.

State of plan: [x] G0 [ ] G1 inventories [ ] examples [ ] manual [ ] front pages [ ] KDoc [ ] integration. X-log changes applied.

Next step: Finish the outstanding Phase 1 catalogues and parity comparisons, then merge the gate.

Decisions made: On 2026-11-30 the user approved keeping the round-trip wording source-accurate. `Encodable.kt:62–76,114–121` retains and returns the decoded wire model. `X509Representations.kt:90–98,191–224` parses and serializes DER and PEM around that model. Document byte equality for tested fixtures, and avoid a blanket guarantee for arbitrary accepted input or PEM formatting. Keep the same scope in the overview, Indispensable and Extensibility.

Pending on others: ASN.1 declaration parity and the remaining Phase 1 logs. Resumed two Luna workers after earlier rate limits.

Gotchas: The PKIX and Josef pre-existing `:supreme` test dependencies were JVM-only. Cosef and Indispensable had none. The shared source set avoids asking JS, Wasm or unrelated native test targets to resolve unavailable Supreme variants.

Resume reading list: `DOCS_MIGRATION_PLAN.md` D-1, D-4 and §5.1, `docs/migration-log/snapshots/orchestrator/021-changelog-and-docs-targets.md` and the worker logs.

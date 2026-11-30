# Orchestrator snapshot 023: Documentation scope and platform decisions

Branch / commit: `docs/overhaul` @ `71ad0cefc` (+ this snapshot)

Phase / gate: Phase 1, preparing G1 integration.

Completed: Applied the user's current-documentation scope to the plan and briefs. Removed upgrade directives from `CHANGELOG.md`'s NEXT section. Recorded user approval for source-accurate ASN.1 round-trip wording and for the runnable iOS attestation example to assert simulator unavailability.

Verified by: Reviewed `Encodable.kt:62–76,114–121`, `X509Representations.kt:90–98,191–224`, `Enumeration.kt:7–10`, and `IosKeychainProvider.kt:836–886`. `git diff --check` — PASS. `./gradlew dokkaGenerate --no-daemon --no-watch-fs --console=plain --max-workers=3 -Pkotlin.compiler.execution.strategy=in-process` — PASS, 33 distinct unresolved-link diagnostics (18 Supreme, 7 Indispensable, 3 Josef, 3 Cosef, 2 PKIX) recorded in `/tmp/signum-kdoc-audit/dokka-link-diagnostics.txt`.

State of plan: [x] G0 [ ] G1 merge and evidence review [ ] examples [ ] manual [ ] front pages [ ] KDoc [ ] integration.

Next step: Merge the eight completed Phase 1 inventories and record the gate result. Launch Phase 2 using the updated plan.

Decisions made: Limit published historical context to ASN.1 and OIDs. Keep the unrelated enumeration API changes in the internal audit and changelog. Defer all upgrade instructions. Document mobile provider initialization in prose. Keep an iOS attestation example that requests and reads optional evidence, and assert unavailability on the simulator. Describe supported-device requirements in the manual.

Pending on others: Showcase app port and verification. Q-4 missing main-branch CI changes remain flagged in `changelog-vet.md`.

Gotchas: The changelog patch in the audit records snapshot 021. This scope adjustment follows that patch. The historical releases are preserved verbatim.

Resume reading list: The scope clarification and §5.1.1 in `DOCS_MIGRATION_PLAN.md`, `docs/migration-log/briefs/S-plat.md` and the worker Phase 1 snapshots.

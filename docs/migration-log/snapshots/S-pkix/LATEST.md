# S-pkix snapshot 006: Phase 2 examples
Branch / commit:     docs/overhaul-S-pkix @ 7b49555d7-merge parent (+ this commit)
Phase / gate:        Phase 2 complete, working towards G2
Completed:           All E1, E2, E3 and `pkix-*` regions (22 regions, 6 suites, 16 tests) in `indispensable-pkix/src/commonTest/kotlin/at/asitplus/signum/examples/pkix/`, plus fixture `ForeignPkiFixture.kt`. Region inventory in `docs/migration-log/S-pkix.md`.
Verified by:         `:indispensable-pkix:docsExamplesJvmTest` PASS 16 tests; `:indispensable-pkix:docsExamplesIosSimulatorArm64Test` PASS 16 tests (lock held); `:indispensable-pkix:docsExamplesPixelAVDAndroidDeviceTest` PASS 16 tests (lock held); `:indispensable-pkix:jvmTest` PASS 134 tests (separate invocation).
State of plan:       [x] catalogue implemented  [x] JVM  [x] iOS  [x] pixelAVD  [x] full jvmTest  [ ] Phase 3 page `indispensable-pkix.md` (not started, awaiting instruction)
Next step:           Phase 3: create `docs/docs/indispensable-pkix.md` per brief §5 step 8 once the orchestrator releases it; request nav entry and `base_path` `indispensable-pkix/src/commonTest/kotlin`.
Decisions made:      Trust examples in `TrustExamples.kt`. Unknown extensions detected via `filter { it is CertificateExtension.Unknown }` with a local `@OptIn(SignumInternals::class)`. Certificate equality assertions replaced by DER/subject/publicKey equality (signer algorithm object differs from decoded one; logged as defect observation).
Pending on others:   `base_path` entry for the pkix examples (orchestrator); nav entry (Phase 3).
Gotchas:             Examples need `Signum.installSupreme()` before `Signer.Ephemeral` (else "No InMemoryKeysProvider"). `ec` and `signature` are extension imports (`at.asitplus.signum.dsl.ec`, `...sign.signature`). `KnownOIDs.serverAuth` needs `import at.asitplus.awesn1.serverAuth`. Gradle prints huge diffs on equality failures; filter output.
Resume reading list: docs/migration-log/briefs/S-pkix.md §5 step 8, docs/migration-log/S-pkix.md (Phase 2 section), the six example files.

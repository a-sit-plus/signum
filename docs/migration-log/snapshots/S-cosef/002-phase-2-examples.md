# S-cosef snapshot 002: phase 2 examples
Branch / commit:     docs/overhaul-S-cosef @ parent of this commit (+ this commit)
Phase / gate:        Phase 2 complete, working towards G2
Completed:           E7 (`CwtSign1Example.kt`), E8 (`CoseMac0Example.kt`), general `cose-*` regions (`CoseExamples.kt`), scaffolding `CoseFixtures.kt`, all under `indispensable-cosef/src/commonTest/kotlin/at/asitplus/signum/examples/cosef/`.
Verified by:         docsExamplesJvmTest PASS (11 tests); docsExamplesIosSimulatorArm64Test PASS (11, device lock); docsExamplesPixelAVDAndroidDeviceTest PASS (11, device lock); separate jvmTest PASS (478 tests).
State of plan:       [x] request :supreme [x] Phase 1 [x] E7 [x] E8 [x] cose-* regions [x] 3-target runs [ ] Phase 3 page
Next step:           Phase 3 only after orchestrator go-ahead: merge docs/overhaul, write docs/docs/indispensable-cosef.md with includes of region ids from log "Region inventory"; request base_path `indispensable-cosef/src/commonTest/kotlin`.
Decisions made:      Foreign-ordered protected header built in non-included scaffolding (CoseFixtures.kt) to prove retained raw bytes. Verification in E7 uses the issuer public key supplied out of band; no chain validation (D-17). crit demo uses label 16 (typ).
Pending on others:   `base_path` entry for the example root (orchestrator).
Gotchas:             Signer.sign(ByteArray) and `.signature` need imports `indispensable.sign.sign` / `.signature`. Examples sit in commonTest but compile via `supremeExamplesTest` source set. iOS log shows no per-test lines; use result XMLs.
Resume reading list: docs/migration-log/S-cosef.md, this snapshot, the four example files.

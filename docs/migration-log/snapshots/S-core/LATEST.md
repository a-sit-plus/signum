# S-core snapshot 002: phase 2 examples
Branch / commit:     docs/overhaul-S-core @ 23fec1623 (+ this commit)
Phase / gate:        Phase 2 complete, working towards G2
Completed:           All settled core-* regions, E10 and core-jca-* in indispensable commonTest/jvmTest examples/core (see S-core.md region inventory).
Verified by:         docsExamplesJvmTest PASS (19 incl. probe); docsExamplesIosSimulatorArm64Test PASS (15); docsExamplesPixelAVDAndroidDeviceTest PASS (15); :indispensable:jvmTest PASS (4141)
State of plan:       [x] Phase 1 [x] Phase 2 examples [ ] G2 review [ ] Phase 3 page
Next step:           Wait for G2; then Phase 3 rewrite of docs/docs/indispensable.md (needs jvmTest base_path and S-plat-sections.md)
Decisions made:      Fixtures generated with OpenSSL (P-256) in CoreExampleFixtures; Supreme installed inside verify regions; equality/no-source examples use compressed vs uncompressed EcdsaPublicKey since PKIX name types are not in indispensable.
Pending on others:   Orchestrator: jvmTest snippet base_path; remove InfraProbeExample at G2.
Gotchas:             Name.toString is a debug string (use toRfc2253String); OID constants like ecdsaWithSHA256 are extension imports from at.asitplus.awesn1; device lock may block for minutes.
Resume reading list: docs/migration-log/briefs/S-core.md, docs/migration-log/S-core.md

# S-sup snapshot 002: phase 2 examples
Branch / commit:     `docs/overhaul-S-sup` @ `23fec1623` (+ this commit)
Phase / gate:        Phase 2 complete, working towards G2
Completed:           All S-sup common/JVM regions plus `readme-slice` and E9 implemented in `supreme/src/commonTest/.../examples/supreme/` (10 files) and `supreme/src/jvmTest/.../examples/supreme/JksProviderExamples.kt`. See region inventory in `docs/migration-log/S-sup.md`.
Verified by:         `:supreme:docsExamplesJvmTest` PASS (11 suites/29 tests); `:supreme:docsExamplesIosSimulatorArm64Test` PASS (10/27); `:supreme:docsExamplesPixelAVDAndroidDeviceTest` PASS (27); `:supreme:jvmTest` PASS (14,189 tests); checker: only "not used by any page" for my files.
State of plan:       [x] Phase 1 [x] G1 [x] Phase 2 examples [x] full jvmTest [ ] G2 [ ] Phase 3 page (needs S-plat-sections.md final)
Next step:           Wait for G2 and S-plat's `docs/migration-log/S-plat-sections.md`, then rewrite `docs/docs/supreme.md` (brief step 12).
Decisions made:      E9 = PBKDF2-HMAC-SHA256 + AES-256-GCM, SP 800-132 option 1a (no key wrapping), header (version, iterations, salt) as AAD, iteration count range-checked 1,000..10,000,000 before derivation, test count 1,000, production 600,000 (OWASP). `supreme-init-jks` bundles file-backed and in-memory.
Pending on others:   Request: orchestrator adds supreme commonTest/jvmTest roots to `docs/mkdocs.yml` snippets `base_path`.
Gotchas:             Regions with `@OptIn` are file-level (not inside regions); prose must state `SecretExposure`/`HazardousMaterials` opt-ins. Device runs take ~4-5 min each.
Resume reading list: `docs/migration-log/briefs/S-sup.md` §5 Phase 3, `docs/migration-log/S-sup.md`, `docs/docs/supreme.md`, `docs/migration-log/S-plat-sections.md`.

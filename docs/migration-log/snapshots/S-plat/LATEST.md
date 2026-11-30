# S-plat snapshot 004: phase2-examples
Branch / commit:     docs/overhaul-S-plat @ <parent> (+ this commit)
Phase / gate:        Phase 2 done, waiting for G2
Completed:           All 12 platform regions implemented and green: supreme AndroidKeyStoreExamples.kt (androidDeviceTest), IosKeychainExamples.kt (iosTest), indispensable IosConversionExamples.kt (iosTest). See Region inventory in docs/migration-log/S-plat.md.
Verified by:         :supreme:docsExamplesPixelAVDAndroidDeviceTest PASS (4 tests); :supreme:docsExamplesIosSimulatorArm64Test PASS (4 tests); :indispensable:docsExamplesIosSimulatorArm64Test PASS (IosConversionExamples 2 tests); check_docs_snippets only "not used by any page" plus a mkdocs.yml base_path request.
State of plan:       [x] Phase 1 [x] Phase 2 examples [ ] G2 [ ] Phase 3 blocks (S-plat-sections.md)
Next step:           After G2, merge docs/overhaul, then write docs/migration-log/S-plat-sections.md (Phase 3): per tab blocks for supreme.md (keygen, load/delete, ECDH platform, attestation; mobile provider init in prose; Android key-agreement bug warning; simulator/AVD caveats) and the iOS tab for indispensable.md. Note keygen regions cannot succeed on AVD/simulator because of protection{}: prose must say it needs a device with secure lock screen/passcode.
Decisions made:      keygen regions wrapped in a helper function so the test can assert the AVD/simulator failure; remaining config asserted separately. Android ECDH/iOS ECDH need a cast to the ECDSA signer subtype.
Pending on others:   Request: mkdocs.yml base_path for supreme/src/androidDeviceTest/kotlin, supreme/src/iosTest/kotlin, indispensable/src/iosTest/kotlin.
Gotchas:             zsh does not word-split $VARS (use a script for gradle flags). Device lock script with EXIT trap. aosp-atd: no lock screen. UiAutomation executeShellCommand has no shell and drops stderr.
Resume reading list: docs/migration-log/S-plat.md (Phase 2 section), the three example files.

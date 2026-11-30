# S-ext snapshot 005: platform-runs-and-full-suites
Branch / commit:     docs/overhaul-S-ext @ a572c844d (+ this commit)
Phase / gate:        Phase 2, working towards G2
Completed:           iosTest (keychain, mapping) and androidDeviceTest (keystore) examples; log finalized
Verified by:         docsExamples iOS sim PASS 17 tests; pixelAVD PASS 16 tests; full extensibility-test:jvmTest 52 PASS; examples-cryptography-kotlin:jsNodeTest 5 PASS
State of plan:       [x] Phase 1 [x] G1 [~] Phase 2 tasks, in order: [x] E14 ck module (JS) [x] E11 cursory (commonTest) [x] ext-register-order [x] ext-digest/mac/kdf [x] ext-curve-provider [x] ext-pkix-* [x] ext-dsl [x] ext-keystore-jks + ext-mapping-jca (jvmTest) [x] ext-keystore-ios + ext-mapping-ios (iosTest) [x] ext-keystore-android (androidDeviceTest) [x] E13 [x] iOS + pixelAVD runs [x] full jvmTest/jsNodeTest [x] checker + log
Next step:           Report Phase 2 done, waiting for G2 (needs mkdocs base_path request fulfilled)
Decisions made:      see Region inventory and notes in docs/migration-log/S-ext.md
Pending on others:   none
Gotchas:             Gradle docs tasks need the device lock for ios/android; zsh needs quoted --include globs
Resume reading list: docs/migration-log/briefs/S-ext.md; docs/migration-log/S-ext.md; this snapshot

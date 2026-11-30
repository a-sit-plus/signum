# S-ext snapshot 004: jvm-ext-examples
Branch / commit:     docs/overhaul-S-ext @ 180f69eca (+ this commit)
Phase / gate:        Phase 2, working towards G2
Completed:           jvmTest examples: ext-keystore-jks (RecordingJksProvider decorator over SupremeJKSOperationsProvider, JKSProvider.Ephemeral) and ext-mapping-jca (key + digest mapping); full set now 8 suites
Verified by:         ./gradlew :extensibility-test:docsExamplesJvmTest -> PASS (8 suites, 17 tests)
State of plan:       [x] Phase 1 [x] G1 [~] Phase 2 tasks, in order: [x] E14 ck module (JS) [x] E11 cursory (commonTest) [x] ext-register-order [x] ext-digest/mac/kdf [x] ext-curve-provider [x] ext-pkix-* [x] ext-dsl [x] ext-keystore-jks + ext-mapping-jca (jvmTest) [ ] ext-keystore-ios + ext-mapping-ios (iosTest) [ ] ext-keystore-android (androidDeviceTest) [x] E13 [ ] iOS + pixelAVD runs [ ] full jvmTest/jsNodeTest [ ] checker + log
Next step:           androidDeviceTest ext-keystore-android, iosTest ext-keystore-ios + ext-mapping-ios
Decisions made:      see Region inventory and notes in docs/migration-log/S-ext.md
Pending on others:   none
Gotchas:             n/a
Resume reading list: docs/migration-log/briefs/S-ext.md; docs/migration-log/S-ext.md; this snapshot

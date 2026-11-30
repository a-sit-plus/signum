# S-ext snapshot 003: common-ext-examples
Branch / commit:     docs/overhaul-S-ext @ 32b0dbb20 (+ this commit)
Phase / gate:        Phase 2, working towards G2
Completed:           commonTest examples: E11 cursory (4 tests), ops providers + order (4), curve (1), pkix (3), dsl (1), E13 representation (2, 14 LoC, no SignumInternals)
Verified by:         ./gradlew :extensibility-test:docsExamplesJvmTest -> PASS, 6 suites 15 tests
State of plan:       [x] Phase 1 [x] G1 [~] Phase 2 tasks, in order: [x] E14 ck module (JS) [x] E11 cursory (commonTest) [x] ext-register-order [x] ext-digest/mac/kdf [x] ext-curve-provider [x] ext-pkix-* [x] ext-dsl [ ] ext-keystore-jks + ext-mapping-jca (jvmTest) [ ] ext-keystore-ios + ext-mapping-ios (iosTest) [ ] ext-keystore-android (androidDeviceTest) [x] E13 [ ] iOS + pixelAVD runs [ ] full jvmTest/jsNodeTest [ ] checker + log
Next step:           JVM-only: ext-keystore-jks and ext-mapping-jca in extensibility-test/src/jvmTest/.../examples/ext/
Decisions made:      see Region inventory and notes in docs/migration-log/S-ext.md
Pending on others:   none
Gotchas:             E11 files were included in commit 002 by accident of git add; no impact
Resume reading list: docs/migration-log/briefs/S-ext.md; docs/migration-log/S-ext.md; this snapshot

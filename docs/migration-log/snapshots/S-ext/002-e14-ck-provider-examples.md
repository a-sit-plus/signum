# S-ext snapshot 002: e14-ck-provider-examples
Branch / commit:     docs/overhaul-S-ext @ 23fec1623 (+ this commit)
Phase / gate:        Phase 2, working towards G2
Completed:           E14 ck-* regions in examples-cryptography-kotlin/src/jsTest/.../ck/CryptographyKotlinProviderExample.kt (5 tests)
Verified by:         ./gradlew :examples-cryptography-kotlin:docsExamplesJsNodeTest -> PASS (5 tests); mutation (verify never throws) -> 3 tests FAIL
State of plan:       [x] Phase 1 [x] G1 [~] Phase 2 tasks, in order: [x] E14 ck module (JS) [ ] E11 cursory (commonTest) [ ] ext-register-order [ ] ext-digest/mac/kdf [ ] ext-curve-provider [ ] ext-pkix-* [ ] ext-dsl [ ] ext-keystore-jks + ext-mapping-jca (jvmTest) [ ] ext-keystore-ios + ext-mapping-ios (iosTest) [ ] ext-keystore-android (androidDeviceTest) [ ] E13 [ ] iOS + pixelAVD runs [ ] full jvmTest/jsNodeTest [ ] checker + log
Next step:           E11 file in extensibility-test commonTest
Decisions made:      see Region inventory and notes in docs/migration-log/S-ext.md
Pending on others:   none
Gotchas:             snapshot-only; log updated at end of Phase 2 (region inventory in S-ext.md)
Resume reading list: docs/migration-log/briefs/S-ext.md; docs/migration-log/S-ext.md; this snapshot

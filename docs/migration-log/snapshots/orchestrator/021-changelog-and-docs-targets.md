# Orchestrator snapshot 021: Changelog and docs target verification

Branch / commit: `docs/overhaul` @ `431c2e13d` (+ this snapshot)

Phase / gate: Phase 1, G1 pending.

Completed: Merged the changelog audit and applied the verified release-history and NEXT updates. Reran the G0 Android probe. Proved test-only Supreme wiring for the data-module examples without adding a JS dependency.

Verified by:

- `git apply --reverse --check docs/migration-log/changelog.patch` and byte comparisons against `main:CHANGELOG.md` — PASS.
- `./gradlew :indispensable:docsExamplesPixelAVDAndroidDeviceTest -I /tmp/signum-docs-site.3rJbjwkd/gradle/rerun-device.gradle --no-daemon --no-build-cache --console=plain --no-watch-fs` under the device lock — PASS, one test, no failures.
- `./gradlew -I /tmp/signum-docs-site.3rJbjwkd/gradle/supreme-fixture.gradle :indispensable:supremeProbeSourceSets :indispensable:jvmTest --tests 'at.asitplus.signum.examples.core.SupremeDependencyProbe*' :indispensable:compileTestKotlinJs :indispensable:processAndroidDeviceTestManifest --continue --no-daemon --console=plain --no-watch-fs --max-workers=3` — PASS. JVM ran the probe, JS test sources compiled and Android merged the test manifest.
- `./gradlew -I /tmp/signum-docs-site.3rJbjwkd/gradle/supreme-fixture.gradle :indispensable:docsExamplesIosSimulatorArm64Test :indispensable:docsExamplesPixelAVDAndroidDeviceTest --no-daemon --console=plain --no-watch-fs --max-workers=3 --continue` under the device lock — PASS. Each target selected the original infrastructure probe and the test-only Supreme probe.

State of plan: [x] G0 [ ] G1 inventories [ ] examples [ ] manual [ ] front pages [ ] KDoc [ ] integration. Changelog updates applied.

Next step: Wire the verified test-only dependency for the four data modules, then finish the Phase 1 inventories and catalogue.

Decisions made: Switched workers to GPT-6 Luna at the user's request. Confirmed a shared test source set for JVM, iOS and Android with the example files kept in their specified `src/commonTest/kotlin` paths. The existing common non-example tests keep their full target matrix.

Pending on others: Q-4 review of the two missing CI ports. The restarted Luna workers hit model rate limits. The remaining Phase 1 inventories and ASN.1 parity audit need completion.

Gotchas: A direct `commonTest` dependency on `:supreme` would also reach JS, Wasm and native data-module targets, which lack Supreme variants. Keep the dependency in a source set shared by Supreme's targets.

Resume reading list: `DOCS_ORCHESTRATOR_BRIEF.md` §4, `docs/migration-log/changelog-vet.md`, `docs/migration-log/README.md` and the Phase 1 worker snapshots.

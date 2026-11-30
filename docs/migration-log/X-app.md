# X-app: showcase app composite build, port, Android/iOS builds, app.md, CI proposal

## Status

Phases 1–3, working towards G6. Baseline recorded for the worker handoff.

## Files touched

- `docs/migration-log/X-app.md` and `docs/migration-log/snapshots/X-app/` record migration evidence and snapshots.

## Commands run

- Worktree root: `git log -1 --oneline` → PASS, `aa8667a5d adapt plan`. `git status --untracked-files=no` → PASS, clean tracked state on `docs/overhaul-X-app`. `git merge-base --is-ancestor fix/providerizedEnum-review HEAD` → PASS.
- From `demoapp/`: `./gradlew --version` → PASS, Gradle 8.14.3, embedded Kotlin 2.0.21, launcher JDK 22.0.1 (arm64).
- From `demoapp/`: `./gradlew :composeApp:assembleDebug --console=plain` → FAIL in `:signum:buildlogic:compileKotlin`. Its compiler expected Kotlin metadata 2.0.0 and could not read 2.2.0 (ASP), 2.3.0 (Ktor), or 2.4.0 (Kotlin stdlib and TestBalloon). The build reached the included build before compiling app sources.
- Worktree and Git metadata writes returned `Operation not permitted` under the default sandbox.

## Region inventory

n/a

## API facts

## Stale claims

## Catalogue

n/a

## Wording changes beyond polish

## Defects found

## Requests

## Open questions

## Update 2026-11-30 — composite alignment, port review, and build blocker

### Current status

Blocked before app compilation and linkage by an included-build configuration defect. The root build's `at.asitplus.gradle.modulator` callback eagerly resolves dependencies before Gradle has calculated the `:supreme` project component. Root `buildlogic/**` is orchestrator-owned; see Requests. App source already uses the current provider, DSL, verifier, and ECDH APIs. Android/iOS success and dependencyInsight proof remain open until the root issue is resolved.

### Files touched

- `demoapp/gradle/wrapper/gradle-wrapper.properties` → align wrapper with root Gradle 9.7.1.
- `demoapp/gradle/libs.versions.toml` → Kotlin 2.4.21, Compose 1.9.3, AGP 9.1.1; remove stale Supreme version while retaining a versionless alias.
- `demoapp/settings.gradle.kts` → retain `includeBuild("..")`, add explicit Supreme project substitution, mirror root plugin repositories, and remove the obsolete s01 snapshot endpoint.
- `demoapp/gradle.properties` → preserve the compatibility flags set in the in-progress alignment (`android.builtInKotlin=false`, `android.newDsl=false`). AGP 9.1.1 reports these flags as deprecated; no change to app behavior.
- `demoapp/iosApp/iosApp.xcodeproj/project.pbxproj` → pass `--no-daemon` to the Gradle framework task invoked by Xcode.
- `docs/docs/app.md` → document the composite source, current plugin versions, wrapper/SDK setup and correct Xcode project path; light typo/grammar polish. UI behavior did not change; screenshots were not re-shot.
- `docs/migration-log/X-app.md` and `docs/migration-log/snapshots/X-app/` → evidence and snapshots.

### Commands run

- From the worktree root, `git log -1 --oneline` → PASS, `d83136f13 snapshot(X-app): 001 baseline`; `git merge-base --is-ancestor fix/providerizedEnum-review HEAD` → PASS.
- From `demoapp/`, `./gradlew --no-daemon --version` → PASS, Gradle 9.7.1, embedded Kotlin 2.4.0, launcher JDK 22.0.1.
- From `demoapp/`, `./gradlew --no-daemon :composeApp:tasks --console=plain` → PASS, Gradle configured the composite and listed `linkDebugFrameworkIosSimulatorArm64`. Android SDK autodetection was absent for this invocation; reruns set `ANDROID_HOME` and `ANDROID_SDK_ROOT` explicitly.
- From `demoapp/`, `ANDROID_HOME=/Users/bpruenster/Library/Android/sdk ANDROID_SDK_ROOT=/Users/bpruenster/Library/Android/sdk ./gradlew --no-daemon :composeApp:dependencyInsight --dependency at.asitplus.signum:supreme --configuration androidDebugRuntimeClasspath --console=plain` → FAIL, configuration does not exist. The app's Android compile configuration is `debugCompileClasspath` (shown by the dependency report header).
- From `demoapp/`, `ANDROID_HOME=/Users/bpruenster/Library/Android/sdk ANDROID_SDK_ROOT=/Users/bpruenster/Library/Android/sdk ./gradlew --no-daemon --no-configuration-cache --offline :composeApp:dependencyInsight --dependency at.asitplus.signum:supreme --configuration debugCompileClasspath --console=plain` → FAIL during included build resolution: `Value for :signum:supreme project components has not been calculated yet`.
- From `demoapp/`, `ANDROID_HOME=/Users/bpruenster/Library/Android/sdk ANDROID_SDK_ROOT=/Users/bpruenster/Library/Android/sdk ./gradlew --no-daemon --stacktrace :composeApp:dependencies --configuration debugCompileClasspath --console=plain` → FAIL with the same project-component error. Stack trace reaches `at.asitplus.gradle.modulator.DemodulateKt.demodulate(demodulate.kt:40)` from its `afterEvaluate` callback.
- From `demoapp/`, `ANDROID_HOME=/Users/bpruenster/Library/Android/sdk ANDROID_SDK_ROOT=/Users/bpruenster/Library/Android/sdk ./gradlew --no-daemon :composeApp:assembleDebug --console=plain` → FAIL before source compilation: `Could not determine the dependencies of task ':composeApp:compileDebugJavaWithJavac'`; included `:supreme` project-component error above. No APK produced.
- From `demoapp/`, `ANDROID_HOME=/Users/bpruenster/Library/Android/sdk ANDROID_SDK_ROOT=/Users/bpruenster/Library/Android/sdk ./gradlew --no-daemon :composeApp:linkDebugFrameworkIosSimulatorArm64 --console=plain` → FAIL before compilation/linking with the same included `:supreme` project-component error.
- With `~/.signum-docs-device.lock` held and released by an EXIT trap, from `demoapp/`, `xcodebuild -list -project iosApp/iosApp.xcodeproj` → PASS, scheme `iosApp`.
- With the device lock held and released by an EXIT trap, from `demoapp/`, `xcodebuild -project iosApp/iosApp.xcodeproj -scheme iosApp -configuration Debug -sdk iphonesimulator -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO build` → FAIL in the Xcode Run Script phase when its Gradle framework task reaches the same included-build project-component error. Xcode reports `** BUILD FAILED **`; no simulator app produced. The Xcode project invokes Gradle itself, so this verifies the build phase is wired but not the framework.
- From the worktree root, `actionlint /tmp/showcase-app.yml` → PASS, no diagnostics.
- The old `s01.oss.sonatype.org` plugin repository is absent from demoapp settings. `:composeApp:tasks` configures successfully with the replacement root-mirrored Sonatype snapshot endpoint; full dependency/build verification is blocked as recorded above.

### API facts

- The common app imports the current DSL from `at.asitplus.signum.dsl` and calls the current provider methods inside coroutine launches: `demoapp/composeApp/src/commonMain/kotlin/at/asitplus/cryptotest/App.kt:342-346,417-420,441-444`; those methods are `suspend` in `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/os/SigningProvider.kt:99-101`.
- The app still generates, loads and deletes a persistent platform key, then signs and verifies data: `App.kt:345-371,420-430,441-449,554-562`. No screen or user-visible feature was added or removed.
- The attestation configuration takes a challenge, hardware preference and protection timeout/factors: `supreme/src/commonMain/kotlin/at/asitplus/signum/dsl/SigningProviderDSL.kt:97-123,125-132,160-170`; the app configures these at `App.kt:377-393`.
- The ephemeral ECDH value factory is now a suspend API, `KeyAgreementPrivateValue.ECDH.Ephemeral`: `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/agree/KeyAgreementExtensions.kt:12-23`; the app calls it from its suspend helper at `App.kt:185-188`. `Signer.Ephemeral` also exists as a suspend API at `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/sign/Signer.kt:91-95`; the showcase's JVM actual remains `JKSProvider.Ephemeral()` at `demoapp/composeApp/src/jvmMain/kotlin/at/asitplus/cryptotest/Main.kt:8`.
- The app's `supreme` alias has no Maven version and `settings.gradle.kts` explicitly substitutes it with `:supreme` at lines 20-23. The included `supreme` project declares `api(project(":indispensable"))` at `supreme/build.gradle.kts:90-93`, so Indispensable is transitively the included project. Dependency resolution currently fails before Gradle can print the requested proof; this fact is a source/configuration mapping, not a successful dependencyInsight result.

### Stale claims

- `docs/docs/app.md:13-15` → supported by `demoapp/settings.gradle.kts:20-23` and the common app feature implementations at `App.kt:345-371,554-562`; runtime build remains unverified due to the blocker.
- `docs/docs/app.md:17-18,50,58-64` → retained: platform restrictions and available controls remain reflected by the configuration at `App.kt:373-393` and the platform provider code. Simulator behavior was not smoke-tested; attestation and biometrics remain documented as unsupported there.
- `docs/docs/app.md:25-27` → retained: shared UI and JVM provider are in `App.kt` and `Main.kt:8-13`; JVM-only provider wiring remains platform-specific.
- `docs/docs/app.md:31-48` → corrected wrapper location, Kotlin/AGP versions, SDK setup, APK path context and Xcode project path. `demoapp/iosApp/iosApp.xcodeproj` and scheme `iosApp` were confirmed by `xcodebuild -list`.
- `docs/docs/app.md:65-82` → retained: algorithm selection and key lifecycle `App.kt:348-371,420-449`; ECDH `App.kt:185-189,490-539`; signing/verification `App.kt:554-562`; attestation display `App.kt:163-178`.

### Wording changes beyond polish

- `app.md` → before: build section gave wrapper commands without the composite context, used the wrong `.xcproject` extension, and omitted current plugin versions → after: identifies the parent Signum composite, Kotlin 2.4.21/AGP 9.1.1, `demoapp/` wrapper/SDK setup, APK location and `iosApp.xcodeproj` → reason: make migration instructions match this branch's build configuration. Also corrected `souce` and small grammar errors as light polish.

### Defects found

- Included-build configuration fails while resolving `:composeApp` classpaths. Reproducer: the dependencyInsight, dependency report, Android assemble, iOS framework link and Xcode build commands above. Suspected location is the root convention/modulator path: stack trace shows `DemodulateKt.demodulate(demodulate.kt:40)` attempting eager resolution before `:supreme` project components are calculated. This requires a root buildlogic fix or supported opt-out and cannot be changed in X-app scope.
- AGP 9.1.1 warns that `org.jetbrains.kotlin.multiplatform` is incompatible with `com.android.application` since AGP 9.0. The requested `:composeApp:assembleDebug` task is registered, but this warning remains another compatibility risk until an Android build can proceed.

### Requests

1. **To orchestrator — root buildlogic:** please make the `at.asitplus.gradle.modulator` dependency resolution lazy until included project components are available, or expose a supported opt-out for composite builds. Reproduce from `demoapp/` with `ANDROID_HOME=/Users/bpruenster/Library/Android/sdk ANDROID_SDK_ROOT=/Users/bpruenster/Library/Android/sdk ./gradlew --no-daemon :composeApp:dependencies --configuration debugCompileClasspath --console=plain`. The app's requested dependency is explicitly substituted to `:supreme`; `:supreme` already depends on included `:indispensable`.
2. **To orchestrator — CI proposal; not applied under `.github/`:**

   ```yaml
   name: Showcase App

   on:
     pull_request:
     push:
       branches: [main]

   permissions:
     contents: read

   jobs:
     build:
       name: Build Android and iOS showcase app
       runs-on: macos-latest
       timeout-minutes: 90
       env:
         CI: true
       steps:
         - name: Common setup
           uses: a-sit-plus/internal-workflows/.github/actions/common-setup@main
           with:
             setup-xcode: true
         - name: Build Android debug APK
           working-directory: demoapp
           run: ./gradlew --no-daemon :composeApp:assembleDebug --console=plain
         - name: Build iOS simulator app
           working-directory: demoapp
           run: >-
             xcodebuild -project iosApp/iosApp.xcodeproj -scheme iosApp
             -configuration Debug -sdk iphonesimulator
             -destination 'generic/platform=iOS Simulator'
             CODE_SIGNING_ALLOWED=NO build
   ```

   Stored as `/tmp/showcase-app.yml`; `actionlint /tmp/showcase-app.yml` passes. No path filter is present.
3. **JVM:** `jvmMain` includes the user's untracked `demoapp/composeApp/src/jvmMain/kotlin/at/asitplus/cryptotest/App.jvm.kt` per the brief. I did not read or modify it. Please decide whether to keep it, drop it, or commit it; the JVM target cannot be assessed until the composite build resolves.

### Open questions

- Await root buildlogic fix/opt-out before rerunning dependencyInsight, Android assemble, framework link and Xcode build.
- DependencyInsight has not yet proved `project :supreme` in rendered output because included-build resolution fails first.
- App UI did not change, so `demoapp/app.png` and `demoapp/legend.*` were left unchanged. No simulator smoke run was possible.

## Update 2026-11-30 (resume) — build verification

- Root fix `7b49555d7` (modulator removed) merged; from `demoapp/`, `./gradlew :composeApp:dependencyInsight --dependency at.asitplus.signum:supreme --configuration debugCompileClasspath` → PASS (orchestrator-verified): `at.asitplus.signum:supreme -> project ':signum:supreme' (by composite build)`.
- All Gradle calls with `ANDROID_HOME/ANDROID_SDK_ROOT=/Users/bpruenster/Library/Android/sdk` and `--console=plain -Pkotlin.compiler.execution.strategy=in-process --max-workers=4 -Dorg.gradle.jvmargs=-Xmx6g`.
- `:composeApp:assembleDebug` → first FAIL (`checkDebugAarMetadata`: deps need compileSdk >= 35); fixed `compileSdk = 34` → `36` in `demoapp/composeApp/build.gradle.kts`. Second FAIL (`mergeDebugJavaResource`: 3x `META-INF/LICENSE.md` from BouncyCastle); added `resources.pickFirsts.add("META-INF/LICENSE.md")` in `packaging {}`. Third run → BUILD SUCCESSFUL, APK `demoapp/composeApp/build/outputs/apk/debug/composeApp-debug.apk`. Kotlin sources needed no changes (compile passed against the current API).
- `:composeApp:linkDebugFrameworkIosSimulatorArm64` → PASS (7m52s).
- Xcode (device lock held, EXIT trap): the brief's exact command → FAIL twice. Run 1: nested `xcodebuild` for `:signum:cinterop:buildIphoneos` crashed ("Xcode build system has crashed"; transient; the same task passes standalone and was UP-TO-DATE afterwards). Run 2: `:composeApp:syncComposeResourcesForIos` MissingValueException because the generic destination exports `ARCHS=arm64 x86_64`. Run 3 with extra `ARCHS=arm64 ONLY_ACTIVE_ARCH=NO` → `** BUILD SUCCEEDED **`. Command: `xcodebuild -project iosApp/iosApp.xcodeproj -scheme iosApp -configuration Debug -sdk iphonesimulator -destination 'generic/platform=iOS Simulator' ARCHS=arm64 ONLY_ACTIVE_ARCH=NO CODE_SIGNING_ALLOWED=NO build`. (pbxproj temporarily got `--stacktrace`, restored; unchanged.) Lock released.
- JVM: `:composeApp:compileKotlinJvm` → BUILD SUCCESSFUL in this worktree, which has no `App.jvm.kt` (not copied/read). Keep/drop decision left to the user; the app compiles on JVM without it.
- `docs/docs/app.md`: added API 36 note and the simulator `xcodebuild` command incl. `ARCHS=arm64`.
- Smoke decision: UI unchanged, no simulator run; screenshots untouched. Not smoke-tested.
- Open: `ARCHS=arm64` requirement should also go into the CI proposal (add `ARCHS=arm64` to its xcodebuild step).

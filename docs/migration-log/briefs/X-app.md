# X-app brief: showcase app (`demoapp/`) as a composite build, ported, building on Android and iOS

> This brief is self-contained. If it conflicts with `DOCS_MIGRATION_PLAN.md`, the plan wins: stop, and ask the orchestrator through the *Requests* section of your log.

## 0. Context

* Repository: `/Users/bpruenster/Documents/0000_OSS/signum` (Kotlin Multiplatform crypto library *Signum*). The
  showcase app lives in `demoapp/` and has its own Gradle wrapper and settings.
* Work only in your own git worktree on branch `docs/overhaul-X-app`, created by the orchestrator from the current
  `docs/overhaul` tip. The library base is `fix/providerizedEnum-review` @ `8ab652651`.
* You run **in parallel with Phases 1 to 3** of the documentation migration, and start when the orchestrator
  launches Phase 1.
* State found on 2026-11-30: `demoapp/settings.gradle.kts` already has `includeBuild("..")`, but
  `demoapp/gradle/libs.versions.toml` pins `supreme = "0.10.2"`, Kotlin `2.2.21` and AGP `8.12.3`, while the root
  build uses Kotlin `2.4.21` and AGP `9.1.1`. `composeApp` declares `jvm()`, `androidTarget` and
  `iosArm64`/`iosSimulatorArm64` with framework `ComposeApp`. The Xcode project is `demoapp/iosApp/iosApp.xcodeproj`.

## 1. Goal and definition of done

The app builds against the **local** Signum sources (composite build, real dependency substitution), uses the
current Supreme API, and builds for Android (debug APK) and the iOS simulator. `docs/docs/app.md` describes it
correctly, and a CI workflow for it is proposed.

Done means all of these hold, recorded in your log with exact commands:
1. Proof that `at.asitplus.signum:supreme` (and transitively `indispensable`) resolves to the included build's
   projects, not to Maven artefacts.
2. `:composeApp:assembleDebug` is BUILD SUCCESSFUL.
3. The iOS framework links, and `xcodebuild` for the simulator succeeds with `CODE_SIGNING_ALLOWED=NO`.
4. The app keeps its existing functionality; nothing is added.
5. `app.md` is updated (wording rules in §4), with images re-shot only if the UI changed.
6. `showcase-app.yml` is proposed under *Requests* and passes `actionlint`.
7. Snapshots are committed and the working tree is clean.

## 2. Files

**You own** (the plan's ownership row, verbatim):
`| X-app | \`app.md\` | \`demoapp/**\` (except \`demoapp/main.json\`, which is untracked user data), proposes \`.github/workflows/showcase-app.yml\` | — |`

So: `docs/docs/app.md`, everything tracked under `demoapp/` except the files below, your log
`docs/migration-log/X-app.md` and `docs/migration-log/snapshots/X-app/**`. Images `demoapp/app.png`,
`demoapp/legend.png`/`legend.svg` only if the UI changed.

**You may request (via the log):** `.github/workflows/showcase-app.yml` (the orchestrator owns workflows and
applies it), and any change to root or module build files, `settings.gradle.kts`, `buildlogic/**` or
`gradle/libs.versions.toml` (orchestrator-owned).

**Never touch:**
* the user's untracked files: **`demoapp/main.json`**,
  **`demoapp/composeApp/src/jvmMain/kotlin/at/asitplus/cryptotest/App.jvm.kt`**, `.codex/`, `repo/`, `review/`,
  `buildlogic/gradle.properties`, `docs/.cache/`, `docs/provider-opening/`, and every `*_PLAN.md` except
  `DOCS_MIGRATION_PLAN.md`;
* library sources (`indispensable*/`, `supreme/`, `internals*/`): if the app needs a library change, log it under
  *Defects found* or *Requests*;
* other docs pages, `docs/mkdocs.yml`, `docs/tools/**`, `CHANGELOG.md`, `DOCS_*.md`;
* every other plan or review file. Don't read them for guidance.

## 3. Settled inputs (verbatim from the plan)

**D-14:** Showcase app: a composite build with `includeBuild("..")`, consuming the local Signum through dependency
substitution. A new macOS CI workflow builds the Android debug APK and the iOS app for the simulator.

**§5.6 Showcase app (X-app, Phases 1 to 3 in parallel):**
* `demoapp/settings.gradle.kts`: keep `includeBuild("..")`, and drop the stale `s01` snapshot repo where it's no
  longer needed. Make sure the substitution really takes effect (`./gradlew :composeApp:dependencies` shows the
  `project :supreme` substitution), and remove the pinned `supreme` version or make it irrelevant.
* Port `composeApp` to the current Supreme API: suspend providers, new DSL packages, key management, and
  attestation configuration. Keep the existing functionality and don't add features.
* Make the AGP/Kotlin/Compose versions compatible with the root build.
* Build `:composeApp:assembleDebug`, plus the iOS framework and `xcodebuild` for the simulator
  (`CODE_SIGNING_ALLOWED=NO`). Record the commands.
* Propose `.github/workflows/showcase-app.yml` (macOS, PR + push to main, no path filter). The orchestrator owns
  the file and applies it.
* Update `app.md` (wording per D-10). Re-shoot `app.png`/`legend.*` **only** if the UI changed, and say so in the
  log if it couldn't be done.

## 4. Rules

* **D-1:** the source on this branch is the only source of truth. Every statement in `app.md` about what the app or
  Signum does must be true for the ported code. Back it in the *API facts* table of your log.
* **D-10 (wording and spelling):** keep the existing `app.md` wording. Allowed light polish: shorter overly long
  sentences, Oxford-spelling British English in prose (keep `-ize`/`-ization`, but `behaviour`, `colour`, `licence`
  (noun), `centre`). **Never respell identifiers, library names or API terms.** Keep the sprinkled tongue-in-cheek
  tone, e.g. "Only Apple could fix this, but this is unlikely to ever happen." Anything beyond polish goes under
  *Wording changes beyond polish* (page → before → after → reason).
* **D-2 (no verbatim code in the manual):** `app.md` may not gain code fences. Plist or manifest content is
  described in prose, or the orchestrator includes it from the real app files.
* **D-14:** see §3.
* **D-16:** never push, publish, tag or change versions. Commit only on `docs/overhaul-X-app`.
* Don't add features, screens or dependencies beyond what the port needs.

## 5. Steps

1. **Record the baseline.** Run `git log -1 --oneline`, `git status`, and from `demoapp/`:
   `./gradlew --version`. Try `./gradlew :composeApp:assembleDebug --console=plain` and record the failure
   (expected: version or API mismatches).
   *Done means:* the log holds the baseline state and the first errors.

2. **Align build versions.** Make the demo app's Kotlin, AGP, Compose and plugin versions compatible with the root
   build (root: Kotlin `2.4.21`, AGP `9.1.1`; see the root `gradle/libs.versions.toml`). In
   `demoapp/settings.gradle.kts` keep `includeBuild("..")`, and remove the `s01.oss.sonatype.org` snapshot repository
   if nothing needs it (prove it by building without it). Mirror whatever `pluginManagement` repositories the root
   settings need for the included build.
   *Done means:* Gradle configures the composite build without errors (`./gradlew :composeApp:tasks` from `demoapp/`).

3. **Prove substitution.** From `demoapp/`, run:
   ```
   ./gradlew :composeApp:dependencyInsight --dependency at.asitplus.signum:supreme --configuration androidDebugRuntimeClasspath --console=plain
   ```
   (if that configuration name doesn't exist, list them with `./gradlew :composeApp:dependencies --console=plain`
   and pick the Android debug runtime classpath). The output must show the dependency substituted by the
   included build's project (`project :supreme`). Then make the pinned version irrelevant: remove `supreme` from the
   version catalogue's `[versions]` (keep a version-less library alias if the catalogue requires one), or leave the
   version and document that substitution overrides it. Prefer removal.
   *Done means:* the dependencyInsight excerpt is in the log.

4. **Port the app to the current API.** Fix every compilation error in `composeApp` against the current Supreme and
   Indispensable API:
   * provider functions are `suspend`;
   * DSL packages moved (`at.asitplus.signum.dsl…`);
   * key management (`createSigningKey`/`getSignerForKey`/`deleteSigningKey`);
   * `Signer.Ephemeral`;
   * `InvalidSignature` is now `at.asitplus.signum.indispensable.sign.InvalidSignature`;
   * attestation configuration.

   Look up each replacement in the library's main sources and record it in *API facts* (`path:line`). Keep behaviour
   and UI identical wherever the API allows. Where a feature can't be preserved, stop and escalate (§7).
   *Done means:* every target that `assembleDebug` and the iOS framework need compiles.

5. **The JVM target.** `composeApp` declares `jvm()` with `jvmMain` dependencies, but the only `jvmMain` source
   (`App.jvm.kt`) is **the user's untracked file**. Don't read it into your work, edit it or delete it. If the JVM
   target fails to compile because it's missing or incomplete, don't build JVM. Record it under *Requests* ("JVM
   target depends on untracked App.jvm.kt: keep, drop, or user to commit?"). Android and iOS are the deliverables.
   *Done means:* the JVM situation is recorded, with no change to the untracked file.

6. **Android build.** Run `./gradlew :composeApp:assembleDebug --console=plain` from `demoapp/`.
   *Done means:* BUILD SUCCESSFUL; record the APK path.

7. **iOS build.** Take the device lock first, so no other agent uses the simulator or emulator at the same time:
   ```
   until mkdir ~/.signum-docs-device.lock 2>/dev/null; do sleep 30; done
   ```
   From `demoapp/`, link the simulator framework (find the exact task with
   `./gradlew :composeApp:tasks --all | grep -i 'link.*IosSimulatorArm64'`, e.g.
   `:composeApp:linkDebugFrameworkIosSimulatorArm64`). Then list schemes with
   `xcodebuild -list -project iosApp/iosApp.xcodeproj` and build:
   ```
   xcodebuild -project iosApp/iosApp.xcodeproj -scheme <scheme from -list> -configuration Debug \
     -sdk iphonesimulator -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO build
   ```
   (If the Xcode project builds the framework through a Gradle run-script phase, the `xcodebuild` call covers both
   steps; record which applies.) Release the lock right after: `rmdir ~/.signum-docs-device.lock`.
   *Done means:* `** BUILD SUCCEEDED **` is recorded and the lock is released.

8. **Optional smoke run** (only if it helps verify that `app.md` is accurate; same lock): launch on the simulator or
   pixelAVD, and capture screenshots only to compare against `demoapp/app.png`. Attestation and biometrics don't work
   on the simulator (as `app.md` already says).
   *Done means:* you have decided whether the UI changed, and why.

9. **Update `app.md`.** Correct every statement that no longer holds: build instructions (composite build, Kotlin
   and AGP versions, any KDoctor note), functionality list, platform notes. Keep the structure, headings and tone.
   Re-shoot `app.png`/`legend.*` only if the UI changed; if you can't, say so in the log.
   *Done means:* every changed claim has an *API facts* or command reference, and *Wording changes beyond polish* is
   filled where applicable.

10. **Propose the CI workflow.** Write the proposed `showcase-app.yml` text into your log under *Requests*, not into
    `.github/`. Requirements: `runs-on: macos-latest`; triggers `pull_request` and `push` to `main`; **no path
    filter**; setup via `a-sit-plus/internal-workflows/.github/actions/common-setup@main` with `setup-xcode: true`
    (as `.github/workflows/docs-check.yml` does); then the step 6 and 7 commands. Save it to a temporary file outside
    the repository and run `actionlint <tmpfile>`; it must report nothing.
    *Done means:* the YAML and a clean `actionlint` result are in the log.

11. **Hand over.** Set *Status* to "done, ready for G6 integration" and take the final snapshot.

## 6. Logging and snapshots

Main log `docs/migration-log/X-app.md`. Append, never rewrite history. Anything not in the log counts as not done,
and claims without evidence are rejected at the gate.
```
# X-app: showcase app composite build, port, Android/iOS builds, app.md, CI proposal
## Status            (phase, done / blocked, one line)
## Files touched     (path → why)
## Commands run      (exact command → result: PASS/FAIL + relevant output excerpt)
## Region inventory  (n/a for X-app)
## API facts         (claim in app.md or port decision → evidence path:line or test name)
## Stale claims      (app.md:line → verdict → evidence)
## Catalogue         (n/a for X-app)
## Wording changes beyond polish (page → before → after → reason)
## Defects found     (symptom → reproducer → suspected location)
## Requests          (to orchestrator / other agent; incl. showcase-app.yml text)
## Open questions
```

**Snapshots:** after every completed task (each step above), write
`docs/migration-log/snapshots/X-app/<NNN>-<kebab-task>.md` (`NNN` zero-padded and increasing), copy it over
`docs/migration-log/snapshots/X-app/LATEST.md`, and commit the snapshot together with the work it describes in one
commit `snapshot(X-app): <NNN> <task>`. Leave the working tree clean after every snapshot (the user's untracked files
stay untracked and untouched). Never snapshot mid-task.
```
# X-app snapshot <NNN>: <task>
Branch / commit:     <branch> @ <sha of this commit's parent> (+ this commit)
Phase / gate:        <phase>, working towards <gate>
Completed:           <the task just finished, 1–3 lines, with files>
Verified by:         <exact commands run for this task → PASS/FAIL, target(s)>
State of plan:       <checklist of this agent's tasks: [x] done / [ ] open, in order>
Next step:           <the single next action, concrete enough to start without re-reading the sources>
Decisions made:      <non-obvious choices + why (also mirrored in the main log)>
Pending on others:   <requests sent, to whom, status>
Gotchas:             <things that cost time and would cost the next model time too>
Resume reading list: <the minimal files to read to resume>
```

## 7. Stop and escalate when …

* existing app functionality can't be kept with the current API (name the feature and the missing API);
* the port seems to need a library change;
* the composite build needs changes to root build files, `settings.gradle.kts`, `buildlogic/**` or the root
  version catalogue (request them; don't make them);
* the JVM target depends on the untracked `App.jvm.kt` (step 5);
* the device lock has been held by another agent for more than an hour (report it, don't delete it);
* the base moved (`git merge-base --is-ancestor fix/providerizedEnum-review HEAD` fails).

## 8. Gotchas

* Substitution can silently fail. A build that "works" may still be using Maven artefacts. Only the dependencyInsight
  output proves it (step 3).
* The included build (`..`) applies Signum's own conventions (TestBalloon, the Android managed device, docs mode).
  Don't invoke `docsExamples*` or `mkDocs*` tasks from the demo app: they switch the whole build into docs mode.
* `disableAppleTargets` (environment variable or Gradle property) removes the iOS targets. Make sure it isn't set
  for the iOS build.
* Hardware-backed features differ on simulators and emulators: attestation and biometrics don't work on the iOS
  simulator, and the pixelAVD (`aosp-atd`) image has no StrongBox. `app.md` must not promise them there.
* Device runs (simulator, emulator) are serialized across all agents with `~/.signum-docs-device.lock`. Always
  release it, even after a failure: use `trap 'rmdir ~/.signum-docs-device.lock' EXIT` in scripts.
* The demo app has its own `gradlew` and `gradle/` directory. Run Gradle from `demoapp/`.

## 9. Resume protocol

A new or switched model reads, in order: this brief → `docs/migration-log/X-app.md` →
`docs/migration-log/snapshots/X-app/LATEST.md` → the files in its *Resume reading list*. Then it checks that
`git status` is clean (apart from the user's untracked files) and that `HEAD` matches the snapshot's commit, and
continues at *Next step*, nowhere else. If the device lock directory exists and was created by this agent before an
interruption, check `docs/migration-log/X-app.md` for an unreleased lock, and release it only if the log shows this
agent took it.

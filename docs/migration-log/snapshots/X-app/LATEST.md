# X-app snapshot 001: baseline

Branch / commit:     docs/overhaul-X-app @ aa8667a5d (+ this commit)
Phase / gate:        Phases 1–3, working towards G6
Completed:           Recorded the branch, wrapper and first Android build failure in the X-app log.
Verified by:         git status --untracked-files=no → clean initially. From demoapp/, ./gradlew --version → 8.14.3. ./gradlew :composeApp:assembleDebug --console=plain → FAIL in the included build's compileKotlin due to incompatible Kotlin metadata.
State of plan:       [x] baseline / [ ] version alignment / [ ] substitution / [ ] port / [ ] JVM disposition / [ ] Android / [ ] iOS / [ ] smoke decision / [ ] app.md / [ ] CI proposal / [ ] handover
Next step:           Align the demoapp wrapper with the root Gradle 9.7.1 wrapper, then align Kotlin and AGP in demoapp/gradle/libs.versions.toml per brief §5.2.
Decisions made:      Record the initial Gradle failure before changing build files.
Pending on others:   None.
Gotchas:             The app wrapper controls the Kotlin version used to compile the included build's Gradle logic. The default sandbox denied worktree and Git metadata writes.
Resume reading list: docs/migration-log/briefs/X-app.md §5.2, docs/migration-log/X-app.md, demoapp/gradle/libs.versions.toml, gradle/libs.versions.toml

---

## Latest snapshot

Current snapshot: [002 — composite port and build blocker](002-composite-port-and-build-blocker.md)
Baseline history: [001 — baseline](001-baseline.md)

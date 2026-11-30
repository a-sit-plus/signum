# X-app snapshot 003: builds verified

Branch / commit:     docs/overhaul-X-app (this commit)
Completed:           dependencyInsight proof logged; assembleDebug, iOS framework link, Xcode simulator build and JVM compile all succeed.
Verified by:         See "Update 2026-11-30 (resume)" in docs/migration-log/X-app.md for exact commands.
State of plan:       all items done except handover; smoke test not run (UI unchanged).
Next step:           Handover to orchestrator.
Decisions made:      compileSdk 36; pickFirst META-INF/LICENSE.md; xcodebuild needs ARCHS=arm64 with generic simulator destination.
Pending on others:   User decides on keeping untracked App.jvm.kt. Orchestrator: add ARCHS=arm64 to the CI proposal.
Gotchas:             Nested xcodebuild (cinterop) can crash once transiently; retry.
Resume reading list: docs/migration-log/X-app.md

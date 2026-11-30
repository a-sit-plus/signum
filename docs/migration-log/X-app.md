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

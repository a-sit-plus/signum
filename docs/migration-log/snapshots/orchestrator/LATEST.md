# Orchestrator snapshot 025: Scope correction and changelog wording

Branch / commit: `docs/overhaul` @ `23fec1623` (+ this snapshot)

Phase / gate: G1 met, Phase 2 in progress. Orchestration was handed over from Codex to Claude (Opus orchestrator,
Sonnet workers).

Completed: Reverted snapshot 023's "upgrade instructions deferred" scope, which the user confirmed was a misunderstanding.
Restored the awesn1 page spec (§5.3.2: coordinate swaps, package mapping, status column, original tone samples), D-6,
the A-asn1 brief and the S-josef *Migration* section instruction. Restored the maintainer's CHANGELOG `NEXT` wording:
headline, `JwsSigned` (use `JwsCompact`), the `EphemeralKey` line and the `getOrThrow()` hint. Kept X-log's factual
corrections (iOS legacy-key lookup, new provider and Keychain entries, 3.25.0 and 3.26.0 sections).

Verified by: `git apply -R --check` on the selected 023 hunks — PASS. `816d4821f` backs the `Crypto`-prefix entry
(`typealias CryptoSignature = Signature` etc.).

State of plan: [x] G0 [x] G1 [ ] G2 examples [ ] G3 module pages [ ] G4 front pages [ ] G5 KDoc [ ] G6 integration.

Next step: Finish Phase 2 waves (wave 1: S-core, S-sup, S-ext running; then S-pkix, S-josef, S-cosef; then S-plat,
A-asn1). Fix the X-app `modulator` blocker for included builds.

Decisions made (user, 2026-11-30): Upgrade instructions are in scope as originally settled. The CHANGELOG keeps the
maintainer's wording; only facts are corrected. The iOS attestation example stays: it requests attestation and asserts
unavailability on the simulator, since the simulator cannot attest. Kept from 023: S4/S6/S16 source-accurate
round-trip wording, mobile provider initialization in prose, Q-3 resolution.

Pending on others: Phase 2 example agents. X-app asks whether the user's untracked `App.jvm.kt` is kept.

Gotchas: Worker worktrees for wave 1 still carry the pre-correction briefs; this only matters for Phase 3 pages, so
merge `docs/overhaul` into each worker branch before Phase 3. The S-josef Phase 1 log only exists as a stale
uncommitted draft in its worktree; its findings are in the committed S-josef snapshots 001–004.

Resume reading list: this snapshot, `DOCS_MIGRATION_PLAN.md` scope note and §5.3.2, worker `LATEST.md` snapshots.

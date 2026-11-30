# S-plat: Android/iOS platform sections and iOS conversions
## Status
Phase 1 in progress; platform source and stale-claim sweep underway, not yet at G1.
## Files touched
- `docs/migration-log/S-plat.md` → Phase 1 evidence and decisions.
- `docs/migration-log/snapshots/S-plat/001-setup.md`, `LATEST.md` → committed resume point.
## Commands run
- `git status --porcelain=v1 && git log -1 --oneline` → PASS; clean worktree at `aa8667a5d adapt plan`.
- `find docs/migration-log/snapshots -maxdepth 2 -type f -print | sort` → PASS; no S-plat prior snapshot; only orchestrator snapshots present.
- `cat docs/migration-log/briefs/S-plat.md` → PASS; complete brief read.
- `cat docs/migration-log/STYLE_GUIDE.md` → PASS; complete style guide read.
## Region inventory
Phase 1 only; none implemented. Catalog verdicts are being recorded below.
## API facts
- Android/iOS share the platform `createSigningKey`, lookup, deletion, hardware, protection and attestation DSL; see `supreme/src/commonMain/kotlin/at/asitplus/signum/dsl/SigningProviderDSL.kt:97-176`.
- Platform-specific StrongBox, Secure Enclave, Keychain availability and prompt controls are in `supreme/src/androidMain/kotlin/at/asitplus/signum/dsl/AndroidKeyStoreDSL.kt:7-56` and `supreme/src/iosMain/kotlin/at/asitplus/signum/dsl/IosKeychainProviderDsl.kt:3-19`.
## Stale claims
Initial page review found claims needing line-by-line verdicts: `supreme.md` provider initialization (54-61), key generation and protection (106-219), key loading/deletion (221-249), attestation (689-717), ECDH (719-755); `indispensable.md` iOS SecKey conversions (159-177); `features.md` iOS attestation and Android ECDH (42-64). Full verdicts remain in progress.
## Catalogue
Initial discrepancy and feasibility findings:
- **Plan contradiction — provider initialization:** §4.1 says S-plat owns “provider init per platform”; §5.1.1 lists `supreme-init` as common and `supreme-init-jks` as JVM only, with no Android/iOS initialization entry. The brief repeats both assignments. Request an explicit scope decision; no platform init snippet is being added absent a settled entry.
- **Potentially not feasible — iOS attestation snippet:** settled catalogue requires a request-and-read iOS attestation example (`supreme-attestation-ios`) derived from `iosTest` and green on the simulator. The brief says simulator has no attestation. Need determine whether the simulator can truthfully assert a request/read result or only rejection; if it cannot exercise the required behavior, flag not feasible with exact implementation/test evidence. No example is being written before G1.
Full per-entry verdicts remain in progress.
## Wording changes beyond polish
None.
## Defects found
None confirmed.
## Requests
- To orchestrator: resolve the §4.1 / §5.1.1 provider-initialization ownership mismatch. Evidence: `DOCS_MIGRATION_PLAN.md:260-288` (S-plat row) and `DOCS_MIGRATION_PLAN.md:430-464` (snippet list; verify exact current lines before gate).
- To orchestrator: settle how the required `supreme-attestation-ios` request/read entry can meet its required simulator target given the stated simulator limitation. Evidence review in progress; no replacement proposed.
## Open questions
- Can simulator tests validate iOS attestation request/read output without requiring simulator attestation support?

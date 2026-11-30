# orchestrator snapshot 011: features.md layout settled (§5.4.1); cryptography-kotlin spike done
Branch / commit:     docs/overhaul @ c5d320ac6 (+ this commit "snapshot(orchestrator): 011 features-ck-spike")
Phase / gate:        Phase 0 done (G0 met); pre-handover design with the user; working towards Phase 1 launch
Completed:           §5.4.1 features.md layout (6 tables; heading "Signum vs. cryptography-kotlin" fixed by the user).
                     Spike on branch spike/ck-provider @ c23456a3d: cryptography-kotlin 0.6.0 provider (74 code lines)
                     for SignatureVerifierProvider + InMemoryKeysProvider on JS/WebCrypto; jsNodeTest green incl. X.509
                     certificate signature verification; wrong-data probe failed as expected. Q-10 opened.
Verified by:         ./gradlew :ck-provider-spike:compileTestKotlinJs (PASS); :ck-provider-spike:jsNodeTest (PASS,
                     2 tests; temporary SanityProbe FAILED with InvalidSignatureException at the provider, then removed).
State of plan:       [x] Phase 0  [x] Q-6..Q-9  [x] catalogue  [x] D-17/D-18 + §2.1  [x] §5.1.1  [x] §5.3.1  [x] §5.3.2
                     [x] §5.4.1  [ ] Q-10 (spike → example/framing/API findings)  [ ] orchestrator handover brief
                     [ ] Phase 1 … G6
Next step:           Settle Q-10 with the user.
Decisions made:      User: heading stays "Signum vs. cryptography-kotlin"; table layout defaults accepted.
Pending on others:   User: Q-10.
Gotchas:             The spike module exists only on spike/ck-provider; docs/overhaul has no ck dependency. The JS target is
                     not yet part of the docs-mode pipeline (JVM/iOS/pixelAVD only).
Resume reading list: DOCS_MIGRATION_PLAN.md (§5.4.1, §8), this snapshot, `git show c23456a3d`

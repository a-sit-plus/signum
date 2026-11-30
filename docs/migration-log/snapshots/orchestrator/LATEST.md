# orchestrator snapshot 012: provider-owned ec { } block verified (spike finding 1 withdrawn)
Branch / commit:     docs/overhaul @ ae927c872 (+ this commit "snapshot(orchestrator): 012 ck-ec-block")
Phase / gate:        Phase 0 done (G0 met); pre-handover design with the user; working towards Phase 1 launch
Completed:           Spike branch spike/ck-provider @ 4186fa632: the provider defines its own CkEcdsaConfiguration +
                     `EphemeralSignerConfiguration.ec` via the public `_algSpecific.defaultOption(...)`; jsNodeTest
                     3/3 PASS incl. P-384/SHA-384 selection. Plan §5.4.1 finding 1 rewritten as "not a limitation".
Verified by:         ./gradlew :ck-provider-spike:jsNodeTest (PASS, 3 tests) on spike/ck-provider.
State of plan:       [x] Phase 0 … [x] §5.4.1  [ ] Q-10 (E14? framing; remaining findings 2–3: sync verifierFor /
                     createSignerForKey vs async WebCrypto, InvalidSignature lives in Supreme)  [ ] handover brief  [ ] Phase 1…
Next step:           Settle Q-10 with the user.
Decisions made:      none new (finding corrected by experiment).
Pending on others:   User: Q-10.
Gotchas:             The spike module exists only on spike/ck-provider. Don't merge it into docs/overhaul without a decision.
Resume reading list: DOCS_MIGRATION_PLAN.md (§5.4.1, §8), this snapshot, `git log spike/ck-provider -2`

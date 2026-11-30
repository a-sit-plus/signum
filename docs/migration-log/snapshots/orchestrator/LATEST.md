# orchestrator snapshot 013: E14 settled; InvalidSignature moved; sync factories confirmed as design
Branch / commit:     docs/overhaul @ 4f98cea4b (merge of refactor/invalid-signature) (+ this commit "snapshot(orchestrator): 013 e14-invalidsignature")
Phase / gate:        Phase 0 done (G0 met); pre-handover design with the user; working towards Phase 1 launch
Completed:           Library: InvalidSignature moved to indispensable (refactor/invalid-signature @ 87a0a4917; deprecated
                     typealias in Supreme; CHANGELOG). Merged into docs/overhaul and spike/ck-provider. Spike @ 16d823962:
                     shared InvalidSignature; signer for an existing key with sync factory and async import on first sign;
                     jsNodeTest 4/4. Plan: E14 row; §5.4.1 findings rewritten; comparison must cross-ref E14; Q-10 resolved.
Verified by:         compileTestKotlinJvm (indispensable, supreme, josef, cosef, pkix, extensibility-test) +
                     compileKotlinIosSimulatorArm64 (supreme) + compileTestKotlinIosSimulatorArm64 (extensibility-test):
                     BUILD SUCCESSFUL; josef JwsVerifierTest + supreme Verifier/ECDSA/RSA verifier suites: 0 failures;
                     ck-provider-spike jsNodeTest: 4 tests PASS.
State of plan:       [x] Phase 0 … [x] §5.4.1  [x] Q-10  [ ] refactor/invalid-signature into fix/providerizedEnum (user's call)
                     [ ] docs-mode JS target (§3.3) for E14  [ ] orchestrator handover brief  [ ] Phase 1 … G6
Next step:           Ask the user whether to merge refactor/invalid-signature into fix/providerizedEnum; then add the JS
                     target to docs mode (§3.3) or fold it into the handover brief.
Decisions made:      User: E14 as a separate example block; InvalidSignature to indispensable. Experiment: sync factories
                     are a deliberate design (factories wire, operations are suspend).
Pending on others:   User: merge target for refactor/invalid-signature.
Gotchas:             E14 needs a JS target in the docs pipeline, which today runs JVM/iOS/pixelAVD only. The typed
                     EcdsaAlgorithm.signerFor needs ECDSASigner (incl. ECDH).
Resume reading list: DOCS_MIGRATION_PLAN.md (§5.1 E14, §5.4.1, §8), this snapshot, `git log spike/ck-provider -3`,
                     `git show 87a0a4917 --stat`

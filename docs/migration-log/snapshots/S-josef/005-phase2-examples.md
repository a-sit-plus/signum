# S-josef snapshot 005: Phase 2 examples (E4, E5, E6, josef-*)
Branch / commit:     docs/overhaul-S-josef @ 7b49555d7 (+ this commit)
Phase / gate:        Phase 2 done, working towards G2
Completed:           22 regions in four files under `indispensable-josef/src/commonTest/kotlin/at/asitplus/signum/examples/josef/` (JoseExamples, JwtExample, MultiSignerJwsExample, JwksRotationExample); log `docs/migration-log/S-josef.md` created.
Verified by:         `:indispensable-josef:docsExamplesJvmTest` PASS (12 tests); `docsExamplesIosSimulatorArm64Test` PASS (12, lock held); `docsExamplesPixelAVDAndroidDeviceTest` PASS (12, lock held); `:indispensable-josef:jvmTest` PASS (341 tests); checker: only "region unused" violations.
State of plan:       [x] Phase 1 [x] E4 [x] E5 [x] E6 [x] josef-* regions [x] 3-target runs [ ] Phase 3 page (not started)
Next step:           Phase 3 only when instructed: rewrite `docs/docs/indispensable-josef.md` using the region table in the log; first merge `docs/overhaul` again and wait for the `base_path` entry (see log Requests).
Decisions made:      Shared model types `AppHeader` (`josef-jws-custom-header`) and `AppClaims` (`josef-jwt-claims`) are regions in the same package, reused by all examples. E5 uses ES256 + ES384 because `JwsSigner` picks signers by algorithm. Tamper cases are produced on the wire JSON (public API only) outside regions. Symmetric JWK uses the vararg `toJsonWebKey` overload because the plain overload leaves `kty` unset (defect logged).
Pending on others:   Orchestrator: `base_path` entry `../indispensable-josef/src/commonTest/kotlin`.
Gotchas:             `SignatureVerifier.verify(ByteArray, Signature)` needs `import at.asitplus.signum.indispensable.sign.verify`. `InvalidSignature` is a Throwable. Annotation markers `/* (n)! */` already sit in regions; the page lists must match their counts.
Resume reading list: `docs/migration-log/S-josef.md`, the four example files, snapshots 001-004.

# A-asn1 snapshot 004: Phase 2 seam examples

Branch / commit:     docs/overhaul-A-asn1 @ merge of docs/overhaul (7b49555d7) (+ this commit)
Phase / gate:        Phase 2 done, working towards G2
Completed:           `Asn1InteropExamples.kt` (regions asn1-seam-tlv, -builder, -kxs), commonTest, package at.asitplus.signum.examples.core.
Verified by:         `:indispensable:docsExamplesJvmTest`, `...IosSimulatorArm64Test`, `...PixelAVDAndroidDeviceTest` all PASS (3 tests each for the suite); separate `:indispensable:jvmTest` PASS.
State of plan:       [x] Phase 1 [x] Phase 2 seams [ ] Phase 3 page (not started; not in this task)
Next step:           Phase 3 when ordered: rewrite docs/docs/indispensable-asn1.md; kxs seam must say the key is carried as awesn1 `SubjectPublicKeyInfo`.
Decisions made:      kxs seam uses SubjectPublicKeyInfo because Signum semantic types have no contextual DER serializer. Package `examples.core` per brief.
Pending on others:   nav label rename to "ASN.1 (awesn1)" (Phase 3 request).
Gotchas:             zsh does not word-split `$F`; pass Gradle flags literally. Background device runs: lock must be taken inside the same command.
Resume reading list: docs/migration-log/A-asn1.md (Phase 2 section), Asn1InteropExamples.kt

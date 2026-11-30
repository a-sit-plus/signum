# A-asn1 snapshot 005: Phase 3 page and seam rework
Branch / commit:     docs/overhaul-A-asn1 @ parent (+ this commit)
Phase / gate:        Phase 3, working towards G3
Completed:           Asn1InteropExamples reworked (asn1-seam-pem/nopem/builder); indispensable-asn1.md rewritten.
Verified by:         docsExamplesJvm/IosSimulatorArm64/PixelAVD tests PASS (3 tests each); mkdocs strict PASS; checker clean.
State of plan:       [x] seam rework [x] page [ ] orchestrator nav rename
Next step:           none; await G3.
Decisions made:      dropped tlv and kxs regions; Enumerable row marked moved to Signum.
Pending on others:   nav rename; removals in indispensable.md, examples.md, features.md.
Gotchas:             SignatureAlgorithm.ECDSAwithSHA256 is deprecated; use EcdsaAlgorithm.withSHA256.
Resume reading list: docs/migration-log/A-asn1.md

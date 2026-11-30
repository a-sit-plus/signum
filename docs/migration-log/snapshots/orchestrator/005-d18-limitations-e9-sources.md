# orchestrator snapshot 005: D-18 extensibility limitation; E9 sources
Branch / commit:     docs/overhaul @ 8870228f7 (+ this commit "snapshot(orchestrator): 005 d18-limitations-e9-sources")
Phase / gate:        Phase 0 done (G0 met); pre-handover design with the user; working towards Phase 1 launch
Completed:           New decision D-18: this release does not fully providerize symmetric/asymmetric encryption, key
                     agreement (incl. HPKE), KDFs, josef or cosef; documented in extensibility.md "Current limitations",
                     in the module admonitions (limitation line on supreme/indispensable/josef/cosef pages) and in
                     features.md. E11 restricted to X.509/ASN.1 (no JOSE/COSE). E9 re-proposed as NIST SP 800-132
                     (PBKDF2) + SP 800-38D (AES-GCM) with parameters as associated data; age (C2SP) as alternative;
                     Fernet rejected (GitHub-only community spec). New open question Q-9 (KDF gap).
Verified by:         Source: Encryptor.kt:114 / asymmetric Encryptor.kt:65 / Decryptor.kt:74 throw
                     UnsupportedCryptoException for external algorithms; KDFOperationProvider at kdf/KDF.kt:16 (+
                     SupremeKDFProvider); JwsAlgorithm/JweAlgorithm sealed classes, CoseAlgorithm sealed interface;
                     ExternalCurveInitializationTest asserts JWK/COSE reject external curves. Web: Fernet has no IETF
                     draft/RFC (spec only at github.com/fernet/spec); SP 800-132 is final 2010, NIST decided in 2023 to
                     revise it, no draft as of the Dec 2025 CSRC listing; age spec at c2sp.org/age.
State of plan:       [x] Phase 0  [x] Q-6  [x] Q-8  [x] D-18  [ ] Q-7 (NIST vs age)  [ ] Q-9 (KDF gap)
                     [ ] general-docs snippet list per module  [ ] semantic-vs-representation outline
                     [ ] awesn1 notice page  [ ] feature-matrix rows  [ ] handover briefs  [ ] Phase 1 … G6
Next step:           Get the user's answers to Q-7 and Q-9; then draft the general-docs snippet list per module.
Decisions made:      D-18 (user). Fernet rejected for lack of an authoritative source.
Pending on others:   User: Q-7, Q-9.
Gotchas:             The existing extensibility.md "Encryption and key agreement" section reads as if external
                     algorithms were supported; S-ext must reword it under D-18, not just append a limitations note.
Resume reading list: DOCS_MIGRATION_PLAN.md (§1 D-17/D-18, §5.1 catalogue, §5.3 admonition, §8), this snapshot

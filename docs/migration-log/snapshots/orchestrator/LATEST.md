# orchestrator snapshot 003: example catalogue settled (D-17)
Branch / commit:     docs/overhaul @ 1a7dfdda4 (+ this commit "snapshot(orchestrator): 003 example-catalogue")
Phase / gate:        Phase 0 done (G0 met); pre-handover design with the user; working towards Phase 1 launch
Completed:           Plan §5.1 seed list replaced by the settled catalogue E1–E12 + a "rejected, must not reappear"
                     list; new decision D-17 (creation not validation; no hand-assembled protocols); pkix page scope
                     now covers CertificateValidator / CertificateChainValidator / ChainConstructor /
                     CertificateValidationResult as extension points (no concrete validator on this branch);
                     open questions Q-7 (E9 password-based encryption) and Q-8 (JWE).
Verified by:         Source greps: no concrete chain validator (pkix-supreme absent on this branch; only interfaces in
                     indispensable-pkix/.../pki/validate/); no JOSE Concat KDF and no JWE encrypt/decrypt flow
                     anywhere (*/src/*Main); JweAlgorithm has ECDH_ES + HPKE_* identifiers only; the "JWE symmetric
                     encryption" test encrypts raw bytes with a JWK-derived Supreme key, not a JWE.
State of plan:       [x] Phase 0  [x] Q-6  [x] example catalogue (except Q-7, Q-8)  [ ] Q-7  [ ] Q-8
                     [ ] general-docs snippet list per module  [ ] semantic-vs-representation outline
                     [ ] awesn1 notice page (tone + seam snippets)  [ ] feature-matrix rows  [ ] extensibility
                     admonition final text  [ ] handover briefs (re-propose session)  [ ] Phase 1 launch … G6
Next step:           Get the user's answers to Q-7 and Q-8, then draft the general-docs snippet list per module
                     (same table form as the catalogue) for discussion.
Decisions made:      D-17 (user): examples create chains, never validate; no ECDH+KDF+AEAD, no envelope encryption /
                     key wrap, no hand-written JOSE KDF chains; HPKE documented as API only. Briefs card withdrawn as
                     stale (re-propose at handover).
Pending on others:   User: Q-7, Q-8; optional actionlint install.
Gotchas:             The user believed ECDH-ES JWE works with Supreme: key agreement does, but RFC 7518 Concat KDF and
                     a JWE build/decrypt flow do not exist; documenting it as an example would force users to
                     hand-roll exactly what D-17 forbids.
Resume reading list: DOCS_MIGRATION_PLAN.md (§1 incl. D-17, §5.1 catalogue, §5.3 pkix bullet, §8),
                     docs/migration-log/snapshots/orchestrator/LATEST.md, docs/migration-log/00-infra.md

# orchestrator snapshot 007: verified extensibility matrix (§2.1), D-18 corrected, Q-9 resolved
Branch / commit:     docs/overhaul @ d86b05c12 (+ this commit "snapshot(orchestrator): 007 extensibility-matrix")
Phase / gate:        Phase 0 done (G0 met); pre-handover design with the user; working towards Phase 1 launch
Completed:           Plan §2.1: a table of every area with whether a custom provider can extend it, its hook interfaces
                     and dispatch evidence. D-18 rewritten to "document exactly what can/cannot be extended" with §2.1
                     as the factual base; KDFs moved to "extensible". Admonition limitation line and affected-page list
                     updated (no KDFs). Q-9 resolved.
Verified by:         grep of all ServiceLoader.load<…> sites in */src/*Main (18 sites) and providerEntries<…> (ECCurve,
                     SignatureAlgorithm); JOSE/COSE entries marked "static (closed) set" in JwsAlgorithm.kt; no provider
                     hooks in supreme symmetric/asymmetric/agree/HPKE, which throw UnsupportedCryptoException for external
                     types (Encryptor.kt:114, asymmetric Encryptor.kt:65, Decryptor.kt:74, KeyAgreementExtensions.kt:17,
                     HPKE.kt:228-229).
State of plan:       [x] Phase 0  [x] Q-6..Q-9  [x] catalogue E1–E11  [x] D-17  [x] D-18 + §2.1
                     [ ] general-docs snippet list per module  [ ] semantic-vs-representation outline
                     [ ] awesn1 notice page  [ ] feature-matrix rows  [ ] handover briefs  [ ] Phase 1 … G6
Next step:           Draft the general-docs snippet list per module (table form, like §5.1) for discussion with the user.
Decisions made:      D-18 reframed by the user: an exact can/cannot record, not a fixed list of non-providerized areas.
Pending on others:   none
Gotchas:             Certificate validation is "interfaces only" (no built-in implementation on this branch) and is
                     neither "yes" nor "no"; keep that distinction in the docs.
Resume reading list: DOCS_MIGRATION_PLAN.md (§1 D-17/D-18, §2.1, §5.1, §5.3, §8), this snapshot

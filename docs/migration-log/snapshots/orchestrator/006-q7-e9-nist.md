# orchestrator snapshot 006: Q-7 resolved (E9 = NIST SP 800-132 + SP 800-38D)
Branch / commit:     docs/overhaul @ 3e96ce7cb (+ this commit "snapshot(orchestrator): 006 q7-e9-nist")
Phase / gate:        Phase 0 done (G0 met); pre-handover design with the user; working towards Phase 1 launch
Completed:           User chose E9 = PBKDF2-HMAC-SHA256 (NIST SP 800-132) + AES-256-GCM (NIST SP 800-38D), salt and
                     iteration count bound as AAD, fresh salt (thus fresh key) per message; age not chosen. Catalogue
                     E1–E11 now fully settled (E12 dropped).
Verified by:         Plan grep: E9 row "settled", Q-7 resolved, no "open (Q-7)" left.
State of plan:       [x] Phase 0  [x] Q-6  [x] Q-7  [x] Q-8  [x] D-18  [ ] Q-9 (KDF gap)
                     [ ] general-docs snippet list per module  [ ] semantic-vs-representation outline
                     [ ] awesn1 notice page  [ ] feature-matrix rows  [ ] handover briefs  [ ] Phase 1 … G6
Next step:           Get Q-9; draft the general-docs snippet list per module (table form, same as §5.1 catalogue).
Decisions made:      Q-7 (user).
Pending on others:   User: Q-9.
Gotchas:             E9 prose must quote SP 800-132/800-38D numbers with section refs from the documents, state that the
                     2010 iteration-count minimum is outdated (revision decided 2023, no draft as of Dec 2025), and
                     cite a current recommendation.
Resume reading list: DOCS_MIGRATION_PLAN.md (§1 D-17/D-18, §5.1 catalogue, §8), this snapshot

# orchestrator snapshot 004: Q-8 resolved (no JWE example), Q-7 candidates surveyed
Branch / commit:     docs/overhaul @ 0bdd87385 (+ this commit "snapshot(orchestrator): 004 q8-jwe-q7-candidates")
Phase / gate:        Phase 0 done (G0 met); pre-handover design with the user; working towards Phase 1 launch
Completed:           E12 JWE dropped (Concat KDF only in VC-K); josef page describes JWE modelling/parsing only.
                     E9 rewritten as proposed Fernet + PBKDF2 example with age-scrypt as alternative; Q-7 restated
                     (user allows KDF→symmetric key when a documented, footgun-free scheme fits in <200 LoC).
Verified by:         Source greps on this branch: available = HKDF (SHA-1/256/384/512), PBKDF2 (HMAC-*), SCrypt (pure
                     common Kotlin, supreme/kdf/KDF.kt), HMAC, AES-GCM, AES-KW RFC 3394, ChaCha20-Poly1305,
                     AES-CBC-HMAC `.Custom(tagLength) { ciphertext, iv, aad -> … }` MAC input, explicit nonces via
                     supreme/symmetric/discouraged `andPredefinedNonce`. Absent = AES-CTR, XChaCha20/XSalsa20,
                     BLAKE2, Argon2, JOSE PBES2 identifiers, COSE_Encrypt*, Concat KDF.
State of plan:       [x] Phase 0  [x] Q-6  [x] Q-8  [x] catalogue except E9  [ ] Q-7 (Fernet vs age)
                     [ ] general-docs snippet list per module  [ ] semantic-vs-representation outline
                     [ ] awesn1 notice page  [ ] feature-matrix rows  [ ] extensibility admonition text
                     [ ] handover briefs (re-propose)  [ ] Phase 1 … G6
Next step:           Get the user's Q-7 choice; then draft the general-docs snippet list per module.
Decisions made:      Q-8 (user): skip ECDH-ES JWE.
Pending on others:   User: Q-7.
Gotchas:             Spec details for Fernet/age are quoted from memory in chat; the implementing agent must check
                     them against the spec texts (fernet/spec README; C2SP age v1) and record section refs in the log.
                     scrypt with age's default log2N=18 needs ~256 MiB, so device tests must use low work factors.
Resume reading list: DOCS_MIGRATION_PLAN.md (§1 D-17, §5.1 catalogue, §8), this snapshot

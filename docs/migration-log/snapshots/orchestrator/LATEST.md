# orchestrator snapshot 008: general-documentation snippet list settled (§5.1.1)
Branch / commit:     docs/overhaul @ c681cf18f (+ this commit "snapshot(orchestrator): 008 snippet-list")
Phase / gate:        Phase 0 done (G0 met); pre-handover design with the user; working towards Phase 1 launch
Completed:           Plan §5.1.1: per-page snippet list (supreme, indispensable, pkix, josef, cosef, extensibility,
                     asn1 notice, index, README) with source sets and tabs; decisions G-1..G-6 (tiny runnable custom
                     CertificateValidator; minimal general snippets despite deeper examples; attestation request/read
                     only; explicit-nonce API mentioned only; HPKE base mode only; one key-gen snippet per tab).
                     D-17 and the pkix page bullet amended for G-1. Phase 1 "catalogue proposal" became "catalogue
                     check" (agents verify or flag `not feasible`, never redesign); G1 criterion and the log README
                     index updated accordingly.
Verified by:         Public API greps on this branch: supreme (createSigningKey/getSignerForKey/deleteSigningKey,
                     Signer.Ephemeral, exportPrivateKey, encryptorFor/decryptorFor, ECDH Ephemeral, HPKE RFC 9180
                     functions, AndroidKeyStoreProvider/IosKeychainProvider/JKSProvider); indispensable (sign/verify,
                     verifierFor, makeVerifier, Certificate.verifier, Digest.digest, mac, KDF.deriveKey, keyAgreement,
                     randomKey); josef (JwsSigner.sign{Compact,Flattened,General}, typed/toCompact/…, toJsonWebKey,
                     jwkThumbprint, JsonWebKeySet); cosef (CoseSigned/CoseMac create+deserialize, toCoseKey,
                     prepareCose*Input); pkix (Signum.installPkix).
State of plan:       [x] Phase 0  [x] Q-6..Q-9  [x] examples E1–E11  [x] D-17/D-18 + §2.1  [x] §5.1.1 snippet list
                     [ ] semantic-vs-representation outline  [ ] awesn1 notice page (tone)  [ ] feature-matrix rows
                     [ ] handover briefs  [ ] Phase 1 … G6
Next step:           Propose the outline and key statements of the "Semantic data classes vs. representations"
                     section (indispensable.md, D-9), grounded in extensibility.md "Representations and Encoding"
                     and the SourceRepresentation tests, for discussion with the user.
Decisions made:      G-1..G-6 (user).
Pending on others:   none
Gotchas:             About 75 snippets in total. Keep regions small; examples carry depth.
Resume reading list: DOCS_MIGRATION_PLAN.md (§1, §2.1, §5.1, §5.1.1, §8), this snapshot

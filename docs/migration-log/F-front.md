# F-front: index.md, examples.md, features.md, README.md
## Status
Phase 4 done, waiting for G4 (strict mkdocs build and strict checker green locally; no Gradle run).

## Files touched
README.md (minimal, generated fence), docs/docs/index.md, docs/docs/examples.md, docs/docs/features.md, snapshots 001-004.

## Commands run
* `python3 -I docs/tools/check_docs_snippets.py --sync-readme` → README fence synced from `readme-slice`.
* `mkdocs build --strict` → PASS, no INFO anchor notices.
* `python3 -I docs/tools/check_docs_snippets.py --strict` → 184 regions, 184 referenced, 0 violations.
* `grep -n -i warden docs/docs/*.md README.md` → only "Warden Supreme" remains.

## Region inventory
examples.md: E1 pkix-chain-{keys,root,intermediate,leaf,pem}; E2 pkix-csr-{create,issue}; E3 pkix-foreign-{parse,typed,unknown,reencode,malformed}; E4 josef-jwt-{issue,verify}; E5 josef-multisig-{sign,verify,flattened}; E6 josef-jwks-{publish-helpers,publish,sign,verify,rotate}; E7 cose-cwt-{payload,sign,verify,foreign}; E8 cose-mac0-{create,verify}; E9 supreme-e9-{container,protect,unprotect,usage}; E10 core-e10-signature-interop; E11 ext-cursory-{types,operations,config,formats,provider,register,register-call,asn1,sign,certificate}; E14 ck-{config-dsl,signer,helpers,provider,register,ephemeral,curve-block,export,existing-key,x509-verify}.
index.md: readme-slice, supreme-ephemeral, supreme-verify, supreme-sym-gcm, pkix-foreign-parse, pkix-foreign-typed, josef-jws-sign-minimal, cose-sign1-create. README: readme-slice.

## API facts
* Targets: `indispensableTargets()` (SignumConventionsPlugin.kt:293-329): jvm, macosArm64, tvos(+sim)Arm64, iosArm64, iosSimulatorArm64, watchos(+sim)Arm64, androidNative x64/x86/arm32/arm64 only with SDK+NDK, js and wasmJs (nodejs), linuxX64/Arm64, mingwX64; no `watchosDeviceArm64`, no x64 Apple. Data modules declare `android(...)` (indispensable min SDK per README badge 26). Supreme: `jvm()`, iosArm64, iosSimulatorArm64, android SDK 30 (supreme/build.gradle.kts:15,52-54).
* HPKE: HPKE.kt:136-138 (KDFs), 225-229 (KEMs; X25519/X448 throw), 287-289 (AEADs).
* KDFs: WellKnownKDFs.kt (HKDF SHA1-512, PBKDF2 HMAC SHA1-512, scrypt). HMAC SHA1-512: HMAC.kt:24-27. Digests SHA1/256/384/512: Digest.kt:31-34. Curves P-256/384/521: ECCurve.kt:63-69. Signature constants ECDSA/RSA with SHA-256/384/512: SignatureAlgorithm.kt:59-85. iOS ECDSA digests: IosKeychainProvider.kt:346.
* Symmetric and RSA encryption algorithm lists, in-memory key use: supreme.md lists (S-sup log), Decryptor.kt:30-60 (takes `RsaPrivateKey`).
* JVM attestation: `JKSSigner : Signer.Attestable<SelfAttestation>` carrying the keystore certificate (JKSProvider.kt:142-153, 245). iOS: App Attest only for Secure Enclave keys with `isSupported()` (S-plat log, IosKeychainProvider.kt:856-886). Android key-agreement bug: AndroidKeyStoreProvider.kt:495-500 (S-plat log).
* PKIX: nine `GeneralName` variants in `pki/x500/` (DNS, Directory, EDIParty, IPAddress, Other, RFC822, RegisteredID, Uri, X400Address); typed extensions in `pki/extn/` plus SAN/IAN in AlternativeNames.kt. The page does not state a count of extensions (the brief's "10" could not be matched exactly: 10 classes in `extn/` plus SAN and IAN).
* E9 numbers: S-sup log "API facts (Phase 2, E9)" (SP 800-132 5.1, 5.2, 5.4; SP 800-38D 5.2.1.1, 5.2.1.2; OWASP 600,000).
* cryptography-kotlin, checked 2026-12-01: https://github.com/whyoleg/cryptography-kotlin (README: hashing SHA224-512, SHA3, SHA1, MD5, RIPEMD160; MAC AES-CMAC, HMAC; signatures RSA-PSS, RSA-PKCS1, ECDSA, EdDSA, DSA; AEAD AES-GCM, AES-CCM, ChaCha20-Poly1305; AES-CBC/CTR/ECB/OFB/CFB; RSA-OAEP/PKCS1/RAW; ECDH, XDH, DH; PBKDF2, HKDF, scrypt; standalone PEM and ASN.1 serialization modules), https://whyoleg.github.io/cryptography-kotlin/ and /getting-started/ (providers JDK, Apple, WebCrypto, OpenSSL3). The docs sub-pages for operations/targets returned 404 or no target list, so the target column names providers only and unlisted features read "not listed in its documentation".
* E14 versions: cryptography-kotlin 0.6.0 (examples-cryptography-kotlin/build.gradle.kts).

## Stale claims
Fixed in index.md: ASN.1 title/bullets/demo reels (pointer to awesn1), "four modules" (now five), "Signum currently lacks RSA encryption, key stretching and key derivation" (false: Supreme has them), "incompatible framework" (E14 shows otherwise), Gradle fences (D-2). features.md: WIP paragraph removed (hardware key agreement exists; encryption works on in-memory keys), "everything supported on all platforms equally", ASN.1 abstraction table. README: demo reel, ASN.1 sections and limitations moved/removed.

## Wording changes beyond polish
| Page | Before | After | Reason |
|---|---|---|---|
| index.md | "...Library and ASN1 Parser + Encoder" title and ASN.1 bullets | title without ASN1, one awesn1 pointer bullet | A-asn1 request |
| index.md | "another, incompatible cryptography framework" | "another cryptography framework ... and they complement each other" | E14 proves compatibility |
| index.md | "which Signum currently lacks" (RSA encryption, KDF) | "supports more digests and algorithms, such as EdDSA, SHA-3 and AES-CMAC" | stale; checked against cryptography-kotlin README 2026-12-01 |
| index.md | (none) | new "Semantic Types and Representations" section, Demo Reel restructured to include regions, new PKIX row/teaser | plan 5.3.1 / 5.4 |
| features.md | sections Operations, Supported Algorithms, High-Level ASN.1, Signum vs. cryptography-kotlin | six tables per 5.4.1 (Targets, Operations, Extensibility, Supported Algorithms, Data Structures, vs. cryptography-kotlin) | settled layout |
| features.md | "Hardware-backed key agreement, asymmetric and symmetric encryption are WIP ..." | note that hardware key agreement exists and encryption uses in-memory keys | verified against code |
| features.md | "COSE/JOSE/Attestation ✗" for cryptography-kotlin | "not listed in its documentation" | cannot prove absence from docs |
| README.md | full README | minimal per D-12 | D-12 |
| examples.md | all old examples | E1-E11 and E14 walkthroughs, rejected examples removed | catalogue |

## Defects found
none.

## Requests
none.

## Open questions
* features.md cryptography-kotlin target column is provider-based because its docs did not list targets reachable by fetch.

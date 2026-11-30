# S-sup: Supreme manual (common/JVM), E9, README slice

## Status
Phase 1 done (G1 met). Phase 2 done, waiting for G2 (see the appended Phase 2 sections). Phase 3 not started.

## Files touched
- `docs/migration-log/S-sup.md` → Phase 1 inventory and evidence.
- `docs/migration-log/snapshots/S-sup/001-phase-1.md`, `LATEST.md` → handoff.

## Commands run
- `git status --short --branch` → PASS; clean at start, branch `docs/overhaul-S-sup`.
- `rg --files supreme/src docs/docs`; targeted `rg -n` over API, tests and page → PASS; sources/test sets mapped.
- Read plan §§5.1, 5.1.1, 5.3.1, S-sup brief, STYLE_GUIDE, Supreme API/test sources and `docs/docs/supreme.md` → PASS.
- Checked NIST SP 800-132, SP 800-38D and OWASP Password Storage Cheat Sheet on 2026-11-30 → PASS.
- No Gradle/device builds or tests run (Phase 1 restriction).

## Capability inventory
| Capability | Source/test evidence | Targets |
|---|---|---|
| Provider installation/platform initialization | `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/Init.kt:13-25`; `supreme/src/jvmMain/kotlin/at/asitplus/signum/supreme/Init.jvm.kt:5-8` | common targets/JVM |
| JVM JKS persistence and ephemeral JKS | `supreme/src/jvmTest/kotlin/at/asitplus/signum/supreme/os/JKSProviderTest.kt:22-110` | JVM |
| Signing provider DSL, create/load/delete and platform-backed keys | `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/os/SigningProvider.kt`; `supreme/src/commonMain/kotlin/at/asitplus/signum/dsl/SigningProviderDSL.kt:65-166`; common `EphemeralSignerCommonTests.kt`, `PrivateKeyCommonTests.kt`; `supreme/src/androidDeviceTest/kotlin/at/asitplus/signum/supreme/os/AndroidKeyStoreProviderTests.kt`; `supreme/src/iosTest/kotlin/at/asitplus/signum/supreme/os/IosKeychainProviderTest.kt` | common suite on JVM/iOS/device; platform suites by source set |
| Ephemeral EC/RSA signer; private-key signer/export | `supreme/src/commonMain/kotlin/at/asitplus/signum/dsl/SupremeEphemeralKeyDSL.kt`; `supreme/src/commonTest/kotlin/at/asitplus/signum/supreme/sign/EphemeralSignerCommonTests.kt`, `PrivateKeyCommonTests.kt`; `supreme/src/jvmTest/kotlin/at/asitplus/signum/supreme/sign/RsaSsaPssAgainstJvm.kt:46-72` | common targets; JVM interop |
| Signature creation/result/verification | `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/SignatureResult.kt`, `sign/SupremeVerifier.kt`; common `EphemeralSignerCommonTests.kt`, `ECDSAVerifierCommonTests.kt`, `RSAVerifierCommonTests.kt`; `supreme/src/jvmTest/kotlin/at/asitplus/signum/supreme/sign/VerifierTests.kt` | common targets and JVM |
| Digest and HMAC | `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/hash/Digest.kt`, `mac/MAC.kt`; common `hash/DigestTests.kt`, `mac/MACTest.kt` | common targets |
| HKDF/PBKDF2/scrypt | `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/kdf/KDF.kt:15-35,73-95`; `supreme/src/commonTest/kotlin/at/asitplus/signum/supreme/kdf/KDFTest.kt:16-220`; `supreme/src/jvmTest/kotlin/at/asitplus/signum/supreme/kdf/ScryptTest.kt` | common KDFs common targets; scrypt JVM suite |
| Symmetric algorithms, keys, nonce, AAD, SealedBox and tamper rejection | `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/symmetric/encrypt.kt:7-59`, `decrypt.kt`; common `symmetric/00ApiTest.kt`, `00SymmetricTest.kt:330-410,480-580,748-790`; JVM `symmetric/Test.kt` | common targets; supplemental JVM |
| RSA encryption/decryption | `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/asymmetric/Encryptor.kt`, `Decryptor.kt:55-84`; common `asymmetric/0000RsaEncrpytionTest.kt`; JVM `asymmetric/ConfigTests.kt` | common targets/JVM config |
| HPKE | `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/asymmetric/HPKE.kt`; `supreme/src/jvmTest/kotlin/at/asitplus/signum/supreme/asymmetric/HPKETests.kt:27-90` and checked-in vectors | API common; vector suite JVM |
| ECDH | `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/agree/KeyAgreementExtensions.kt:13-23`; common `agree/KeyAgreementTest.kt:26-83`; Android/iOS provider tests above | common targets, platform providers |
| RFC 9380 | `supreme/src/commonMain/kotlin/at/asitplus/signum/ecmath/RFC9380.kt:224-343`; common `ecmath/RFC9380Test.kt` | common targets |
| Attestation, auth and hardware options | `supreme/src/commonMain/kotlin/at/asitplus/signum/dsl/SigningProviderDSL.kt:94-166`; Android/iOS source sets | Android device/iOS; S-plat page ownership |
| DSL inheritance/variance | `supreme/src/commonTest/kotlin/at/asitplus/signum/supreme/dsl/DSLInheritanceDemonstration.kt`, `DSLVarianceDemonstration.kt` | common targets |

## Region inventory
Phase 1 only; no regions exist or were added.

## API facts
| Claim checked | Evidence |
|---|---|
| `Signum.installSupreme()` is common and delegates target initialization | `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/Init.kt:13-25`; JVM actual `supreme/src/jvmMain/kotlin/at/asitplus/signum/supreme/Init.jvm.kt:5-8` |
| JKS constructors and ephemeral provider are exercised | `supreme/src/jvmTest/kotlin/at/asitplus/signum/supreme/os/JKSProviderTest.kt:22-110` |
| Authenticated encryption takes AAD; nonce-generating overload and matching decrypt API exist | `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/symmetric/encrypt.kt:7-47`; matching `decrypt.kt`; common tests `00SymmetricTest.kt:330-410` |
| E9 PBKDF2-HMAC-SHA256 → 256-bit key and AES-256-GCM with fresh random salt/nonce and parameter AAD are feasible | `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/kdf/KDF.kt:15-35,73-95`; `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/kdf/WellKnownKDFs.kt:58-75`; key generation `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/symmetric/KeyGen.kt`; AAD `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/symmetric/encrypt.kt:29-47`; tamper tests `supreme/src/commonTest/kotlin/at/asitplus/signum/supreme/symmetric/00SymmetricTest.kt:330-410`. End-to-end E9 assertions remain to be added in Phase 2. |
| SP 800-132 (Dec 2010) salt/iteration source | §§5.1, 5.2; Appendix A.2.1/A.2.2. NIST says revision planned on publication page; 2023 decision says draft preparation had not started. Checked CSRC publication/news pages 2026-11-30; no replacement final publication found. OWASP Password Storage Cheat Sheet, PBKDF2 subsection currently recommends 600,000 PBKDF2-HMAC-SHA256 iterations (checked 2026-11-30). |
| SP 800-38D defines GCM AEAD | NIST SP 800-38D publication page abstract. Use relevant section citations for numeric selections in Phase 2; do not assume library defaults. |

## Stale claims
`correct` means still supported; `outdated` means code block/structure must change for D-2/Phase 3; `wrong` is a false literal claim.
| `docs/docs/supreme.md` lines | Verdict | Evidence/finding |
|---|---|---|
| 10-21 | Outdated | Capability summary broadly supported by APIs/tests listed above. `Poly1503` at 12 appears misspelled (Poly1305); `KDF/KSF` at 15 and scrypt at 674 need correction. |
| 37-50 | Correct concepts; outdated fence | Provider, typed symmetric API and DSL concepts remain. Signing result evidence: `SignatureResult.kt`, verifier suites. Fence must become include. |
| 54-103 | Partly outdated | JKS remains; JVM default platform provider is unavailable: `supreme/src/jvmMain/kotlin/at/asitplus/signum/supreme/os/PlatformProvider.jvm.kt`. Initialization text/examples need refresh. |
| 105-220 | Partly correct; outdated fences | Common key DSL/purposes remain in `SigningProviderDSL.kt`; hardware-specific content belongs to S-plat. Recheck old platform claims and old key-agreement warning against current source before reuse. |
| 221-290 | Partly correct; outdated fences | Load/delete/private key signer/export APIs exercised in `PrivateKeyCommonTests.kt`, `JKSProviderTest.kt`; refresh details to current API. |
| 295-327 | Partly correct; outdated fences | `SignatureResult` and verifier APIs are current. Distinguish `InvalidSignature`, thrown errors and user cancellation in rewrite. |
| 337-349 | Correct; missing examples | Ephemeral signer, digest and HMAC supported by common tests listed above. |
| 357-617 | Partly correct; outdated fences | Typed contracts remain in `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/symmetric/SymmetricEncryptionAlgorithm.kt`; API/tamper tests above. Rebuild examples per settled snippet list. Explicit nonce stays mention-only (G-4). |
| 618-666 | Partly correct; outdated fences | RSA APIs/tests exist; recheck padding list against current algorithm declarations before prose. |
| 668-687 | Wrong spelling/incomplete | HKDF/PBKDF2/scrypt APIs/tests exist; `scrpyt` typo at 674. Production settings require source citations. |
| 689-718 | Outdated scope | Platform request/read only belongs to S-plat; verification walkthrough must link to Warden Supreme per G-3. |
| 719-749 | Partly correct; verify warning | ECDH supported. Preserve Android warning per plan, but verify its exact behavior against Android source/tests before carrying forward. |

## Catalogue
All applicable S-sup-owned settled entries have a verdict. Platform tab entries (keygen/load/delete and attestation) are S-plat's scope.
| Entry | Verdict | Evidence / target source set |
|---|---|---|
| `supreme-init` | Feasible | `Init.kt:23-25`; common source set. |
| `supreme-init-jks` | Feasible | JKS API; `JKSProviderTest.kt:22-110`; JVM. |
| `supreme-keygen-jvm` | Feasible | `SigningProvider.kt`, `SigningProviderDSL.kt:65-166`, `EphemeralSignerCommonTests.kt`; JVM provider tests. |
| `supreme-keyload-jvm`, `supreme-keydelete-jvm` | Feasible | `SigningProvider.kt`, `JKSProviderTest.kt:22-110`; JVM. |
| `supreme-ephemeral` | Feasible | `SupremeEphemeralKeyDSL.kt`, `EphemeralSignerCommonTests.kt` EC/RSA; common. |
| `supreme-privkey-signer`, `supreme-privkey-export` | Feasible | `PrivateKeyCommonTests.kt`, `RsaSsaPssAgainstJvm.kt:46-72`; common/JVM. |
| `supreme-sign`, `supreme-verify` | Feasible | `SignatureResult.kt`, `SupremeVerifier.kt`, common signer/verifier tests. |
| `supreme-digest`, `supreme-hmac` | Feasible | `DigestTests.kt`, `MACTest.kt`; common. |
| `supreme-kdf-hkdf`, `supreme-kdf-pbkdf2`, `supreme-kdf-scrypt` | Feasible | `KDFTest.kt:16-220`, `ScryptTest.kt`; common/JVM. |
| `supreme-sym-gcm`, `supreme-sym-chacha`, `supreme-sym-cbc-hmac` | Feasible | `00ApiTest.kt`, `00SymmetricTest.kt`; common. |
| `supreme-sym-custom-cbc-hmac` | Feasible | `00SymmetricTest.kt`, `SymmetricExtensionRejectionTest.kt`; common. |
| `supreme-sym-import-export` | Feasible | `00ApiTest.kt`, `KeyGen.kt`; common. |
| `supreme-sym-sealedbox-reconstruct` | Feasible | `indispensable/.../SealedBox.kt`, `SealedBoxCreation.kt`, Supreme `decrypt.kt`; common tests. |
| Discouraged explicit-nonce API (mention only) | Feasible | `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/symmetric/discouraged/encrypt.kt`; no snippet per G-4. |
| `supreme-rsa-enc` | Feasible | `Encryptor.kt`, `Decryptor.kt`; `0000RsaEncrpytionTest.kt`; common. |
| `supreme-ecdh-ephemeral` | Feasible | `KeyAgreementExtensions.kt:13-23`, `KeyAgreementTest.kt:26-83`; common. |
| `supreme-hpke-base` | Feasible | `HPKE.kt`, `HPKETests.kt:27-90`, checked-in vectors; API common/vector tests JVM. Restrict example to base mode. |
| RFC 9380 prose | Feasible | `RFC9380.kt:224-343`, `RFC9380Test.kt`; prose-only. |
| `readme-slice` | Feasible | Common ephemeral/sign/verify API and common tests above. Planned file/region is Phase 2 work. |
| E9 password-protected data at rest | Feasible | PBKDF2 provider and AES-GCM/AAD APIs/tests above; NIST/OWASP sources checked. Round-trip/tamper cases are new Phase 2 assertions. |

No item is `not feasible`; no topics added/dropped/redesigned.

## Wording changes beyond polish
None; page unchanged.

## Defects found
- `docs/docs/supreme.md:12` says `ChaCha20-Poly1503`; likely typo for `ChaCha20-Poly1305`. Verify and fix as a factual light correction in Phase 3.

## Requests
- Orchestrator: review Phase 1 inventory and E9 feasibility at G1 before Phase 2.

## Open questions
- Replace provisional `...` source references (JKS provider declaration and asymmetric encryptor declaration) with exact line anchors before using them as page prose evidence. They do not affect catalogue feasibility.

## Supreme semantic types ↔ representations
Supreme uses Indispensable semantic crypto types. These are API/operation values and byte outputs, not source-retaining encoded representations. Wire representations are limited here to explicitly named byte formats/containers; platform key objects are platform types.
| Semantic type/value | Representation or platform type | Retains source representation? | Evidence |
|---|---|---|---|
| `Digest`, `MessageAuthenticationCode`/HMAC | digest output / MAC output (`ByteArray`) | no representation machinery in Supreme | `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/hash/Digest.kt`; `mac/MAC.kt`; `DigestTests.kt`, `MACTest.kt` |
| KDF definitions (`HKDF`, `PBKDF2`, `SCrypt`) | derived key bytes (`ByteArray`) | no | `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/kdf/WellKnownKDFs.kt:12-75,107`; Supreme provider `kdf/KDF.kt:15-35` |
| `SymmetricEncryptionAlgorithm` and typed `SymmetricKey<E>` | raw key bytes; algorithm-typed `SealedBox<E>` carrying encrypted bytes and nonce/tag fields | no `WithSourceRepresentation` relation; typed box preserves algorithm structure, not input encoding | `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/symmetric/SymmetricEncryptionAlgorithm.kt:57-75,202-215`; `SymmetricKey.kt`; `SealedBox.kt`; Supreme `symmetric/encrypt.kt:14-47` |
| RSA `PublicKey` / `PrivateKey`; `AsymmetricEncryptionAlgorithm` | encrypted output is raw `ByteArray`; JCA `PublicKey`/`PrivateKey` are platform types | no | `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/asymmetric/AsymmetricEncryptionAlgorithm.kt`; Supreme `asymmetric/Encryptor.kt:50-71`, `Decryptor.kt:60-84`; `0000RsaEncrpytionTest.kt` |
| `Signer`, `SignatureAlgorithm`, `SignatureResult`, `InvalidSignature` | signature value bytes / result or exception; JCA keys/signatures are platform types | no Supreme source-retention model | `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/sign/Signer.kt`; Supreme `SignatureResult.kt`, `sign/SupremeVerifier.kt`; verifier tests |
| ECDH `KeyAgreementPrivateValue` / `KeyAgreementPublicValue` | agreement secret bytes; JCA/SecKey values are platform types | no | `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/agree/KeyAgreementExtensions.kt:13-23`; `KeyAgreementTest.kt:26-83` |
| HPKE sender/recipient context and `SealedBox` result | HPKE enc/ciphertext byte values, defined by HPKE API/vector format | no Supreme semantic source slot | `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/asymmetric/HPKE.kt`; `HPKETests.kt:27-90` |
| Private key encodings at import/export boundary | ASN.1/DER/PEM byte/string encodings of `PrivateKey` | parsed private-key semantic value is distinct from supplied encoding; inspect Indispensable encoding APIs for exact source-retention behavior | `PrivateKeyCommonTests.kt`; `Signer.exportPrivateKey()` exercise `RsaSsaPssAgainstJvm.kt:46-53` |

---
# Phase 2 (appended)

## Status (Phase 2)
Phase 2 done, waiting for G2 (see Commands run for per-target results). Pages untouched; Phase 3 not started.

## Files touched (Phase 2)
All under `supreme/src/commonTest/kotlin/at/asitplus/signum/examples/supreme/` (common: JVM, iOS simulator, pixelAVD) except `JksProviderExamples.kt` under `supreme/src/jvmTest/kotlin/at/asitplus/signum/examples/supreme/` (JVM only):
`ReadmeExample.kt`, `ProviderInitExamples.kt`, `SignerExamples.kt`, `DigestMacExamples.kt`, `KdfExamples.kt`, `SymmetricExamples.kt`, `AsymmetricEncryptionExamples.kt`, `KeyAgreementExamples.kt`, `HpkeExamples.kt`, `PasswordProtectedDataExample.kt`, `JksProviderExamples.kt`. No `*Main`, build or shared file was changed.

## Region inventory
| id | file | source set | asserted outcome | page |
|---|---|---|---|---|
| `readme-slice` | `ReadmeExample.kt` | common | verify returns `SignatureVerifier.Success`; altered message throws `InvalidSignature` | README.md, index.md |
| `supreme-init` | `ProviderInitExamples.kt` | common | idempotent; an ephemeral signer signs and verifies afterwards | supreme.md#provider-initialization |
| `supreme-init-jks` | `JksProviderExamples.kt` | jvm | file-backed provider creates the keystore file; in-memory provider does not see its keys | supreme.md#provider-initialization |
| `supreme-keygen-jvm` | `JksProviderExamples.kt` | jvm | EC signer algorithm is ECDSA/SHA-256/P-256, RSA signer is `RsaAlgorithm` | supreme.md#key-generation (JVM tab) |
| `supreme-keyload-jvm` | `JksProviderExamples.kt` | jvm | loaded public key equals created one; wrong key password throws; loaded signer signs and verifies | supreme.md#loading-and-deleting-keys (JVM tab) |
| `supreme-keydelete-jvm` | `JksProviderExamples.kt` | jvm | loading after delete throws `NoSuchElementException`; other key untouched | supreme.md#loading-and-deleting-keys (JVM tab) |
| `supreme-ephemeral` | `SignerExamples.kt` | common | EC384/SHA-384 and RSA PSS/SHA-256 algorithms as configured | supreme.md#ephemeral |
| `supreme-privkey-signer` | `SignerExamples.kt` | common | PEM key to signer; signature verifies; public key matches | supreme.md#private-keys |
| `supreme-privkey-export` | `SignerExamples.kt` | common | exported key has same public key; second algorithm's signer works | supreme.md#private-keys |
| `supreme-sign` | `SignerExamples.kt` | common | `SignatureResult` handled via `when` | supreme.md#signing-and-verification |
| `supreme-verify` | `SignerExamples.kt` | common | `Success` for the genuine message; `InvalidSignature` for a tampered one | supreme.md#signing-and-verification |
| `supreme-digest` | `DigestMacExamples.kt` | common | SHA-256("abc") equals the FIPS 180 vector | supreme.md#digests-and-hmac |
| `supreme-hmac` | `DigestMacExamples.kt` | common | HMAC-SHA-256 equals RFC 4231 test case 2 | supreme.md#digests-and-hmac |
| `supreme-kdf-hkdf` | `KdfExamples.kt` | common | RFC 5869 test case 1 OKM | supreme.md#kdfs |
| `supreme-kdf-pbkdf2` | `KdfExamples.kt` | common | RFC 7914 §11 PBKDF2-HMAC-SHA-256 vector | supreme.md#kdfs |
| `supreme-kdf-scrypt` | `KdfExamples.kt` | common | RFC 7914 §12 first vector (N=16, r=1, p=1) | supreme.md#kdfs |
| `supreme-sym-gcm` | `SymmetricExamples.kt` | common | round trip; wrong AAD and wrong key throw | supreme.md#symmetric-encryption |
| `supreme-sym-chacha` | `SymmetricExamples.kt` | common | round trip; nonce 12 B, tag 16 B | supreme.md#symmetric-encryption |
| `supreme-sym-cbc-hmac` | `SymmetricExamples.kt` | common | round trip; wrong AAD throws | supreme.md#symmetric-encryption |
| `supreme-sym-custom-cbc-hmac` | `SymmetricExamples.kt` | common | round trip with custom MAC input; wrong AAD throws | supreme.md#symmetric-encryption |
| `supreme-sym-import-export` | `SymmetricExamples.kt` | common | imported key equals original and decrypts; dedicated-MAC key rebuilds from its two parts | supreme.md#symmetric-encryption |
| `supreme-sym-sealedbox-reconstruct` | `SymmetricExamples.kt` | common | reconstructed box equals original and decrypts | supreme.md#symmetric-encryption |
| `supreme-rsa-enc` | `AsymmetricEncryptionExamples.kt` | common | OAEP-SHA256 round trip; ciphertext randomized; wrong OAEP hash throws | supreme.md#asymmetric-encryption |
| `supreme-ecdh-ephemeral` | `KeyAgreementExamples.kt` | common | both sides derive the same secret; a third party does not | supreme.md#key-agreement |
| `supreme-hpke-base` | `HpkeExamples.kt` | common | base-mode round trip; wrong AAD fails | supreme.md#hpke |
| `supreme-e9-container` | `PasswordProtectedDataExample.kt` | common | (declarations, used by every E9 test) | examples.md#password-protected-data-at-rest-nist |
| `supreme-e9-protect` | same | common | (declaration) fresh salt per message; header bound as AAD | same |
| `supreme-e9-unprotect` | same | common | (declaration) rejects bad version/length/iteration range before deriving | same |
| `supreme-e9-usage` | same | common | round trip; plus tests: wrong password, tampered salt, tampered iteration count, tampered ciphertext/tag, fresh salt per message, implausible parameters all fail | same |

Annotations: `supreme-e9-container` has one marker (`ITERATIONS`: production value); `supreme-keygen-jvm` has two (`privateKeyPassword`, `certificateValidityPeriod`). Annotation text is Phase 3.

## API facts (Phase 2, E9; numbers quoted from the source documents, read from the PDFs on 2026-11-30)
| Claim | Source |
|---|---|
| "The length of the randomly-generated portion of the salt shall be at least 128 bits." (so 16 bytes) | NIST SP 800-132 (December 2010), section 5.1 |
| "A minimum iteration count of 1,000 is recommended. For especially critical keys, or for very powerful systems ..., an iteration count of 10,000,000 may be appropriate." Also: "The iteration count shall be selected as large as possible, as long as the time required to generate the key ... is acceptable"; user-perceived delay guidance in A.2.2 | SP 800-132 section 5.2, A.2.2 |
| "The kLen value shall be at least 112 bits"; PBKDF2 with HMAC and any approved hash is the approved PBKDF | SP 800-132 section 5.2 intro / 5.3 |
| Option 1a: "the MK (or a segment of the MK) is used directly as the DPK" (used here: no key wrapping) | SP 800-132 section 5.4 |
| "it is recommended that implementations restrict support to the length of 96 bits" (IV) | NIST SP 800-38D (November 2007), section 5.2.1.1 |
| Tag t may be 128, 120, 112, 104 or 96 bits (64/32 only for special cases) | SP 800-38D section 5.2.1.2 |
| RBG-based IV: random field "at least 96 bits"; "The total number of invocations of the authenticated encryption function shall not exceed 2^32 ... with the given key" | SP 800-38D sections 8.2.2 and 8.3. A fresh key per message means one invocation per key |
| PBKDF2-HMAC-SHA256: "600,000 iterations" recommended | OWASP Password Storage Cheat Sheet, PBKDF2 section (read 2026-11-30) |
| NIST "has decided to revise SP 800-132" to approve a memory-hard function and give more PBKDF2 guidance; "draft preparation has not yet started" | csrc.nist.gov/news/2023/decision-to-revise-nist-sp-800-132, dated 2023-05-11 (re-read 2026-11-30; no revision seen) |
| Library: AES-GCM nonce 96 bit, tag 128 bit, random nonce per `encrypt` | `SymmetricEncryptionAlgorithm.kt` GCM (`requiredNonceSize = 96u.bit`, tag = block size) |
| Our design choices beyond the documents: iteration count is read from the (authenticated) header but range-checked 1,000..10,000,000 before deriving, so a forged count cannot force unbounded work; password is UTF-8 bytes (no normalization) | design note, mention in prose |
| 600,000 is the figure to quote as current; SP 800-132's 1,000 is the 2010 minimum and is outdated | see above |

## Defects found (Phase 2)
None. Note (not a defect): `docs/mkdocs.yml` `pymdownx.snippets base_path` lacks `supreme/src/commonTest/kotlin` and `supreme/src/jvmTest/kotlin` (checker reports it) - see Requests.

## Requests (Phase 2)
- Orchestrator: add `supreme/src/commonTest/kotlin` and `supreme/src/jvmTest/kotlin` to `docs/mkdocs.yml` `pymdownx.snippets` `base_path` before Phase 3 (checker names both).
- Orchestrator/F-front: remove `InfraProbeExample` at G2 (not mine).

## Commands run (Phase 2)
Environment for all: `ANDROID_HOME=ANDROID_SDK_ROOT=~/Library/Android/sdk`, flags `--console=plain -Pkotlin.compiler.execution.strategy=in-process --max-workers=4 -Dorg.gradle.jvmargs=-Xmx6g`.
| Command | Result |
|---|---|
| `./gradlew :supreme:docsExamplesJvmTest` | PASS. 11 suites, 29 tests, 0 failures/skipped (`supreme/build/test-results/jvmTest/TEST-suite_at.asitplus.signum.examples.supreme.*.xml`) |
| `./gradlew :supreme:docsExamplesIosSimulatorArm64Test` (device lock held, released after) | PASS. 10 suites, 27 tests, 0 failures (`supreme/build/test-results/iosSimulatorArm64Test/TEST-iosSimulatorArm64Test.<Suite>.xml`; the JVM-only JKS suite correctly absent) |
| `./gradlew :supreme:docsExamplesPixelAVDAndroidDeviceTest` (device lock held, released after) | PASS. `TEST-pixelAVD-_supreme-.xml`: 27 tests, 0 failures; logcat files per example test under `supreme/build/outputs/androidTest-results/managedDevice/androidmain/pixelAVD/` |
| `./gradlew :supreme:jvmTest` (separately, not docs mode) | PASS, BUILD SUCCESSFUL in 5m22s; 4,988 result files, 14,189 tests, 0 failures, 0 skipped |
| `python3 -I docs/tools/check_docs_snippets.py` | report-only; for my files the only violations are "region ... is not used by any page" (Phase 3) plus the two `base_path` entries (see Requests) |

## Catalogue (Phase 2)
All S-sup rows implemented as settled; nothing `not feasible`, nothing added or dropped. The platform-tab rows (`supreme-keygen-{android,ios}`, `-keyload-*`, `-keydelete-*`, `supreme-ecdh-platform-*`, `supreme-attestation-*`) are S-plat's. Decisions: `supreme-init-jks` is one region with both file-backed and in-memory (`JKSProvider.Ephemeral()`) providers; the `supreme-keygen-jvm` snippet does not set `hardware`/auth options, since the JKS provider has no hardware or biometrics (prose says so); `supreme-kdf-scrypt` uses RFC 7914's N=16 vector, production parameters belong in prose with a source; the HPKE snippet is base mode only; the explicit-nonce API has no snippet; no example composes ECDH+KDF+AEAD, key wrapping or JOSE KDF chains (E9 uses SP 800-132 option 1a, MK used directly as the data key, no wrapping). The custom CBC-HMAC row is shipped as settled; the page must say that a custom MAC input is an expert option.

---
# Phase 3 (appended)

## Status (Phase 3)
Phase 3 done, waiting for G3. `docs/docs/supreme.md` rewritten; S-plat blocks A1-A5 merged verbatim (A1 heading demoted `####`->`###` to fit; "Attestation" heading and the `## Attestation` placement supplied by me; A2's trailing admonitions follow the tab group). Orchestrator decisions applied: S-plat's legacy bundle-id sentences kept; the "Supreme <=0.6.4 keys lack the key agreement purpose" warning kept once (Key Agreement section) as prose naming `purposes { keyAgreement = true }`, old fences removed.

## Files touched (Phase 3)
`docs/docs/supreme.md`, this log, snapshot 003.

## Stale claims fixed
Poly1503->Poly1305; "KDF/KSF" -> KDFs; `scrpyt`; HPKE added to the feature list; `PBKDF2.SHAXXX` -> `PBKDF2.HMAC_SHAXXX`; `deriveKey(..., inputKeyMaterial, ...)` -> `ikm`; HKDF `extract`/`expand` -> `extractStep`/`expandStep`; `Unathenticated`, `Nonce.Required`, `EECurve`, `RSAPAdding` typos; `randomKey()` for nonces -> `randomNonce()`; algorithm list rebuilt from source (adds `ECB_NOPADDING`, marks ECB hazardous, drops the "as of 01-2025" date); `Provider.createSigningKey` wording; JKS `file { path }` -> region uses `file`/`password`; `mac()` is on HMAC algorithms; `InvalidSignature` is the Indispensable class; "minimise/utilising/customise" respelled to -ize.

## Wording changes beyond polish
- Added `Semantic Types and Representations` section (### under Key Design Principles), from my Phase 1 table. Reason: D-9.
- Added extensibility admonition (fixed text, `<what>` = digests, MACs, KDFs, signature algorithms, keys, elliptic curves and platform key stores).
- Added `HPKE` and `Hash-to-Curve` sections, a JVM note on missing hardware/biometric options, "vetted constructions" notes (symmetric, RSA, KDF, HPKE, key agreement), warning for custom CBC-HMAC MAC input (expert option), "Test parameters are not production parameters" admonition (OWASP: 600,000 PBKDF2-HMAC-SHA256 iterations; scrypt N=2^17, r=8, p=1 and listed trade-offs, read from the OWASP cheat sheet source 2026-12-01; the E9 10,000,000 cap is a project choice and is not mentioned on this page).
- Key-generation EC/RSA two-column table replaced by prose plus the per-platform snippets (the tab group replaces it); the old "Key Agreement purpose" fence replaced by prose.
- Danger Zone: now says `randomNonce()` and states why the explicit-nonce API is discouraged.
- Baseline usage and KDFs use content tabs; old `shouldBe` snippets replaced by regions.

## Commands run (Phase 3)
`mkdocs build --strict`: the only warnings are indispensable-asn1.md dokka links (not mine); supreme.md produces only INFO about three foreign anchors not yet existing: `examples.md#bring-your-own-signature-scheme`, `examples.md#password-protected-data-at-rest-nist` (E9, F-front), `extensibility.md#current-limitations` (S-ext/F-front). `check_docs_snippets.py`: no violations for supreme.md; unused regions only `readme-slice` (index.md/README, F-front) and `supreme-e9-*` (examples.md, F-front, anchor `#password-protected-data-at-rest-nist`; annotation `(1)!` on `ITERATIONS` in `supreme-e9-container` needs a list item: production value 600,000 per OWASP).

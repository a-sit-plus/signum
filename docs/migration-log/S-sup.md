# S-sup: Supreme manual (common/JVM), E9, README slice

## Status
Phase 1 catalogue and sweep recorded; awaiting G1. No examples or page edits made.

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

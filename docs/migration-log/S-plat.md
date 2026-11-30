# S-plat: Android/iOS platform sections and iOS conversions
## Status
Phase 1 done; waiting for G1 and orchestrator decisions on flagged rows.
## Files touched
- `docs/migration-log/S-plat.md` → Phase 1 evidence and decisions.
- `docs/migration-log/snapshots/S-plat/001-setup.md`, `LATEST.md` → committed resume point.
## Commands run
- `git status --porcelain=v1 && git log -1 --oneline` → PASS; clean worktree at `aa8667a5d adapt plan`.
- `find docs/migration-log/snapshots -maxdepth 2 -type f -print | sort` → PASS; no S-plat prior snapshot; only orchestrator snapshots present.
- `cat docs/migration-log/briefs/S-plat.md` → PASS; complete brief read.
- `cat docs/migration-log/STYLE_GUIDE.md` → PASS; complete style guide read.
## Region inventory
Phase 1 only; none implemented. Catalog verdicts are being recorded below.
## API facts
- Android/iOS share the platform `createSigningKey`, lookup, deletion, hardware, protection and attestation DSL; see `supreme/src/commonMain/kotlin/at/asitplus/signum/dsl/SigningProviderDSL.kt:97-176`.
- Platform-specific StrongBox, Secure Enclave, Keychain availability and prompt controls are in `supreme/src/androidMain/kotlin/at/asitplus/signum/dsl/AndroidKeyStoreDSL.kt:7-56` and `supreme/src/iosMain/kotlin/at/asitplus/signum/dsl/IosKeychainProviderDsl.kt:3-19`.
## Stale claims
Initial page review found claims needing line-by-line verdicts: `supreme.md` provider initialization (54-61), key generation and protection (106-219), key loading/deletion (221-249), attestation (689-717), ECDH (719-755); `indispensable.md` iOS SecKey conversions (159-177); `features.md` iOS attestation and Android ECDH (42-64). Full verdicts remain in progress.
## Catalogue
Initial discrepancy and feasibility findings:
- **Plan contradiction — provider initialization:** §4.1 says S-plat owns “provider init per platform”; §5.1.1 lists `supreme-init` as common and `supreme-init-jks` as JVM only, with no Android/iOS initialization entry. The brief repeats both assignments. Request an explicit scope decision; no platform init snippet is being added absent a settled entry.
- **Potentially not feasible — iOS attestation snippet:** settled catalogue requires a request-and-read iOS attestation example (`supreme-attestation-ios`) derived from `iosTest` and green on the simulator. The brief says simulator has no attestation. Need determine whether the simulator can truthfully assert a request/read result or only rejection; if it cannot exercise the required behavior, flag not feasible with exact implementation/test evidence. No example is being written before G1.
Full per-entry verdicts remain in progress.
## Wording changes beyond polish
None.
## Defects found
None confirmed.
## Requests
- To orchestrator: resolve the §4.1 / §5.1.1 provider-initialization ownership mismatch. Evidence: `DOCS_MIGRATION_PLAN.md:260-288` (S-plat row) and `DOCS_MIGRATION_PLAN.md:400-422` (catalogue; provider initialization is exactly line 409).
- To orchestrator: settle how the required `supreme-attestation-ios` request/read entry can meet its required simulator target given the stated simulator limitation. Evidence review in progress; no replacement proposed.
## Open questions
- Can simulator tests validate iOS attestation request/read output without requiring simulator attestation support?

## Phase 1 audit (2026-11-30)
### Capability inventory
| Capability | Android/iOS API evidence | Exercising source / target | Finding |
|---|---|---|---|
| Platform provider initialization | `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/os/SigningProvider.kt:61-92`; Android actual factory `supreme/src/androidMain/kotlin/at/asitplus/signum/supreme/os/AndroidKeyStoreProvider.kt:562`; iOS actual factory `supreme/src/iosMain/kotlin/at/asitplus/signum/supreme/os/IosKeychainProvider.kt:950` | `supreme/src/androidDeviceTest/kotlin/at/asitplus/signum/supreme/os/AndroidKeyStoreProviderTests.kt:19-41`; `supreme/src/iosTest/kotlin/at/asitplus/signum/supreme/os/IosKeychainProviderTest.kt:48-97` | Platform object requires no setup; no platform-init snippet is settled in §5.1.1. Verify exact implementation path before Phase 1 closure. |
| Shared key DSL: EC/RSA, purpose, attestation, protection and hardware preference | `supreme/src/commonMain/kotlin/at/asitplus/signum/dsl/SigningProviderDSL.kt:97-176` | Android KeyStore tests below; iOS provider tests below. Neither target currently has an example-region test. | EC defaults, RSA option, EC signing/keyAgreement purposes, RSA signing/decrypting purposes, authentication factors/timeout and attestation challenge are common DSL; target meaning differs. |
| Android StrongBox preference | `supreme/src/androidMain/kotlin/at/asitplus/signum/dsl/AndroidKeyStoreDSL.kt:7-16`; generation/fallback `supreme/src/androidMain/kotlin/at/asitplus/signum/supreme/os/AndroidKeyStoreProvider.kt:106-153`; enforcement/readback `:309-316`, `:545-552` | `supreme/src/androidDeviceTest/kotlin/at/asitplus/signum/supreme/os/AndroidKeyStorePreferenceTests.kt:34-105`; emulator is explicitly treated as no StrongBox (`:57-71`) | `PREFERRED` tries StrongBox and falls back on `StrongBoxUnavailableException`; `REQUIRED` must fail absent StrongBox. AVD assertions must use software/TEE observations, never StrongBox success. |
| Android authentication/biometrics | factors/timeout `SigningProviderDSL.kt:106-123`; prompt configuration `AndroidKeyStoreDSL.kt:21-56`; prompt dispatch `AndroidKeyStoreProvider.kt:386-438`; sign auth `:441-470` | `extensibility-test/src/androidDeviceTest/kotlin/at/asitplus/signum/extensibility/test/AndroidProviderReuseTests.kt:183-211` covers native device-lock authentication policy metadata; no biometric interaction assertion found in assigned Android test tree | API supported; real biometric user interaction not established by the AVD suite. Do not claim a successful biometric prompt on emulator. |
| Android attestation | challenge forwarded to `KeyGenParameterSpec` `AndroidKeyStoreProvider.kt:110-116`; chain read into signer `:327-361` | `supreme/src/androidDeviceTest/kotlin/at/asitplus/signum/supreme/os/AndroidKeyStoreProviderTests.kt:19-41`; additional attested signer coverage `extensibility-test/src/androidDeviceTest/kotlin/at/asitplus/signum/extensibility/test/AndroidProviderReuseTests.kt:84-105` | Request and read API exists. AVD supplies emulator/software chain semantics; do not infer production root or hardware properties. Existing platform test lacks teardown; new docs example must delete its unique alias in `finally`. |
| Android key agreement | ECDH signer implementation and auth-on-every-use warning `AndroidKeyStoreProvider.kt:487-505`; EC purpose enforcement in key generation `:195-205` | `rg -n 'keyAgreement\\(|keyAgreement =' supreme/src/androidDeviceTest supreme/src/iosTest` found no platform agreement test. | API implementation exists, but no assigned platform test currently exercises it. Phase 2 must create a target test; runtime behavior remains unverified in Phase 1. Preserve warning. |
| iOS Keychain key lifecycle / legacy aliases | current and legacy tags `supreme/src/iosMain/kotlin/at/asitplus/signum/supreme/os/IosKeychainProvider.kt:45-63`; create/load/delete `:751-909`, `:911-945` | `supreme/src/iosTest/kotlin/at/asitplus/signum/supreme/os/IosKeychainProviderTest.kt:48-97`; `extensibility-test/src/iosTest/kotlin/at/asitplus/signum/supreme/os/ExternalIosAliasTest.kt:224-263` verifies create/load/sign/duplicate/delete including legacy bundle-id-tagged keys | Legacy bundle-id keys remain retrievable, block duplicate creation, and are deleted; source expressly says legacy tags are compatibility-only and never used for writes. |
| iOS Secure Enclave and access controls | `IosKeychainProviderDsl.kt:3-16`; creation/fallback and required enforcement `IosKeychainProvider.kt:836-854`; access control construction `:622-644` | `ExternalIosAliasTest.kt` uses opaque software mapping and verifies required backing rejection `:359-380`; no standard Secure Enclave assertion in assigned iOS suite | API supports availability, backup, preference and required backing. Simulator lacks Secure Enclave; don't assert hardware backing there. |
| iOS biometrics/authentication | shared factor/timeout DSL `SigningProviderDSL.kt:106-123`; native `LAContext` selection and prompt reason `IosKeychainProvider.kt:132-152`; timeout test `IosKeychainProviderTest.kt:22-45` | `IosKeychainProviderTest.kt:22-45` verifies authentication timeout metadata/readback; no biometric prompt success test found | Auth options exist, but simulator cannot establish real biometric interaction. Preserve simulator caveat. |
| iOS attestation | attestation path runs only after `usedSecureEnclave` is true and only if `DCAppAttestService.isSupported()` (`IosKeychainProvider.kt:856-886`); unsupported service under `PREFERRED` returns null (`:859-865`) | No attestation test found in `supreme/src/iosTest/**`; simulator has neither Secure Enclave nor App Attest support per settled brief | **Not feasible** for a successful request/read example on the declared simulator. Do not substitute a null-only example; orchestrator decision required. |
| iOS platform ECDH | iOS signer/Keychain generation purposes `IosKeychainProvider.kt:353-371,503-511` | `rg -n 'keyAgreement\\(|keyAgreement =' supreme/src/iosTest` found no platform agreement test | Candidate is supported at source/DSL level but target behavior is not tested; must be exercised in a new iOS test if G1 approves. |
| iOS `SecKey` conversion | `indispensable/src/iosMain/kotlin/at/asitplus/signum/indispensable/IndispensableIosExtensionProvider.kt:115-193`; public wrappers and signature conversion `indispensable/src/iosMain/kotlin/at/asitplus/signum/indispensable/IosNativeExtensions.kt:93-125` | `indispensable/src/iosTest/kotlin/Test.kt:11-28` tests RSA signature algorithm mapping only; no conversion round-trip test in `indispensable/src/iosTest/**` | `core-ios-seckey` can cover public/private SecKey conversion; `core-ios-signature` has a signature mapping smoke test, but needs fuller round-trip assertions in Phase 2. |

### Stale claims
| Page / lines | Verdict | Evidence and disposition for page owner |
|---|---|---|
| `docs/docs/supreme.md:54-61` provider initialization | Correct in substance; polish terminology | Mobile platform provider is a no-configuration object; Android implementation is KeyStore-backed and iOS implementation is Keychain/Secure Enclave-backed. See provider actuals and platform providers; exact object path still to pin. The settled catalogue has no mobile init snippet (plan ownership conflict above). |
| `supreme.md:106-154` key management, cross-platform EC/RSA options | Correct for common key DSL; platform capability needs split | Common DSL defines EC and RSA options `SigningProviderDSL.kt:136-158`; platform support is in Android KeyStore provider algorithm branches and iOS key provider branches. Keep platform differences in tabs. |
| `supreme.md:156-175` EC key-agreement purpose, version warning, usage enforcement | Partly correct; historical version detail unverified | EC `keyAgreement` defaults false and is configurable (`SigningProviderDSL.kt:136-140`); Android provider derives `PURPOSE_AGREE_KEY` only when configured (`AndroidKeyStoreProvider.kt:195-205`); iOS stores `kSecAttrCanDerive` (`IosKeychainProvider.kt:503-511`). No checked-in evidence here confirms the `<=0.6.4` historical boundary; ask page owner to retain only if release history independently verifies it. |
| `supreme.md:178-215` mobile hardware/auth/attestation claims | Outdated as unqualified cross-platform claims | iOS attestation requires a generated Secure Enclave key and supported App Attest service; otherwise it is null under preferred backing (`IosKeychainProvider.kt:836-886`). Simulator cannot demonstrate either. iOS hardware path and fallback are `:836-854`; Android StrongBox behavior is `AndroidKeyStoreProvider.kt:140-153`. Rewrite as platform tabs and include simulator/AVD limitations. |
| `supreme.md:221-249` key load/delete and mobile unlock prompt | Correct API; platform options differ | Android lookup/deletion `AndroidKeyStoreProvider.kt:327-366`; iOS lookup/deletion `IosKeychainProvider.kt:911-945`; Android prompts `AndroidKeyStoreDSL.kt:21-56`; iOS timeout readback test `IosKeychainProviderTest.kt:22-45`. |
| `supreme.md:689-717` attestation behavior and verification narrative | Outdated for this documentation scope; request/read only | Android attestation is exposed from certificate chain `AndroidKeyStoreProvider.kt:327-361`; iOS request/read follows `:856-886`. Settled G-3 excludes verification and requires a Warden Supreme link. Existing long iOS protocol narrative exceeds the requested API scope and should be replaced by request/read plus verification link. |
| `supreme.md:719-755` platform ECDH and Android bug warning | API details partly correct; bug warning must be retained and sharpened | Android implementation comment confirms auth-on-every-use failure (`AndroidKeyStoreProvider.kt:495-500`). Hardware support is device-dependent; `features.md:56-64` retains existing warning. No platform agreement test is present in assigned trees (search above), so behavior awaits Phase 2. |
| `docs/docs/features.md:42-46` iOS attestation | Outdated/unqualified | App Attest path is conditional on Secure Enclave key and `isSupported()` (`IosKeychainProvider.kt:856-886`); simulator does not support either. F-front owns wording; this is verdict only. |
| `features.md:48-64` Android key-agreement warning | Correct core warning; keep | Source explicitly documents the auth-on-every-use bug (`AndroidKeyStoreProvider.kt:495-500`), and current warning advises avoiding it / using a non-zero timeout (`features.md:50-54`). Keep warning when platform section is rewritten. |
| `docs/docs/indispensable.md:159-177` iOS SecKey conversions and signature identifiers | Partly stale API spelling | Current conversion wrappers are `PublicKey.toSecKey`, nullable `SecKeyRef?.toPublicKey`, `PrivateKey.WithPublicKey.toSecKey`, `SecKeyRef?.toPrivateKey`, `Signature.secKeySignature`, and `SignatureAlgorithm.parseSecKeySignature` (`IosNativeExtensions.kt:93-125`). `Signature.iosEncoded` is deprecated at `:98-99`; the page calls it `Signature.iosEncoded` (`:177`) and should use current name. The duplicated `SpecializedSignatureAlgorithm.secKeyAlgorithm` bullet at `:172-173` is erroneous duplication. Existing `Test.kt:11-28` does not exercise SecKey conversions, so new iOS tests are required. |

### Catalogue verdicts (S-plat rows only)
| Settled entry | Verdict | API/behavior evidence | Test source and target / Phase 2 derivation |
|---|---|---|---|
| `supreme-keygen-android` | Feasible; platform options supported | Common EC/RSA/purpose/hardware/protection/attestation DSL `SigningProviderDSL.kt:97-176`; Android StrongBox preference `AndroidKeyStoreDSL.kt:7-16`; mapping/fallback/auth in `AndroidKeyStoreProvider.kt:106-153,195-205,386-438` | `AndroidKeyStorePreferenceTests.kt:34-105`; `AndroidProviderReuseTests.kt:183-211`; androidDevice. New annotated example test needed. |
| `supreme-keygen-ios` | Feasible for ordinary EC/RSA + supported hardware/auth settings; Secure Enclave only supports P-256 | iOS config `IosKeychainProviderDsl.kt:3-16`; generation/fallback `IosKeychainProvider.kt:836-854`; iOS EC/RSA attributes `:503-528` | `IosKeychainProviderTest.kt:48-97`; iosTest. No existing generation feature suite; new annotated test needed. |
| `supreme-keyload-android` | Feasible | `AndroidKeyStoreProvider.kt:327-361` | `AndroidKeyStoreProviderTests.kt:19-41` and lifecycle in `AndroidProviderReuseTests.kt`; androidDevice. New example must use unique alias and delete in `finally`. |
| `supreme-keydelete-android` | Feasible | `AndroidKeyStoreProvider.kt:364-366` | Same lifecycle tests; androidDevice. |
| `supreme-keyload-ios` | Feasible; includes legacy bundle-id-tagged lookup | `IosKeychainProvider.kt:911-923`, legacy tags `:45-63` | `ExternalIosAliasTest.kt:224-263`; iosTest. |
| `supreme-keydelete-ios` | Feasible; deletion includes legacy bundle-id-tagged entries | `IosKeychainProvider.kt:925-945` | `ExternalIosAliasTest.kt:241-263`; iosTest. |
| `supreme-ecdh-platform-android` | API exists; behavior not yet evidenced by a platform test | `AndroidKeyStoreProvider.kt:487-505` | No platform keyAgreement test in assigned Android device tree (confirmed by `rg`); generic ECDH tests exist in `supreme/src/commonTest/kotlin/at/asitplus/signum/supreme/agree/KeyAgreementTest.kt:48-85`. New androidDevice test required. Keep bug warning. |
| `supreme-ecdh-platform-ios` | API/EC purpose exists; behavior not yet evidenced by a platform test | `IosKeychainProvider.kt:353-371,503-511` | No platform keyAgreement test in assigned iOS test tree (confirmed by `rg`); generic ECDH tests exist in `supreme/src/commonTest/kotlin/at/asitplus/signum/supreme/agree/KeyAgreementTest.kt:48-85`. New iosTest required. |
| `supreme-attestation-android` | Feasible as request/read, with emulator-chain caveat | `AndroidKeyStoreProvider.kt:110-116,327-361` | `AndroidKeyStoreProviderTests.kt:19-41`; androidDevice. Assert only available AVD behavior; clean up alias in new test. |
| `supreme-attestation-ios` | **Not feasible** as settled on simulator: successful attestation requires Secure Enclave and App Attest support, neither available there | `IosKeychainProvider.kt:836-886` | No iosTest attestation coverage. Required success assertion cannot run on declared simulator; request orchestrator/user decision. |
| `core-ios-seckey` | Feasible API; target round-trip test must be added | `IndispensableIosExtensionProvider.kt:115-193`; wrappers `IosNativeExtensions.kt:110-125` | `indispensable/src/iosTest/kotlin/Test.kt` has no SecKey round-trip; new indispensable iosTest required. |
| `core-ios-signature` | Feasible; replace deprecated alias and test parse/encode | `IosNativeExtensions.kt:61-108`; deprecated old name `:98-99` | `indispensable/src/iosTest/kotlin/Test.kt:11-28` covers only RSA PSS algorithm mapping; new test required. |
| `supreme-init` / `supreme-init-jks` platform assignment | **No Android/iOS entry in settled list** | Plan §5.1.1 says `supreme-init` common and `supreme-init-jks` JVM | No platform snippet may be added without orchestrator resolution of §4.1 mismatch. |

### Plan contradictions / requests
- **Provider initialization ownership mismatch:** plan §4.1 line 271 names “provider init per platform” in S-plat ownership; the authoritative catalogue at §5.1.1 lines 408-422 lists provider initialization as `supreme-init` common and `supreme-init-jks` JVM only. The brief also assigns those common/JVM entries but calls platform init part of S-plat pages. Request an explicit ruling whether mobile initialization is prose-only or an omitted settled entry. No new catalogue item has been created.
- **iOS attestation target infeasibility:** catalogue §5.1.1 line 421 requires request/read on `ios`; Phase 2 requires the declared simulator target (plan §5.2 lines 502-507); implementation only creates attestation after Secure Enclave and supported App Attest (`IosKeychainProvider.kt:836-886`). The simulator cannot provide either. Request decision to drop/adjust this settled entry or provide a valid supported target; do not replace it with a null-only assertion.
- **Platform ECDH test gap:** both settled platform ECDH snippets have implementation paths but no test in the assigned platform test trees. Request no change yet; planned Phase 2 test additions can establish behavior if they run successfully.

### Phase 1 completion checks
- Source tree was enumerated for all brief-listed Android/iOS platform and conversion tests; `extensibility-test` trees were inspected for provider reuse only.
- Exact source line references above replace all initial placeholders. KeyAgreement target test searches found no platform-specific cases; generic common ECDH evidence is explicitly distinguished.
- No Gradle, device, simulator, or code-example tasks were run, as required for Phase 1.
- No library defect was confirmed.

### Handoff correction
Snapshot 002's shell heredoc interpreted backticked identifiers as command substitutions, so some text in that snapshot is incomplete. Snapshot 003 is the corrected authoritative resume point; the findings in this main log are intact. The iOS attestation request is now confirmed **not feasible** for the declared simulator target (`IosKeychainProvider.kt:836-886`), and the two open requests above are awaiting orchestrator review.

## Phase 2 (2026-11-30)
### Status update
Phase 2 done (examples), waiting for G2. Phase 3 not started. Decisions applied from orchestrator snapshots 023/025: mobile provider init is prose only (no snippet); `supreme-attestation-ios` requests and reads, test asserts attestation is unavailable on the simulator.

### Files touched (Phase 2)
- `supreme/src/androidDeviceTest/kotlin/at/asitplus/signum/examples/supreme/AndroidKeyStoreExamples.kt` (suite `AndroidKeyStoreExamples`)
- `supreme/src/iosTest/kotlin/at/asitplus/signum/examples/supreme/IosKeychainExamples.kt` (suite `IosKeychainExamples`)
- `indispensable/src/iosTest/kotlin/at/asitplus/signum/examples/core/IosConversionExamples.kt` (suite `IosConversionExamples`)

### Commands run (Phase 2; env: ANDROID_HOME/ANDROID_SDK_ROOT set, flags `--console=plain -Pkotlin.compiler.execution.strategy=in-process --max-workers=4 -Dorg.gradle.jvmargs=-Xmx6g`; device runs held `~/.signum-docs-device.lock`, released by EXIT trap)
- `./gradlew :indispensable:compileTestKotlinIosSimulatorArm64`, `:supreme:compileTestKotlinIosSimulatorArm64`, `:supreme:compileAndroidDeviceTest` → PASS (compile only, iteration).
- `./gradlew :supreme:docsExamplesPixelAVDAndroidDeviceTest` → first runs FAIL (keygen region: "Secure lock screen must be enabled", see Defects/limits); final run PASS: `TEST-pixelAVD-_supreme-.xml` tests=4 failures=0, testcases `supreme-keygen-android`, `supreme-keyload-android ⧸ supreme-keydelete-android`, `supreme-ecdh-platform-android`, `supreme-attestation-android`.
- `./gradlew :supreme:docsExamplesIosSimulatorArm64Test` → first run FAIL (keygen region, CFCryptoOperationFailed -25293); final run PASS: `TEST-iosSimulatorArm64Test.IosKeychainExamples.xml` tests=4 failures=0.
- `./gradlew :indispensable:docsExamplesIosSimulatorArm64Test` → PASS: `IosConversionExamples` tests=2 failures=0 (plus the orchestrator's `InfraProbeExample` 1 test).
- `python3 -I docs/tools/check_docs_snippets.py` → only "region not used by any page" for my 12 regions, plus one orchestrator-owned finding (see Requests).
- Not run: `docsExamplesJvmTest`/full `jvmTest` (my files are Android/iOS-only source sets; JVM is not affected), and `:indispensable:docsExamplesPixelAVDAndroidDeviceTest` (no Android code added to indispensable).

### Region inventory
| id | file | source set | asserted outcome | page |
|---|---|---|---|---|
| supreme-keygen-android | AndroidKeyStoreExamples.kt | supreme androidDeviceTest | On pixelAVD: region (EC P-256, purposes, hardware PREFERRED, strongBox PREFERRED, protection timeout + factors) throws `InvalidAlgorithmParameterException` caused by "Secure lock screen must be enabled" (aosp-atd supports no lock screen: `locksettings set-pin` → "The device does not support lock screen"), key not left behind; same config minus `protection` succeeds, curve P-256, `isStrongBoxBacked != true` (PREFERRED falls back), no auth, no attestation | supreme.md#key-generation (Android tab) |
| supreme-keyload-android | same | same | loaded signer's public key equals created key; sign + `verifierFor(...).verify` succeed | supreme.md#loading-and-deleting-keys |
| supreme-keydelete-android | same | same | after delete, `getSignerForKey` throws `NoSuchElementException` | same |
| supreme-ecdh-platform-android | same | same | keyAgreement with ephemeral peer: 32-byte secret, equal to the peer's agreement with the platform public value | supreme.md#key-agreement (Android tab) |
| supreme-attestation-android | same | same | `signer.attestation` is `AndroidKeystoreAttestation`, chain non-empty, leaf public key equals signer public key (emulator chain; nothing about roots asserted) | supreme.md#attestation (Android) |
| supreme-keygen-ios | IosKeychainExamples.kt | supreme iosTest | On simulator: region (same config + `allowBackup`, `availability`) throws `CryptoOperationFailed` (-25293; no passcode/biometrics), key not left behind; same config minus `protection` succeeds, P-256, no auth, no attestation | supreme.md#key-generation (iOS tab) |
| supreme-keyload-ios | same | same | public key equals created; sign + verify succeed | supreme.md#loading-and-deleting-keys |
| supreme-keydelete-ios | same | same | after delete, `getSignerForKey` throws `NoSuchElementException` | same |
| supreme-ecdh-platform-ios | same | same | 32-byte secret equal to the peer's agreement | supreme.md#key-agreement (iOS tab) |
| supreme-attestation-ios | same | same | request with `hardware { backing = PREFERRED; attestation { challenge } }` succeeds, `signer.attestation == null` (simulator has no Secure Enclave/App Attest) | supreme.md#attestation (iOS) |
| core-ios-seckey | IosConversionExamples.kt | indispensable iosTest | `PrivateKey.WithPublicKey.toSecKey()`/`PublicKey.toSecKey()` and `toPrivateKey()`/`toPublicKey()` round-trip to equal Signum keys | indispensable.md#platform-conversions (iOS tab) |
| core-ios-signature | same | same | `parseSecKeySignature` on a signature made by `SecKeyCreateSignature`, `secKeySignature` gives back identical bytes, `SecKeyVerifySignature` accepts | same |

### API facts (Phase 2)
- On Android/iOS, `createSigningKey`/`getSignerForKey` return `AndroidKeystoreSigner`/`IosSigner`, not the ECDSA subtypes: key agreement needs `as AndroidKeystoreSigner.ECDSA` / `as IosSigner.ECDSA` (annotated in the ECDH regions). `AndroidKeyStoreProvider.kt:475`, `IosKeychainProvider.kt:334`.
- The signer's `keyAgreement(publicValue)` is the plain ECDH shared secret (no KDF), per D-17 no protocol is composed. Android requires `purposes { keyAgreement = true }` at creation (`AndroidKeyStoreProvider.kt:195-205`, test passes).
- iOS `toSecKey()` returns `OwnedCFValue<SecKeyRef>` (`.value` is the `SecKeyRef`); `OwnedCFValue` lives in the `:internals` module, which `:indispensable` only has as `implementation` dependency (note for docs: no import of it needed, just `.value`).
- `Signature.iosEncoded` is deprecated, regions use `secKeySignature`.

### Defects found / platform limits
- **Not a library defect, but a limit the docs must state:** the pixelAVD (aosp-atd) cannot create keys that require user authentication (no lock screen support; `locksettings` refuses), and the iOS simulator Keychain cannot create access-control-protected keys (-25293). Therefore the "auth/biometrics" part of `supreme-keygen-{android,ios}` cannot succeed on the declared targets; the tests assert that failure for the region as written and assert the rest of the configuration separately (non-region). The region code itself is the production snippet. It needs a real device to be demonstrated end to end (see Open questions).
- Minor API observation (no change requested): the platform-signer return types are the abstract `AndroidKeystoreSigner`/`IosSigner`, requiring a cast for key agreement.

### Catalogue (Phase 2 updates)
- `supreme-attestation-ios`: implemented as settled (request + read, asserts `null` on simulator). Previous "not feasible" flag withdrawn per orchestrator decision.
- `supreme-keygen-*`: implemented, with the auth limitation above (partial verification: protection block fails on the targets, as asserted).
- iOS legacy bundle-id-tagged keys are not in a region; if prose mentions them: Supreme restores their lookup, duplicate detection and deletion (`IosKeychainProvider.kt:45-63,925-945`, `ExternalIosAliasTest.kt:224-263`).

### Requests (Phase 2)
- To orchestrator: `docs/mkdocs.yml` `pymdownx.snippets` `base_path` is missing three roots (checker messages): `supreme/src/androidDeviceTest/kotlin`, `supreme/src/iosTest/kotlin`, `indispensable/src/iosTest/kotlin`. Needed before Phase 3 includes work.

### Open questions (Phase 2)
- Authentication/biometric key creation (`protection {}`) could not be demonstrated successfully on pixelAVD or the simulator. Needs a real device to be meaningful; accept the failure-assertion approach, or drop `protection` from the snippets (which would drop auth from G-6)?

## Phase 3 (2026-11-30)
Phase 3 blocks delivered in `docs/migration-log/S-plat-sections.md` (Part A for supreme.md: A1-A5; Part B for indispensable.md: B1). Regions used: all 12. Checked via a temporary page with the checker: no violations. Requests: S-sup merge Part A, S-core merge Part B verbatim.

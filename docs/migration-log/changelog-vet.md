# CHANGELOG vetting (X-log)

Scope: branch tip `55ccae032` (the assigned worktree starts from the docs migration tip); source review is pinned to the branch `HEAD`, merge base `2d0546d7255d77d6835ff8f980b107a7a691b17f`, and current `main` at `7d758fe14`.

## Main-only commit port status

| Main commit | Verdict | Evidence / user request |
|---|---|---|
| `7d758fe14` update conventions + gradle + fix borked exclusions | Ported / superseded | Gradle wrapper is 9.7.1 (`gradle/wrapper/gradle-wrapper.properties:3`); task selection condition is present in `settings.gradle.kts:65`; active build catalog has newer/current pins (`gradle/libs.versions.toml:2,3,12`). The removed ASN.1 module is absent because this branch migrated to awesn1. |
| `84f24c5b9` release 3.26.0/0.16.0 | Production changes ported; release section added; one workflow delta missing | StrongBox preferred fallback and security-level enforcement: `supreme/src/androidMain/kotlin/at/asitplus/signum/supreme/os/AndroidKeyStoreProvider.kt:150,311,538-559`. `3.26.0` section is added verbatim from main. Main removes Xcode setup from the Sonatype-close job, while this branch still runs it at `.github/workflows/publish.yml:44-46`; see Requests. |
| `ada6911f5` new conventions | Ported / superseded by newer versions | Current catalogue pins Kotlin 2.4.21, AGP 9.1.1 and Bouncy Castle 1.87 (`gradle/libs.versions.toml:2-12`); conventions live under the branch's `buildlogic/` layout. |
| `e763c0276` release 3.25.0 | Historical release included; feature superseded | The `3.25.0` section is copied verbatim from main. `JsonWebToken` has been removed on this branch (no class in `indispensable-josef/src/*Main`); `challenge` remains only a claim-name constant (`JwtClaimNames.kt:18`), so the release feature is not applicable to current API. |
| `be226043f` Extend JsonWebToken | Superseded | No `JsonWebToken` class exists in branch source; the JOSE model was removed in this branch's refactor. |
| `342f48841` add docker run for Kotlin canary | Missing | `.github/workflows/test-tcc-docker.yml` exists on main but not in `git ls-tree HEAD:.github/workflows`. See Requests. |
| `53d6ac43e` guard recursion | Superseded | The former `indispensable-asn1` module is absent; this branch uses external awesn1 and contains no `ASN1_MAX_RECURSION_DEPTH` symbol (`git grep` on HEAD is empty). |
| `113d2c7a9` update xcode in CI | Ported | All five publish workflows pin Xcode 26.4.1; `publish.yml:22` and other `setup-xcode` matches confirm. |

## Review commit `b614594f6`

| Change | Changelog treatment | Evidence |
|---|---|---|
| Non-built-in-curve SPKI via codecs | Added | `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/PublicKeyX509.kt` (codec path for non-built-ins) |
| ECDH-capable provider selection | Added | `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/agree/KeyAgreementExtensions.kt:16` |
| NIST JCA fallback | Added | `indispensable/src/androidJvmMain/kotlin/at/asitplus/signum/indispensable/JcaExtensions.kt` (fallback mapping) |
| Per-`AESDefinition` enumeration | Added | `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/symmetric/SymmetricEncryptionAlgorithm.kt` (definition-owned enumeration) |
| Skip non-fatal failing providers in `entries` | Added | `indispensable/src/commonMain/kotlin/at/asitplus/signum/Enumeration.kt` |
| ECDSA required-curve identity equality | Added | `indispensable/src/commonMain/kotlin/at/asitplus/signum/indispensable/sign/SignatureAlgorithms.kt` |
| Android decline and rollback | Added | `supreme/src/androidMain/kotlin/at/asitplus/signum/supreme/os/AndroidKeyStoreProvider.kt:78-102,293` |
| iOS legacy lookup, duplicate detection and deletion | Rewrite stale claim; remove breaking marker | `supreme/src/iosMain/kotlin/at/asitplus/signum/supreme/os/IosKeychainProvider.kt:58-63,212,571,690,727,928-931` |
| iOS opaque signer guard / `preAuthenticateOpaque` | Added | `IosKeychainProvider.kt:264-286` |
| iOS generated-key rollback | Added, folded with `8ab652651` refinement | `git show 8ab652651` refines rollback of generated SecKeys by attributes; rollback behavior is user-visible failure cleanup, represented with `b614594f6` rather than a second entry. |
| Registration thread safety | Added | documented with provider registration API in `indispensable/src/commonMain/kotlin/at/asitplus/signum/Enumeration.kt` |
| `InvalidSignature` move | Existing entry verified, wording clarified | `70c32af0e`; `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/sign/InvalidSignatureDeprecated.kt:5-7` leaves deprecated Supreme typealias to Indispensable. |

## `NEXT` coverage and API changes

| Change group / commit evidence | Existing or proposed entry | Verdict |
|---|---|---|
| awesn1 ASN.1 replacement and module migration; `git log 2d0546d72..HEAD` | `awesn1 instead of indispensable-asn1` | Covered; module-level change is breaking for direct users of the removed artifact. |
| `InvalidSignature` move; `70c32af0e` | Existing entry | Covered; source-compatible deprecated Supreme typealias remains. |
| async provider API; public suspend provider functions in `supreme/src/commonMain` | `make all provider functions suspend` | Covered; source/API change. |
| iOS opaque key support and restored legacy tag support; `b614594f6` | Existing opaque-key item plus rewritten legacy item | Corrected against code. |
| JOSE public model refactor/removals; inspect public declarations under `indispensable-josef/src/*Main` | JOSE breaking section | Covered; removals and signatures are breaking. `JsonWebToken.challenge` from `main` is superseded because `JsonWebToken` is removed. |
| COSE protected-header wire preservation; public declarations in `CoseBytes`, `CoseSigned`, `CoseMac` | COSE raw-header item | Covered; behavior fix plus noted destructuring change. |
| COSE header parameter additions and type changes | COSE header parameter section | Covered; `criticalHeaders` and `contentType` source changes are marked breaking. |
| NumericDate decoding; serializer implementations and tests in `indispensable` | `InstantLongSerializer` section | Covered. |
| `EphemeralKey` retirement; public declarations under `supreme/src/*Main` | Existing entry | Covered; removal is a source break. |
| Direct-return conversions and crypto operations | Existing `KmmResult` removal entry | Covered; source signature changes. |
| Strict Base64 behavior | Existing strictness entry | Covered; semantic change described. |
| Provider-backed `entries`, enum-like APIs and curve serialization | Provider-backed entries section | Covered and marked breaking. |
| `b614594f6` codec, ECDH, enumeration, provider equality/fallback and platform cleanup | New provider selection section | Added. |
| `8ab652651` rollback-by-attributes refinement | Folded into iOS generated-key rollback item | Internal corrective refinement; same user-visible guarantee. |
| `84f24c5b9` StrongBox preference/security-level fixes | Released 3.26.0 section | Covered in released section, copied verbatim. |

## Additional public API groups from the branch range

| Commits / API area | Changelog entry | Verdict and evidence |
|---|---|---|
| `5f69bd883`, `4057c64dd`, `94a455237`, `6bc2b7a49`, `fad1cc0c2` provider boundary openings | New provider-contract entry and provider selection section | Covered by `ECCurve.kt`, `AsymmetricEncryptionAlgorithm.kt`, `KeyAgreementPrivateValue.kt`, `SymmetricEncryptionAlgorithm.kt`, and `supreme` provider APIs. |
| `6a8541a92` PKIX `OtherName`, ordered dispatch and source preservation | New OtherName/dispatch entry | `indispensable-pkix/src/commonMain/kotlin/at/asitplus/signum/indispensable/pki/OtherNameAsn1.kt:10-20` and `PkixAsn1Provider.kt:91-110`. |
| `de53f93de` iOS authentication timeout | New configuration entry | `supreme/src/commonMain/kotlin/at/asitplus/signum/dsl/SigningProviderDSL.kt:121-122`. |
| `816d4821f` drop crypto prefixes | New API naming entry | Public rename is reflected in `supreme/src/commonMain` declarations; covered as a source-level rename within the broad refactor. |
| `6d3f7ce35`, `e4ffdaef6` PKIX data classes | Major refactor summary | Public PKIX model declarations in `indispensable-pkix/src/commonMain/kotlin/at/asitplus/signum/indispensable/pki/` are now data classes; no separate user-facing feature bullet needed beyond the refactor summary. |
| `5473b851d` original bytes in `ByteStringWrapper` | Existing COSE protected-header/wire preservation entry | Serialization retains received bytes; verified in `indispensable-cosef` wire-format serializers. |
| `6ef2104c5` lenient RSA decoding | Behaviour fix, no separate bullet | Decoding compatibility fix; no API signature change. |
| `a9595b547` generic ASN.1/DER representation | Existing `awesn1 instead of indispensable-asn1` entry | Module migration and generic DER support are represented by the replacement entry. |
| `54b8dbd6c`, `062d4730e`, `dcc8da2b5`, `8b3ca07be` serializer and COSE changes | Existing NumericDate, COSE header and strict encoder entries | Covered by matching sections and explicit API/type notes above. |
| `edafe3041`, `f997d211f`, `2d5f68e39`, `13ae39e37`, `5d274c5ca`, `7670f40da`, `7de829421`, `b19ead2a4` JOSE API changes | JOSE breaking section | Covered by its model/view, wrapper, typed access, signing, and conversion bullets. |
| `07122b9d6`, dependency and build commits | Dependency Updates / no product entry | Version pins are build metadata; changes not already in active dependencies are handled in release history. |

## Breaking-marker check

| `NEXT` marker | Verdict | Evidence |
|---|---|---|
| Overall “major refactor … breaking changes” | Retain as summary | Multiple public API/module removals and signature changes listed below. |
| `indispensable-josef` | Correct | JOSE models/types/constructors removed or changed in public source. |
| `CoseSigned`/`CoseMac` destructuring | Correct | Constructor/component shape changes with getter delegation. |
| `CoseHeader.criticalHeaders` | Correct | Collection type/empty-state contract changed. |
| `CoseHeader.contentType` | Correct | Public type changed to `CoseContentType`. |
| Provider-backed `entries` | Correct | `Enumerable`, return types and enum-like APIs change source signatures/semantics. |
| Legacy iOS lookup | Remove marker | Code restores fallback, duplicate detection and deletion; see above. |
| Other unmarked items | No additional definite breaking change found in reviewed public API diffs; behaviour fixes and additive API are not independently marked. |

## Reverted or stale entries

| Existing claim | Verdict | Evidence |
|---|---|---|
| Legacy bundle-id-tagged keys are no longer found or deleted | Stale; rewrite | Current lookup constants include legacy tags at `IosKeychainProvider.kt:58-63`, and lookup/deletion iterate those tags at lines 571, 690, 727, 928-931. |
| Other `NEXT` claims | No later revert identified in reviewed `2d0546d72..HEAD` file history. |

## Release section verification

`3.26.0` and `3.25.0` sections are taken from `main:CHANGELOG.md`, in newest-first order, and inserted above the existing `3.24.0` section. The patch is generated from the branch changelog; byte-for-byte section comparison is recorded in the worker log.

## Integration review

- Checked the iOS legacy fallback and rollback against `IosKeychainProvider.kt:51–63,561–565,762–829,927–931`. The applied notes describe persisted-item cleanup and qualify coordination as concurrent creation of the same alias in a shared access group.
- Clarified encryption extensibility. `supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/symmetric/Encryptor.kt` and the asymmetric encryptor and decryptor reject external types. The applied note describes external algorithm types with their own operations and calls out ECDH as the extensible key-agreement scheme.
- Preserved the original `InvalidSignature` bullet. Confirmed `git apply --reverse --check docs/migration-log/changelog.patch` on the applied changelog and compared both inserted releases byte-for-byte with `main:CHANGELOG.md`.
- Flagged the missing Kotlin canary Docker workflow (`342f48841`) and the omitted Sonatype-close job change (`84f24c5b9`) for Q-4. Neither workflow was changed.

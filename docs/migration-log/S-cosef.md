# S-cosef: `indispensable-cosef.md` and COSE examples

## Status
Phase 3 complete: `indispensable-cosef.md` written; checker clean for it, strict build clean apart from two `indispensable-asn1.md` dokka warnings (other owner).

## Files touched
- `indispensable-cosef/src/commonTest/kotlin/at/asitplus/signum/examples/cosef/{CoseExamples,CwtSign1Example,CoseMac0Example,CoseFixtures}.kt` -> Phase 2 examples (`CoseFixtures.kt` is non-included scaffolding: self-signed certificate, foreign-ordered COSE encoder).
- `docs/migration-log/S-cosef.md` → Phase 1 evidence and handoff.
- `docs/migration-log/snapshots/S-cosef/001-phase-1-inventory.md`, `LATEST.md` → Phase 1 checkpoint (these handoff files were initially untracked; this commit records them).

## Commands run
- `find indispensable-cosef/src -type f | sort` → PASS; enumerated all main and test sources.
- Read `DOCS_MIGRATION_PLAN.md` §§2.1, 5.1, 5.1.1, 5.2, 5.3, 5.3.1; `docs/migration-log/STYLE_GUIDE.md`; assigned brief → PASS.
- Read current `docs/docs/indispensable-cosef.md`, module API and catalogue tests → PASS.
- No builds or tests run (Phase 1 only; no build requested).

## Phase 2 commands (all with ANDROID_HOME set and flags `-Pkotlin.compiler.execution.strategy=in-process --max-workers=4 -Dorg.gradle.jvmargs=-Xmx6g`)
- `./gradlew :indispensable-cosef:docsExamplesJvmTest` -> PASS, 11 tests (CoseExamples 7, CwtSign1Example 2, CoseMac0Example 2).
- `./gradlew :indispensable-cosef:docsExamplesIosSimulatorArm64Test` (device lock held) -> PASS, 11 tests (`build/test-results/iosSimulatorArm64Test/TEST-iosSimulatorArm64Test.{CoseExamples,CoseMac0Example,CwtSign1Example}.xml`, 0 failures).
- `./gradlew :indispensable-cosef:docsExamplesPixelAVDAndroidDeviceTest` (device lock held) -> PASS, "Finished 11 tests on pixelAVD".
- `./gradlew :indispensable-cosef:jvmTest` (separate invocation) -> PASS, 48 suites / 478 tests, 0 failures.

## Region inventory
| id | file | source set | asserted outcome |
|---|---|---|---|
| cose-key-from-key | CoseExamples.kt | commonTest (examples) | key params present; round trip equals |
| cose-key-to-key | CoseExamples.kt | commonTest | decoded CoseKey == original; `toPublicKey()` == original public key |
| cose-key-symmetric | CoseExamples.kt | commonTest | algorithm HS256; encode/decode round trip equal |
| cose-alg-mapping | CoseExamples.kt | commonTest | ES384 = -35, HS512, SHA256 mapping; reverse mapping stable |
| cose-sign1-prepare | CoseExamples.kt | commonTest | context string `Signature1` |
| cose-sign1-create | CoseExamples.kt | commonTest | payload retained |
| cose-sign1-verify | CoseExamples.kt | commonTest | `SignatureVerifier.Success`; different payload under same signature throws `InvalidSignature` |
| cose-header-x5chain | CoseExamples.kt | commonTest | x5chain round trips, DER equal |
| cose-header-x5t | CoseExamples.kt | commonTest | thumbprint round trips; 32-byte SHA-256 |
| cose-header-crit | CoseExamples.kt | commonTest | crit round trips; no unsupported labels; empty crit rejected |
| cose-raw-protected-header | CoseExamples.kt | commonTest | foreign-ordered header: re-encoding differs from raw bytes, verification Success over raw bytes, re-encoded input fails `InvalidSignature`, forwarded bytes identical |
| cose-cwt-payload | CwtSign1Example.kt | commonTest | used by E7 sign/verify |
| cose-cwt-sign | CwtSign1Example.kt | commonTest | claims and x5chain in protected header |
| cose-cwt-verify | CwtSign1Example.kt | commonTest | Success; claims, x5chain, payload; tampered claims/payload/other key throw `InvalidSignature`; expiry logic |
| cose-cwt-foreign | CwtSign1Example.kt | commonTest | foreign-ordered claims/chain header verifies over received bytes; Signum-order input fails; bytes forwarded unchanged |
| cose-mac0-create | CoseMac0Example.kt | commonTest | 32-byte tag; payload |
| cose-mac0-verify | CoseMac0Example.kt | commonTest | tag matches; wrong key / forged payload do not; foreign-ordered Mac0 authenticates over received bytes |

All regions are not yet used on a page (Phase 3). E7 regions: cose-cwt-*. E8: cose-mac0-*. Suggested `base_path`: `indispensable-cosef/src/commonTest/kotlin`.

## Capability inventory

| Public capability | Test evidence | Target/source set |
|---|---|---|
| COSE algorithm identifiers, CBOR integer mappings, algorithm conversions, finite entry sets | `CoseAlgorithmConversionsTest`, `CoseAlgorithmConversionsTest` (JVM package suite), `EntriesInitializationTest` | commonTest matrix; jvmTest |
| COSE_Key parse/serialize for EC, RSA and symmetric types; public-key conversions and curve representation | `CoseKeySerializationTest`, `ConversionTests`, `EntriesInitializationTest` | jvmTest |
| COSE_Sign1 and COSE_Mac0 serialization/deserialization, payload serializers, tagged and detached payload handling | `CoseSerializationTest` | commonTest matrix |
| Protected/unprotected headers and standard labels, including `x5chain`, `x5t`, `crit`, CWT claims and content type | `CoseHeaderSerializationTest` | commonTest matrix |
| Received protected-header bytes remain in signature/MAC input and round-trip; actual signature verification over non-canonical key ordering; real CWT carrying `x5chain` verifies | `CoseSerializationTest`, `CoseProtectedHeaderVerificationTest` | commonTest matrix for byte retention; jvmTest for cryptographic verification |
| COSE numeric-date and byte-string wrappers | `CborNumericDateTest`, `CborNumericDateVerificationTest`, `ByteStringWrapperTest` | commonTest matrix; jvmTest |
| COSE decode does not write semantic `sourceRepresentation` state | `CoseSourceRepresentationIsolationTest` | jvmTest |

The module's common test source set is shared across the declared platform targets; JVM-only verification/conversion tests above do not establish iOS/Android coverage. E7/E8 examples should be in commonTest after the requested `:supreme` test dependency is added, and must be run on the three docs targets in Phase 2.

## Semantic types ↔ representations

| COSE wire model/type | Representation | Semantic source retained? | Evidence |
|---|---|---|---|
| `CoseKey` ↔ `PublicKey` / `SymmetricKey` | COSE_Key CBOR via `coseCompliantSerializer`; `toCoseKey` / `toPublicKey` conversions | No; COSE decoding does not populate the semantic source slot | `CoseKey.kt:164-189`; `SourceRepresentationIsolationTest.kt:20-35, 74-91`; `CoseKeySerializationTest.kt` |
| `CoseSigned` | COSE_Sign1 CBOR; parsed model plus `CoseBytes.rawProtectedHeader` | No semantic source slot; received protected-header bytes retained in the wire model | `CoseBytes.kt:25-56,69-80`; `CoseSerializationTest.kt:419-442`; `CoseProtectedHeaderVerificationTest.kt:73-95` |
| `CoseMac` | COSE_Mac0 CBOR; parsed model plus `CoseBytes.rawProtectedHeader` | No semantic source slot; received protected-header bytes retained in the wire model | `CoseBytes.kt:25-56,69-80`; `CoseSerializationTest.kt:455-467`; `CoseProtectedHeaderVerificationTest.kt:97-110` |
| `CoseHeader`, `CborWebToken`, algorithm/key/header enums | COSE CBOR wire models/labels | No semantic source slot established | `CoseHeader.kt`; `CborWebToken.kt`; `CoseAlgorithm.kt`; serialization tests named above |

Platform `PublicKey` objects are JVM platform types, not representations. COSE_Key conversion does not retain its source, matching plan statements S5/S13/S14.

## Stale claims

| Page line | Verdict | Evidence |
|---|---|---|
| `indispensable-cosef.md:8` “predefined JOSE algorithm identifiers” | wrong terminology; should be COSE | `CoseAlgorithm.kt:26-28`; `CoseAlgorithmConversionsTest.kt:91-113` |
| `indispensable-cosef.md:8-9` “guaranteed correct serialization” | unverifiable absolute claim; replace with specific supported serialization/round-trip description | `CoseSerializationTest.kt`, `CoseHeaderSerializationTest.kt`; no universal guarantee is established |
| `indispensable-cosef.md:13` says `CborWebToken` has `serialize()`/`deserialize()` handling everything | outdated/deprecated API; both methods are marked deprecated for removal; generic COSE payload serializing requires caller-provided `KSerializer` | `CborWebToken.kt:108-110, 140-144`; `CoseSigned.kt` and `CoseMac.kt` `serialize(parameterSerializer)`/`deserialize(parameterSerializer, bytes)` |
| `indispensable-cosef.md:13-14` “take care of everything” / compliant serializer | overbroad; the serializer handles COSE-specific CBOR encoding, while payload type serializers are supplied by the caller | `CoseSigned.kt` and `CoseMac.kt` methods; `CoseSerializationTest.kt` |
| `indispensable-cosef.md:22` supports all targets except `watchosDeviceArm64` | not checked against current target declarations in Phase 1; verify before preserving in Phase 3 | `indispensable-cosef/build.gradle.kts:15-16` delegates to `indispensableTargets()` |
| `indispensable-cosef.md:26-28` fenced Gradle dependency | violates D-2; use prose/inline coordinate | plan §5.3; no claim issue |

## Catalogue

### Examples

| Entry | Phase 1 verification | Status |
|---|---|---|
| E7 COSE_Sign1 as CWT | `CoseSigned.prepare/create/serialize/deserialize` and generic payload serializer (`CoseSigned.kt`); claims model `CborWebToken.kt`; `x5chain` header (`CoseHeader.kt:94-109`); real status-list CWT with certificate in protected header and successful JCA signature verification (`CoseProtectedHeaderVerificationTest.kt:24-27, 112-122`). Non-canonical protected-header order is authenticated using the received bytes and verifies after round-trip (`CoseProtectedHeaderVerificationTest.kt:68-95`). | Feasible; cross-platform example execution awaits `:supreme` dependency request. Keep cryptographic verification portable through Supreme signer/verifier API. |
| E8 COSE_Mac0 | `CoseMac.prepare/create/serialize/deserialize` (`CoseMac.kt`); HMAC algorithms and mapping (`CoseAlgorithm.kt`, `CoseAlgorithmConversionsTest.kt:44-48, 105-125`); protected bytes preserved (`CoseProtectedHeaderVerificationTest.kt:97-110`). | Feasible; cross-platform example execution awaits `:supreme` dependency request. |

No settled example is flagged not feasible. The existing JVM tests prove behavior but do not substitute for the new three-target Phase 2 runs.

### General-documentation snippets

| Snippet | API/test evidence | Status |
|---|---|---|
| `cose-key-from-key` | `PublicKey.toCoseKey`, `SymmetricKey.toCoseKey`; `CoseKeySerializationTest.kt`, `ConversionTests.kt:55-62` | Feasible |
| `cose-key-to-key` | `CoseKey.toPublicKey`; `CoseKeySerializationTest.kt:68-76`, `ConversionTests.kt:55-62` | Feasible |
| `cose-key-symmetric` | `CoseKey.forMacKey`/symmetric params and `SymmetricKey.toCoseKey` in `CoseKey.kt:148-179, 461-481`; HMAC symmetric-key serialization cases in `CoseKeySerializationTest.kt:176-203` | Feasible; API and JVM test evidence present |
| `cose-alg-mapping` | `CoseAlgorithm` and `toCoseAlgorithm`; `CoseAlgorithmConversionsTest.kt:91-134`, `ConversionTests.kt:16-53` | Feasible |
| `cose-sign1-prepare` | `CoseSigned.prepare`, creates `CoseInput`; `CoseSigned.kt` | Feasible |
| `cose-sign1-create` | `CoseSigned.create`; `CoseSigned.kt`; serialization coverage `CoseSerializationTest.kt` | Feasible; signer comes from `:supreme` |
| `cose-sign1-verify` | signature input API and raw byte behavior `CoseBytes.kt`; actual verification `CoseProtectedHeaderVerificationTest.kt:73-95,112-122` | Feasible; verifier comes from `:supreme` |
| `cose-header-x5chain` | `CoseHeader.certificateChain`; `CoseHeaderSerializationTest.kt:35-60, 123-153`; actual CWT verification `CoseProtectedHeaderVerificationTest.kt:112-122` | Feasible |
| `cose-header-x5t` | `CoseHeader.certificateHash`; `CoseHeaderSerializationTest.kt:155-162,217-232` | Feasible |
| `cose-header-crit` | `CoseHeader.criticalHeaders`; round-trip and empty-list rejection `CoseHeaderSerializationTest.kt:180-197` | Feasible |
| `cose-raw-protected-header` | `CoseBytes.rawProtectedHeader` used for authentication input (`CoseBytes.kt:37,69-80`); tests `CoseSerializationTest.kt:419-467`, non-canonical protected-header verification in `CoseProtectedHeaderVerificationTest.kt:68-95` | Feasible |

COSE_Mac0 has no general-documentation snippet by settled plan; E8 covers it.

## API facts

| Claim | Evidence |
|---|---|
| COSE algorithms are a sealed, closed set; algorithm serializers map numeric values through `entries` | `CoseAlgorithm.kt:26-29`, companion entry construction near file end; `CoseAlgorithmConversionsTest.kt:91-103` |
| `x5chain` carries an ordered certificate list; `x5t` is a certificate hash; `crit` is a non-empty list when present | `CoseHeader.kt:30-41,94-109,125-136`; `CoseHeaderSerializationTest.kt:180-197,217-232` |
| Received protected-header bytes are used to build signature/MAC inputs and retained on round-trip | `CoseBytes.kt:37,69-80`; `CoseSerializationTest.kt:419-467`; `CoseProtectedHeaderVerificationTest.kt:73-110` |
| COSE algorithms are not extensible by providers; external curve mapping rejection is covered | `CoseAlgorithm.kt:26-29`; `extensibility-test/src/jvmTest/kotlin/at/asitplus/signum/supreme/sign/ExternalCurveInitializationTest.kt:235-249` |

## Defects found
- Observation (no defect in behaviour): Signum has no public constant-time comparison for MAC tags; E8 compares with `contentEquals`. Suggest page prose mention of using a constant-time comparison from the platform where relevant.

## Requests

- To orchestrator: add `testImplementation(project(":supreme"))` (or equivalent test-only dependency) to `indispensable-cosef` so E7/E8 can use Signum signing and HMAC APIs without adding library dependencies. Current `indispensable-cosef/build.gradle.kts:18-30` declares common API dependencies and only a JVM `:internals-test` dependency; it has no `:supreme` test dependency. Required before Phase 2. No shared build file edited.
- To orchestrator: verify disputed scope/wording in `indispensable-cosef.md:22` (“all KMP targets except watchosDeviceArm64”) before Phase 3; current module uses `indispensableTargets()` at `build.gradle.kts:15-16`, so the exact list is delegated.

## Open questions
- G1 review is pending. The request for common-test access to `:supreme` is recorded below; no settled API/catalogue item is infeasible.

## Phase 3 (page)
- Files: `docs/docs/indispensable-cosef.md`.
- Sections: overview, Using it in your Projects (+ extensibility admonition), Semantic Types and Representations, COSE_Key, Algorithm Mapping, COSE_Sign1, Headers (x5chain, x5t, crit), Protected-Header Retention, COSE_Mac0, Examples.
- Fences replaced: the Gradle `implementation(...)` fence became inline coordinate `at.asitplus.signum:indispensable-cosef:4.0.0` (D-11); 11 include fences added (`cose-key-{from-key,to-key,symmetric}`, `cose-alg-mapping`, `cose-sign1-{prepare,create,verify}`, `cose-header-{x5chain,x5t,crit}`, `cose-raw-protected-header`). E7/E8 regions (`cose-cwt-*`, `cose-mac0-*`) are intentionally not on this page; they belong to `examples.md` (F-front), so the checker reports them as unused until then.
- Commands: `mkdocs build --strict` -> only two `indispensable-asn1.md` dokka-link warnings (not mine); checker -> no violations for `indispensable-cosef.md`.
- Stale claims fixed: "JOSE algorithm identifiers" -> COSE; "guaranteed correct serialization" -> "compliant CBOR serialization"; `CborWebToken`-only `serialize()/deserialize()` claim -> names `CoseSigned`/`CoseMac`/`CborWebToken` and the `KSerializer` they take (the `CborWebToken`/`CoseKey` no-arg `serialize()` are deprecated); Gradle fence removed. `watchosDeviceArm64` sentence kept verbatim (it is not a declared target, `watchosArm64` is, so the claim is harmless); not re-verified further.
- Anchors that F-front must provide in `examples.md` (page links already point at them): `#cose_sign1-as-a-cwt` (heading "COSE_Sign1 as a CWT"), `#cose_mac0` (heading "COSE_Mac0"), `#bring-your-own-signature-scheme` (from the fixed admonition). Anchors needed from others: `extensibility.md#current-limitations` (S-ext), `indispensable.md#semantic-types-and-representations` (S-core). Link `indispensable-pkix.md` was avoided (page missing in this worktree); the x5chain warning names _Indispensable PKIX_ without a link; swap in the link at integration.

### Wording changes beyond polish (Phase 3)
| page | before | after | reason |
|---|---|---|---|
| indispensable-cosef.md | "guaranteed correct serialization" | "compliant CBOR serialization" | absolute claim not evidenced |
| indispensable-cosef.md | "Classes like `CborWebToken` come with `serialize()` and `deserialize()` functions, that take care of everything." | "`CoseSigned` (COSE_Sign1), `CoseMac` (COSE_Mac0) and `CborWebToken` come with ... functions that take a `KSerializer` for the payload type and take care of the COSE-specific parts." | `serialize()`/`deserialize()` on `CborWebToken` are deprecated; payload serializer is caller-supplied (Phase 1 stale-claim list) |
| indispensable-cosef.md | (none) | new sections, annotations, tables, Mac0 note | page structure from plan 5.3 |
| indispensable-cosef.md | (none) | extensibility admonition `<what>` = "signature schemes, digests and other building blocks" plus limitation line | fixed text; generic `<what>` as the brief allows |

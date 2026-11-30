# S-josef: `indispensable-josef.md` and JOSE examples

## Status
Phase 1 delivered (G1 met). Phase 2 (examples) done: all regions green on JVM, iOS simulator and pixelAVD (2026-11-30). Phase 3 (page `indispensable-josef.md`) done (snapshot 006); strict build and checker clean for the page.

## Files touched
| Path | Why |
|------|-----|
| `indispensable-josef/src/commonTest/kotlin/at/asitplus/signum/examples/josef/JoseExamples.kt` | general `josef-*` regions |
| `.../JwtExample.kt` | E4 and the `AppClaims` model |
| `.../MultiSignerJwsExample.kt` | E5 |
| `.../JwksRotationExample.kt` | E6 |
| `docs/migration-log/S-josef.md`, `docs/migration-log/snapshots/S-josef/005-*.md`, `LATEST.md` | log |

## Phase 1 summary (details: snapshots 001-004)
* Inventory (001): JWK/JWS/JWE models and algorithm mapping are exercised in `commonTest`; signing/verification, JWK conversions and JWE parsing only on JVM (`jvmTest`). `JsonWebKeySet` had no behavioural test.
* Stale claims (002) and representations table (003): JWK retains no source (S5/S13); JOSE keeps wire bytes in `Jws*.Raw` (S14). See the snapshots for the page-level verdicts (`JwsSigned`, `JsonWebToken` etc. removed).
* Catalogue (004): all settled rows feasible. The reported dependency blocker (Supreme only in `jvmTest`) is resolved by the orchestrator's `useSupremeForDocsExamples()`.

## Commands run
Environment: `ANDROID_HOME`/`ANDROID_SDK_ROOT` set, flags `--console=plain -Pkotlin.compiler.execution.strategy=in-process --max-workers=4 -Dorg.gradle.jvmargs=-Xmx6g`.
| Command | Result |
|---|---|
| `./gradlew :indispensable-josef:docsExamplesJvmTest` | PASS. Results `TEST-suite_at.asitplus.signum.examples.josef.{JoseExamples (8 tests), JwtExample (1), MultiSignerJwsExample (2), JwksRotationExample (1)}.xml`, 12 tests, 0 failures. Only example suites present. |
| `./gradlew :indispensable-josef:docsExamplesIosSimulatorArm64Test` (device lock held) | PASS. `iosSimulatorArm64Test.{JoseExamples 8, JwtExample 1, MultiSignerJwsExample 2, JwksRotationExample 1}`, 0 failures. |
| `./gradlew :indispensable-josef:docsExamplesPixelAVDAndroidDeviceTest` (device lock held) | PASS (1m21s). `TEST-pixelAVD-_indispensable-josef-.xml`: the same four suites, 12 test cases, 0 failures. |
| `./gradlew :indispensable-josef:jvmTest` (separate invocation) | PASS, 45 result files, 341 tests, 0 failures. |
| `python3 -I docs/tools/check_docs_snippets.py \| grep examples/josef` | only "region not used by any page" (pages are Phase 3). No marker/placement violations. |

## Region inventory
All files are in `indispensable-josef/src/commonTest/kotlin/at/asitplus/signum/examples/josef/` (source set `commonTest`, compiled for JVM, iOS, Android via `supremeExamplesTest`). Used on page: Phase 3 (planned `indispensable-josef.md` sections, E4-E6 in `examples.md`).
| id | file | asserted outcome |
|---|---|---|
| `josef-jwk-from-key` | JoseExamples.kt | JWK is `EC`, P-256, 32-byte x/y, `kid` set |
| `josef-jwk-to-key` | JoseExamples.kt | round trip equals original key; `jwkId` carries the `kid` |
| `josef-jwk-thumbprint` | JoseExamples.kt | RFC 9278 URI prefix, 43-char bare digest, independent of `kid`/metadata, equals minimal-JWK thumbprint |
| `josef-jwk-symmetric` | JoseExamples.kt | `kty=oct`, `alg=A128KW`, 16-byte `k`, key ops, round trip via `toSymmetricKey()` |
| `josef-alg-mapping` | JoseExamples.kt | `ES256` identifier, Signum algorithm and back, JSON `"ES256"` round trip, `A128KW` key-wrap mapping |
| `josef-jws-raw-parse` | JoseExamples.kt | raw protected header/payload bytes; shape dispatch yields `JwsFlattened.Raw` |
| `josef-jws-typed` | JoseExamples.kt | typed header/claims; `raw` instance retained; compact shortcut equal |
| `josef-jws-convert` | JoseExamples.kt | compact -> flattened -> general -> compact keeps signature input and string |
| `josef-jws-custom-header` | JoseExamples.kt | `AppHeader` declaration, used by every signing example |
| `josef-jws-sign-minimal` | JoseExamples.kt | compact string re-parses equal; signature verifies |
| `josef-jwks-serialize` | JoseExamples.kt | JSON starts with `{"keys":[{`, deserialization equals original, no `k` member |
| `josef-jwe-parse` | JoseExamples.kt | RFC 7516 A.3 vector: `A128KW`, `A128CBC-HS256`, 32-byte ciphertext, `serialize()` reproduces input |
| `josef-jwt-claims` | JwtExample.kt | `AppClaims : JwtPayload` declaration (used by all examples) |
| `josef-jwt-issue` | JwtExample.kt (E4) | three-part token |
| `josef-jwt-verify` | JwtExample.kt (E4) | valid at `now`; claims/header decoded; tampered payload and wrong key throw `InvalidSignature`; invalid after `exp` |
| `josef-multisig-sign` | MultiSignerJwsExample.kt (E5) | general JWS with two signatures, `tenant` unprotected |
| `josef-multisig-verify` | MultiSignerJwsExample.kt (E5) | both signatures verify by `kid`; unprotected edit stays valid; protected edit and payload edit throw `InvalidSignature` |
| `josef-multisig-flattened` | MultiSignerJwsExample.kt (E5) | flattened has `signature`, general has `signatures`; `toGeneral()` equals `appendSignature()`; both verify |
| `josef-jwks-publish-helpers` | JwksRotationExample.kt (E6) | bare thumbprint `kid`; `select` returns key or rejects unknown `kid` |
| `josef-jwks-publish` | JwksRotationExample.kt (E6) | JWKS holds two EC public keys with thumbprint `kid`s; JSON contains no `k`/`d` |
| `josef-jwks-sign` | JwksRotationExample.kt (E6) | `kid` is the RFC 7638 thumbprint of the signing key |
| `josef-jwks-verify` | JwksRotationExample.kt (E6) | selected by `kid`, verifies; unknown/null `kid` rejected (`IllegalArgumentException`); wrong key throws `InvalidSignature` |
| `josef-jwks-rotate` | JwksRotationExample.kt (E6) | after rotation old-`kid` tokens are rejected, new ones verify (old verify before) |

## API facts
* `kid`: `JsonWebKey.jwkThumbprint` returns the RFC 9278 URI `urn:ietf:params:oauth:jwk-thumbprint:sha256:<digest>`; E6 derives the bare RFC 7638 value with `substringAfterLast(':')` (`JsonWebKey.kt:196-206`; test asserts `urn...:$kid`).
* `JsonWebKeySet` is a plain `keys` holder with no selector; example selects by `keyId` and rejects unknown (`JsonWebKeySet.kt:11-15`). Its `serialize()/deserialize()` are `@Deprecated`; examples use `joseCompliantSerializer`.
* `JwsSigner` selects the signer by JWS algorithm, so a multi-signer JWS needs distinct algorithms (E5 uses ES256 + ES384) (`JwsSigner.kt` `signerMap`).
* `JwsGeneral.Raw.appendSignature(JwsFlattened.Raw)` is public (`JwsGeneral.kt`).
* Verification: `JwsAlgorithm.Signature.X.verifierFor(publicKey)` plus `verifier.verify(jws.signatureInput, jws.signature)` (extension `at.asitplus.signum.indispensable.sign.verify`), throws `InvalidSignature` (a `Throwable`, not an `Exception`).
* Typed custom header: implement every `JwsHeader` member; unmodelled ones as `@Transient override val` (`JwsHeader.kt`).
* `JweEncrypted.deserialize` parses RFC 7516 A.3 compact JWE without any decryption (E12 stays dropped).

## Stale claims / Catalogue
See snapshots 002 and 004 (unchanged).

## Phase 3: page
Sections: overview bullets, Using it in your Projects (+ extensibility admonition), Semantic Types and Representations, Key Design Principles, JSON Web Keys (Thumbprints, Symmetric Keys), Algorithm Mapping, JWS Representations (Protected and Unprotected Headers, Serialization and Conversion Rules, Parsing/Typing/Converting), Serialization and Verification (Encoding and Decoding, Signing and Verification), Custom Headers and Typed Access, JWT Payloads, JSON Web Key Sets, JWE Scope, Migration.
Fences replaced: Gradle dependency fence (now inline coordinate `at.asitplus.signum:indispensable-josef:4.0.0`), the `text` signing-input fence (now inline code), three `kotlin` signing/header/serializer fences (now includes). Includes: all 12 `JoseExamples.kt` regions plus `josef-jwt-claims`.
Stale claims fixed: targets sentence (snapshot 002), `JwsHeaderMonolith`/`JwsHeaderBase` references, `JwsSigned` note (now Migration row), `JwsHeader.publicKey` (now `jsonWebKey`), `jws.signatureInput` (now `signatureInput`), `JwsSigner(mapOf(...))` (now `listOf`), `JwsCompact.parse` migration target.
Migration section: kept, accurate to CHANGELOG NEXT and current API (rows added for `JwsSigned`, `JsonWebToken`, monolithic header, `JwsHeader.Part`; map-era row and `parse` row corrected).
E4-E6 walkthrough anchors expected on `examples.md` (F-front): `#issue-and-verify-a-jwt`, `#multi-signer-jws`, `#jwks-and-key-rotation` (regions `josef-jwt-issue/-verify`, `josef-multisig-sign/-verify/-flattened`, `josef-jwks-publish-helpers/-publish/-sign/-verify/-rotate`). Assumed anchors also: `indispensable.md#semantic-types-and-representations`, `extensibility.md#current-limitations`. All are INFO-only in mkdocs until those pages land.

## Wording changes beyond polish
| Page | Before | After | Reason |
|---|---|---|---|
| josef | no overview bullets | four `&rarr;` overview bullets | required page structure |
| josef | Gradle fence + "all KMP targets except `watchosDeviceArm64`" | inline coordinate; target list from `indispensableTargets()` | D-2; stale claim, `SignumConventionsPlugin.kt:294-329` |
| josef | (none) | extensibility admonition, `<what>` = "signature schemes, digests, and other primitives"; limitation line | D-8/D-18; generic wording, brief allows |
| josef | (none) | new sections: Semantic Types and Representations, JSON Web Keys, Algorithm Mapping, JSON Web Key Sets, JWE Scope with prose/notes | plan section/snippet table |
| josef | `JwsSigned` deprecation note, Migration under Custom Headers | `JwsSigned` is a Migration row; Migration moved to page end | accuracy, Migration is its own section |
| josef | verification bullets `jws.signatureInput` / `JwsHeader.publicKey` | `signatureInput`, `signatureInputs`; `JwsHeader.jsonWebKey`; one sentence on `verifierFor`/`InvalidSignature` | facts |
| josef | "Check the header alg" | added sentence "Check the header's `alg` ... before verifying!" | accepted-algorithm pinning, matches E4 |
| josef | "-modeled" | "modelled" | Oxford spelling (polish) |

## Defects found
* RESOLVED in the library (merged): `SymmetricKey<*>.toJsonWebKey(keyId)` now sets `kty=oct`; example still uses the vararg overload, which is kept. Page does not mention the old bug.

## Defects found
* `SymmetricKey<*>.toJsonWebKey(keyId)` (no `includedOps`) does not set `kty`: the resulting JWK has `type == null` (`JsonWebKey.kt:~420`, overload `toJsonWebKey(keyId: String? = jwkId)` builds `JsonWebKey(algorithm, keyId, k)`). The vararg overload `toJsonWebKey(keyId, vararg includedOps)` sets `JwkType.SYM`. Reproducer: `SymmetricEncryptionAlgorithm.AES_128.WRAP.RFC3394.randomKey().toJsonWebKey(keyId = "x").type` is `null`. The example uses the vararg overload with `"wrapKey", "unwrapKey"`.

## Requests
* Orchestrator, `base_path`: `../indispensable-josef/src/commonTest/kotlin` is now present (done).

## Open questions
* Extensibility admonition `<what>` for the JOSE page: used the generic "signature schemes, digests, and other primitives"; adjust if you prefer different wording.

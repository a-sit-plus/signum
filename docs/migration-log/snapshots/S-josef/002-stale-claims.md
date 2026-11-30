# S-josef Phase 1 — stale claims

Page lines refer to `docs/docs/indispensable-josef.md` at Phase 1 inspection.

| Page line(s) / claim | Verdict | Evidence |
|---|---|---|
| 18: all KMP targets except watchOS device | Wrong | `indispensable-josef/build.gradle.kts:8-18` delegates to `indispensableTargets`; `buildlogic/src/main/kotlin/at/asitplus/gradle/SignumConventionsPlugin.kt:294-329` conditionally declares Apple targets, Android native targets, JS/Wasm, Linux and MinGW. Actual target set depends on host/SDK flags. |
| 22-24: fenced Gradle dependency with `$version` | Outdated (migration rule) | DOCS_MIGRATION_PLAN.md D-2/D-11: no verbatim code fences, Indispensable coordinate is `4.0.0`. |
| 37-38, 140-142, 148, 152: `JwsHeaderMonolith`, deprecated monolithic implementation, `JwsSigned` deprecated | Removed API | `CHANGELOG.md:15-22`; current `JwsHeader` interface at commonMain `JwsHeader.kt:13-42`; current wire/view split in `JwsCompact.kt:37-60`. |
| 43-44: generic typed parameters and `JwsHeaderBase` | Wrong | `JwsTyped.kt:14-18` and `JwsHeader.kt:13-42`; typed bounds are `JwsHeader`; current wrapper `JwsHeaderWrapped.kt:15-23`. |
| 46-50: typed view / serializers | Mixed | `JwsTyped.kt:14-18`, `JwsCompact.kt:37-46`, `JwsTypedSerializerTemplate.kt:6-...`: retained raw view and factory model are broadly current; confirm exact current serializer signatures during page rewrite. |
| 73-74: placement metadata / original fragments | Correct | `JwsHeaderWrapped.kt:34-114`, `JwsCompact.kt:37-46`, `JwsFlattened.kt:34-43`. |
| 103-104: raw compact parser | Outdated | Current `JwsCompact.Raw` compact-string constructor/factory `JwsCompact.kt:96-118`; no `parse` API. |
| 114: `JwsSigner(mapOf(...))` | Outdated | Constructor accepts `List<Signer>` at `JwsSigner.kt:23-24`; same obsolete map phrasing appears in migration row 190. |
| 120-123: key ID / embedded JWK validation | Correct with qualification | `JwsSigner.kt:128-150`; key-ID equality is enforced when signer public key has `jwkId`; embedded JWK checked against signer public key. |
| 133-142: verifier input properties and `JwsHeaderMonolith`/`JwsHeader.publicKey` | Wrong | Current interface has `jsonWebKey` (`JwsHeader.kt:18-42`); typed models expose `signatureInput` (`JwsTyped.kt:14-18`); verify stored input/signature. No `JwsHeader.publicKey`. |
| 186: `JwsCompact.Raw.parse<H,P>()` migration target | Wrong | `JwsCompact.kt:96-156`: raw constructor parses wire; `.typed<H,P>()` returns a concrete typed view. |
| 179-193: migration list omissions and obsolete map-era row | Outdated | `CHANGELOG.md:15-22` documents removed `JsonWebToken` and related JWT/attestation models, `JwsSigned`, monolithic header, signing/conversion changes. `JwtPayload.kt:22-106` remains the standard claims interface. `JwsSigner.kt:23-24` is list based. |
| 195-199: `JwtPayload` standard claims and serializer caveat | Correct | `JwtPayload.kt:22-106`; `commonTest/NumericDateTest.kt`. |

No other factual statement in the inspected page was identified as stale; section wording and line details should be rechecked against the current page before Phase 3.

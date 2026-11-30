# F-front brief: index.md, examples.md, features.md, README.md, Warden Supreme sweep

> Self-contained: read this file completely, then only the files it names. If this brief and `DOCS_MIGRATION_PLAN.md`
> disagree, the plan wins. Stop and ask the orchestrator via the *Requests* section of your log.

## 0. Context

Signum is a Kotlin Multiplatform crypto/PKI library (`indispensable*` data modules, `supreme` crypto provider). Its
MkDocs manual (`docs/docs/*.md`) is badly out of date, and this migration rewrites it against the current source.
**D-2: the manual contains no verbatim code.** Every code fence is a `--8<--` include of a named region in test
sources (package `at.asitplus.signum.examples.<module>`), which compiles and runs, with assertions outside the region.
You work in your own git worktree on branch `docs/overhaul-F-front`, created by the orchestrator from the current
`docs/overhaul` HEAD. The library base is `fix/providerizedEnum-review` @ `8ab652651`.

## 1. Goal and definition of done

F-front starts in **Phase 4**, after G3 (all module pages and their regions exist). Before that, you may do read-only
preparation (step 1–3 below), which is logged but not committed as page changes.

* **Phase 4:** `docs/docs/index.md`, `docs/docs/examples.md`, `docs/docs/features.md` and `README.md` are rewritten
  per §3. The Warden → Warden Supreme sweep (D-13) is done across **all** pages and the README. The checker passes
  **strict** for the whole repo, and `./gradlew mkDocsBuild` passes. *Done means:* the G4 commands in §5 are green,
  and every cell in `features.md` has evidence in your log.

## 2. Files

Your row of plan §4.1 (**verbatim**):

| Agent    | Pages owned | Code owned | May request (via log) |
|----------|-------------|------------|-----------------------|
| F-front  | `index.md`, `examples.md`, `features.md`, `README.md` | none; uses regions from the others | new regions (filed as requests) |

"New regions (filed as requests)" means: if a page needs a region that doesn't exist, file a Request naming the
owner from plan §4.1. You never write example code.

For the Warden Supreme sweep in pages you don't own: list each occurrence (page:line, replacement) under *Requests*
for the page owner, or for the orchestrator after Phase 3. Don't edit those pages yourself.

Never touch, under any circumstances:
* any `*Main` source set (`src/commonMain`, `src/jvmMain`, `src/iosMain`, `src/androidMain`, …). Library defects go to your log's *Defects found*, never into code;
* shared files owned by the orchestrator: `docs/mkdocs.yml`, `docs/tools/**`, `docs/migration-log/README.md`, every `build.gradle.kts`, `settings.gradle.kts`, `buildlogic/**`, `.github/workflows/**`, `CHANGELOG.md`. Ask for changes under *Requests* in your log;
* other agents' files (their rows in plan §4.1), the plan, the orchestrator brief, and other agents' logs/snapshots;
* the user's untracked files: `.codex/`, `repo/`, `review/`, `buildlogic/gradle.properties`, `demoapp/main.json`, `demoapp/composeApp/src/jvmMain/kotlin/at/asitplus/cryptotest/App.jvm.kt`, `docs/.cache/`, `docs/provider-opening/`, `docs/OVERHAUL_PLAN.md`, `mergeplan.md`, `COSEF_IMPLEMENTATION_PLAN.md`, `EXTERNAL_CURVE_TEST_PLAN.md`, `PROVIDER_ENTRIES_PLAN.md`. Never read the plan files among them for guidance;
* never push, publish, tag, change project versions, or merge branches yourself.

## 3. Settled inputs you implement

These lists are **settled with the user**. Implement exactly them. **Never add, drop or redesign entries.**

### 3.1 Phase 4 scope (plan §5.4, **verbatim**)

#### 5.4 Phase 4: front pages (F-front)

* `index.md`: update the overview, rationale and *Using it in your Projects* sections. The demo reel becomes
  includes of existing regions (signer creation, verification, symmetric encryption, a pkix chain teaser, a
  JOSE/COSE teaser). The ASN.1 demo sections are replaced by a short awesn1 pointer. Add a summary of the
  semantic-types concept.
* `examples.md`: the approved real-world examples, each with an intro, includes, annotations, a "what was
  asserted" sentence and links back to the general docs. The cursory-scheme section is required.
* `features.md`: written to the settled layout in §5.4.1.
* `README.md`: rewrite per D-12. The `readme-slice` region is written by S-sup in Phase 2
  (`supreme/src/commonTest/…/examples/supreme/ReadmeExample.kt`, also used as the first snippet of `index.md`).
  Wording for the pitch and *Why Signum* bullets comes from the current `index.md`, shortened, not rewritten.
* Warden sweep (D-13) across all pages and the README.


### 3.2 `features.md` layout (plan §5.4.1, **verbatim**, including the spike findings that inform table 6)

##### 5.4.1 `features.md`: settled layout (user, 2026-11-30)

Every cell is backed by source or tests (log evidence). Six tables, in this order:
1. **Targets** (new): module × {JVM, Android, iOS, other Apple, JS/Wasm, Linux/Windows/Android Native}. The data
   modules (`indispensable`, `-pkix`, `-josef`, `-cosef`) use `indispensableTargets()`. `supreme` declares only
   `jvm()`, the iOS targets and Android. Verify exact exclusions (e.g. `watchosDeviceArm64`).
2. **Operations (Supreme)**, JVM | Android | iOS: signing and verification, digest, MAC, KDF, symmetric,
   asymmetric encryption, key agreement, HPKE, hardware-backed storage, auth/biometric-gated keys, attestation,
   private-key export, key persistence. Keep the JVM-attestation, iOS-attestation and Android key-agreement
   footnotes after re-verifying them. Rewrite or remove the "hardware-backed … is WIP" paragraph according to the code.
3. **Extensibility** (separate table): mirrors §2.1 (yes / no / interfaces only) and links to
   `extensibility.md#what-can-be-extended`.
4. **Supported algorithms**: rebuilt from `entries`/source with per-row platform differences. No blanket "all
   platforms equal" unless proven. HPKE: DHKEM P-256/384/521 with HKDF-SHA256/384/512, X25519/X448 unsupported
   (`HPKE.kt:228-229`), AEADs and modes verified.
5. **Data structures and formats**: replaces "High-Level ASN.1 Abstractions". Per module (indispensable: keys,
   signatures, algorithm IDs, certificates, CSRs; pkix: 10 typed extensions, 9 GeneralName variants, typed DN
   attributes, CSR attributes, trust anchors/stores, validator interfaces without a built-in validator; josef: JWS
   compact/flattened/general, JWK/JWKS, JWT claims, JWE model and parsing only; cosef: COSE_Sign1, COSE_Mac0,
   COSE_Key, CWT-claims/x5chain/x5t/x5u headers). The ASN.1 primitive rows become a pointer to awesn1. Includes the
   semantic type ↔ representation matrix (§5.3.1). Old self-critical remarks only where still true, replaced by
   verified limits.
6. **"Signum vs. cryptography-kotlin"**: the **heading stays exactly this** (user). Framing changes from competitor
   to complementary: Signum's data model and APIs everywhere, cryptography-kotlin as a provider where Supreme doesn't
   run. **Must cross-reference E14.** cryptography-kotlin's column is re-checked against its current
   official docs, with an "as of <date>" line.

**Spike result (2026-11-30, branch `spike/ck-provider` @ `c23456a3d`, not merged):** an unpublished JS module with a
cryptography-kotlin 0.6.0 provider (74 code lines initially, 80 after the follow-up below) implementing
`SignatureVerifierProvider` and `InMemoryKeysProvider` on top of WebCrypto. `jsNodeTest` (Node 25.9.0) passes:
`Signer.Ephemeral()` → sign → `makeVerifier().verify` (tampered data rejected), `exportPrivateKey()` to a Signum
`PrivateKey`, and `Certificate.fromAsn1(pem).verifier().verify(tbs, signature)`. A deliberately wrong-data probe
failed with the provider's exception, which proves real execution. Findings that matter for docs and API:
* ~~No key-configuration DSL without Supreme~~: **not a limitation** (follow-up commit `4186fa632`). A provider
  supplies its own block on the public hook: a `CkEcdsaConfiguration : EphemeralSignerConfiguration.AlgorithmSpecific`
  plus `val EphemeralSignerConfiguration.ec get() = _algSpecific.defaultOption("CK_ECDSA", ::CkEcdsaConfiguration)`,
  read via `DSL.options(config.ec)`. `defaultOption` applies the defaults when nothing is configured and yields
  `null` when another provider's option was chosen, so the provider declines correctly. Verified on `jsNodeTest`:
  `Signer.Ephemeral { ec { curve = SECP_384_R_1 } }` gives P-384 with SHA-384. (Provider now 80 code lines.) Docs
  point: `extensibility.md` documents this hook (the `ext-dsl` snippet). Design note, not a blocker: two providers
  each defining their own `ec` block don't share configuration vocabulary.
* ~~Non-suspending `verifierFor`/`createSignerForKey` vs. async WebCrypto~~: **not a gap; deliberate design**
  (verified, `16d823962`). Factories are synchronous (validation and wiring only). Every operation that can be async
  (`sign`, `verify`, `exportPrivateKey`) is `suspend`, so providers do async work such as key import there. Docs
  point for `extensibility.md`: state this rule for provider authors.
* ~~`InvalidSignature` lives in Supreme~~: **fixed in the library** (user decision). Moved to
  `at.asitplus.signum.indispensable.sign.InvalidSignature` (on `fix/providerizedEnum-review` as `70c32af0e`, which is
  the base of `docs/overhaul`, and on `fix/providerizedEnum` as `fb5051ce6`; the spike merged the earlier, otherwise
  identical `87a0a4917`), with a deprecated typealias in Supreme and a CHANGELOG entry. Verified:
  JVM test compiles of indispensable/supreme/josef/cosef/pkix/extensibility-test, iOS compiles of
  supreme/extensibility-test, and the JOSE verifier test plus Supreme's RSA/ECDSA verifier suites (0 failures).
* Note: the typed `EcdsaAlgorithm.signerFor` casts to `ECDSASigner`, which also requires ECDH. The spike signer
  doesn't implement ECDH, so it uses `SignatureAlgorithm.signerFor`. E14 either implements ECDH via
  cryptography-kotlin or uses the generic factory and says why. Since the review commit `b614594f6`, a ck signer
  implementing `UsableECDHPrivateValue` would also make Signum's own ECDH entry points (`EcdsaPrivateKey.keyAgreement`,
  `KeyAgreementPrivateValue.keyAgreement`) run on cryptography-kotlin. That's a strong optional E14 extension.
* WebCrypto cannot sign pre-hashed (raw) ECDSA input.

**Table 6 heading** must be exactly `Signum vs. cryptography-kotlin`. Framing: complementary. Signum's data model and
APIs run everywhere, and cryptography-kotlin serves as a provider where Supreme doesn't run. **Cross-reference E14.**
Re-check cryptography-kotlin's column against its **current official documentation**
(<https://whyoleg.github.io/cryptography-kotlin/>) and add an "as of <date>" line. Record what you checked, with
URLs and the date, under *API facts*. Keep the existing fair wording where it is still true.

### 3.3 Extensibility matrix (plan §2.1, **verbatim**; the source for table 3 and for every extensibility claim)

| Area | Extensible by a custom provider? | Hooks (interfaces) | Dispatch evidence |
|------|----------------------------------|--------------------|-------------------|
| Digests | **yes**: identifiers, ASN.1 mapping, operation | `Asn1DigestAlgorithmProvider`, `DigestOperationProvider` | `indispensable/.../digest/Digest.kt`, `Encodable.kt` |
| MACs | **yes**: identifiers, ASN.1 mapping, operation | `Asn1MACAlgorithmProvider`, `MessageAuthenticationCodeOperationProvider` | `indispensable/.../mac/MessageAuthenticationCode.kt` |
| KDFs | **yes**: operation | `KDFOperationProvider` (Supreme registers `SupremeKDFProvider`) | `indispensable/.../kdf/KDF.kt:29` |
| Signature algorithms and formats | **yes** | `Asn1SignatureAlgorithmProvider` (also feeds `SignatureAlgorithm.entries`), `SignatureFormatProvider`, `SignatureVerifierProvider` | `sign/SignatureAlgorithm.kt:39`, `Signature.kt`, `sign/SignatureVerifier.kt` |
| Keys (formats, derivation, in-memory signers) | **yes** | `Asn1PublicKeyFormatProvider`, `Asn1PrivateKeyFormatProvider`, `EcdsaPublicKeyDerivationProvider`, `InMemoryKeysProvider` | `PublicKey.kt`, `sign/PrivateKeyFormats.kt`, `sign/Signer.kt`, `Encodable.kt` |
| Elliptic curves | **yes** (`ECCurve.entries` from providers) | `ECCurveProvider` | `ECCurve.kt:45` |
| Platform key stores | **yes** | `AndroidKeyStoreOperationsProvider`, `IosKeychainOperationsProvider`, `JavaKeyStoreOperationsProvider` | `supreme/.../os/*Provider.kt` |
| Platform type mappings | **yes** | `JcaMappingProvider` (JVM/Android), `IosMappingProvider` (iOS) | `JcaExtensions.kt`, `IosNativeExtensions.kt` |
| PKIX types | **yes** | `CertificateExtensionProvider`, `AttributeTypeAndValueProvider`, `AttributeTypeAndValueAsn1Provider`, `GeneralNameFormatProvider`, `OtherNameAsn1Provider`, `PolicyQualifierAsn1Provider`, `CsrAttributeAsn1Provider` | `pki/RelativeDistinguishedName.kt`, `pki/GeneralName.kt`, `pki/OtherNameAsn1.kt`, `Encodable.kt` |
| Certificate validation | **interfaces only**: the user implements them, no built-in implementation on this branch | `CertificateValidator`, `CertificateChainValidator`, `ChainConstructor`, `TrustStore` | `indispensable-pkix/.../pki/validate/`, `pki/TrustStore.kt` |
| Symmetric encryption | **no**: external `SymmetricEncryptionAlgorithm`/`SymmetricKey` types are possible, but must bring their own operations; Supreme's `encrypt`/`decrypt` throw `UnsupportedCryptoException` | — | `supreme/.../symmetric/Encryptor.kt:114` |
| Asymmetric encryption | **no**: same pattern | — | `supreme/.../asymmetric/Encryptor.kt:65`, `Decryptor.kt:74` |
| Key agreement: ECDH | **yes** (since review commit `b614594f6`): an `InMemoryKeysProvider` whose signer implements `UsableECDHPrivateValue` is selected both for ephemeral ECDH (`KeyAgreementPrivateValue.ECDH.Ephemeral`, configured through Supreme's `ec { }` option) and for agreement with an `EcdsaPrivateKey` (`createSignerForKey`) | `InMemoryKeysProvider` + `UsableECDHPrivateValue` | `supreme/.../agree/KeyAgreementExtensions.kt` (`Ephemeral`), `indispensable/.../agree/KeyAgreementPrivateValue.kt:37-42` |
| Key agreement: other schemes | **no**: `KeyAgreementPrivateValue.keyAgreement` throws `UnsupportedCryptoException` for anything that isn't ECDH | — | `indispensable/.../agree/KeyAgreementPrivateValue.kt:47` |
| HPKE | **no**: fixed suites; X25519/X448 KEMs throw `UnsupportedCryptoException` | — | `supreme/.../asymmetric/HPKE.kt:228-229` |
| JOSE (`indispensable-josef`) | **no**: `JwsAlgorithm`/`JweAlgorithm` are sealed, `entries` are static closed sets, external curves are rejected by JWK mapping | — | `JwsAlgorithm.kt` ("static (closed) set"), `ExternalCurveInitializationTest.kt` |
| COSE (`indispensable-cosef`) | **no**: `CoseAlgorithm` is a sealed interface, external curves are rejected by COSE mapping | — | `CoseAlgorithm.kt`, `ExternalCurveInitializationTest.kt` |

Agents re-verify any row they write about (rows can drift if the branch moves) and record evidence in their log.

### 3.4 `examples.md`: the full catalogue (plan §5.1, **verbatim**)

**Example catalogue for `examples.md` (settled with the user on 2026-11-30, D-17).** Phase 1 only checks it:
every API and behaviour named here must be confirmed in the sources and tests (`path:line`) before Phase 2, or
the item is flagged to the orchestrator. Nothing is added beyond this list without the user's approval.

| # | Example | Content | Owner | Status |
|---|---------|---------|-------|--------|
| E1 | **Mini PKI: certificate chain creation** | Self-signed root CA → intermediate (BasicConstraints CA + pathLen) → leaf (SAN, KeyUsage/ExtendedKeyUsage, AKI/SKI), issued with Supreme signers via `Signer.sign(TbsCertificate)` and the typed extension constructors; PEM export. **Creation only. No chain validation** (D-17). | S-pkix | settled |
| E2 | **CSR → certificate (no attestation)** | Client creates and signs a CSR with an extension request. Backend verifies the CSR signature and issues a certificate copying the requested SAN. | S-pkix | settled |
| E3 | **Working with someone else's PKI** | Parse a foreign PEM chain (existing test fixtures), read typed extensions and names. Unknown/malformed extensions stay readable as unknowns, and re-encoding is byte-exact. The showcase for semantic classes vs. representations (D-9). | S-pkix | settled |
| E4 | **Issue and verify a JWT** | ES256 compact JWS, typed payload and custom header via `JwsSigner`, then verification. | S-josef | settled |
| E5 | **Multi-signer JWS** | Flattened/general JSON with two signers. Unprotected-header changes keep it valid, while payload or protected-header tampering fails (cf. `JwsVerifierTest`). | S-josef | settled |
| E6 | **JWKS and key rotation** | Publish a JWKS from Signum keys, use the RFC 7638 thumbprint as `kid`, select by `kid` and verify, reject an unknown `kid`. Phase 1 must confirm the `JsonWebKeySet` API. | S-josef | settled |
| E7 | **COSE_Sign1 as a CWT** | CBOR payload, CWT claims and `x5chain` in the protected header; sign, serialize, verify. Shows that received protected-header bytes are retained for verification. | S-cosef | settled |
| E8 | **COSE_Mac0** | Same flow with an HMAC key. | S-cosef | settled |
| E9 | **Password-protected data at rest (NIST)** | Settled (Q-7): key from the password with PBKDF2-HMAC-SHA256 per [NIST SP 800-132](https://csrc.nist.gov/pubs/sp/800/132/final) (random salt per message, so every message gets a fresh key), AES-256-GCM per [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final), with salt and iteration count bound as associated data so parameter tampering fails. Minimal container (version, iterations, salt, sealed box). The prose cites SP 800-132's sections on salt length and iteration count, says that its 2010 minimum iteration count is outdated (NIST decided in 2023 to revise SP 800-132), and names a current recommendation (e.g. OWASP's PBKDF2-HMAC-SHA256 figure). The implementing agent quotes every number from the source documents with section references and never from memory. Round trip, wrong password, tampered parameters and tampered ciphertext must fail. The age scrypt recipient was considered and not chosen. Fernet is **rejected**: it has only a GitHub-hosted community spec and no IETF/NIST standing. | S-sup | settled |
| E10 | **Signature format interop** | One ECDSA signature as raw r‖s (JOSE/COSE) and as DER (X.509/JCA), converting between them. | S-core | settled |
| E11 | **Bring your own signature scheme** | The cursory scheme from `extensibility-test`, annotated step by step: registration, key/signature formats, signer, verifier, use in X.509/ASN.1. **No JOSE/COSE** (closed algorithm sets, D-18), and the example says so in one sentence linking to the limitations. Regions are shared with `extensibility.md`. | S-ext | settled, required |
| E12 | ~~JWE~~ | **No JWE example** (Q-8 resolved). Josef models and parses JWEs (incl. `epk`/`apu`/`apv` and `HPKE-*` identifiers) but ships no JWE encryption flow. ECDH-ES needs the RFC 7518 Concat KDF, which lives in VC-K, not Signum. `indispensable-josef.md` describes exactly this scope. | S-josef | settled: dropped |
| E13 | **Custom representation** (optional, feasibility-gated) | A **reduced** custom representation of one `indispensable`/`indispensable-pkix` semantic class, inspired by the test-only `J509` JSON format (`indispensable-pkix/src/commonTest/kotlin/J509.kt`, 229 LoC, too exhaustive to show). Uses `SignumEncodingHelpers.decodeFrom`/`encodeTo`, shows source retention (S6–S9) in the new format and equality across formats (S10). **Hard limits:** under 100 LoC including the model; public API only, so **no `@SignumInternals` opt-in** (J509 needs one for its unknown carriers, so leave those out); runs on all three targets. If either limit can't be met, S-ext flags `not feasible` at G1 and E13 is dropped without replacement. Lives in `extensibility-test` (`examples/ext`) and is cross-referenced from `extensibility.md#representations-and-encoding` and §5.3.1 S16. | S-ext | optional |
| E14 | **Signum on the web with cryptography-kotlin** (separate example block, user 2026-11-30) | A cryptography-kotlin provider (about 90 code lines) implementing `SignatureVerifierProvider` and `InMemoryKeysProvider` on top of cryptography-kotlin's WebCrypto backend. Shown, annotated: registration; the provider's own `ec { }` block via `EphemeralSignerConfiguration._algSpecific.defaultOption(...)`; ephemeral sign and verify; tampering rejected with Indispensable's `InvalidSignature`; signer for an existing key (sync factory, async import on first `sign`); private-key export; X.509 certificate signature verification on the web. Prose stresses that **no Signum source changes were needed**: the public provider API was enough. Source: spike branch `spike/ck-provider` (`16d823962`), to be turned into examples (package `at.asitplus.signum.examples.ck`, test sources) in a new unpublished module with a JS target. Wasm optional if it works unchanged. Cross-referenced from `extensibility.md` and from "Signum vs. cryptography-kotlin" in `features.md`. Its module declares `docsExampleTargets(DocsTarget.JS_NODE)` (§3.3; infra in place and proven). | S-ext | settled |


Rejected examples, which must not appear (plan §5.1, **verbatim**):

Rejected, and **must not reappear** as examples:
* hand-rolled ECDH + HKDF + AEAD, or ECIES-style public-key encryption (tempts people into rolling their own
  crypto). HPKE is documented as an API in `supreme.md` instead;
* envelope encryption / key wrapping workflows (tempts people into reimplementing CMS);
* certificate chain validation (D-17);
* end-to-end attestation (Warden Supreme);
* custom-tagged ASN.1 (awesn1);
* RFC 9380 hash-to-curve (a short paragraph in `supreme.md` instead).

The building blocks behind rejected items (key agreement, KDFs, AEAD, key wrap, HPKE, JKS persistence, platform
key lifecycles, JCA/SecKey conversions) stay in the **general documentation** of their module, each with a short
note that higher-level protocols should come from vetted constructions, not ad-hoc assembly.

Structure of `examples.md`: one section per settled example (E1–E11, E13 only if implemented, E14 as its own
**separate block**). E12 is dropped, so there's no JWE section. Each section has an intro, the includes, annotation
lists, a "what was asserted" sentence and links back to the general docs. The cursory-scheme section (E11) is
**required**, under the heading "Bring your own signature scheme" (anchor `#bring-your-own-signature-scheme`, linked
from every module page's admonition). The old "Issuing Binding Certificates" attestation example is **deleted**
(D-7). Link to Warden Supreme instead.

### 3.5 `index.md` semantic summary (plan §5.3.1, **verbatim**)

* `index.md` summary (2–3 sentences, F-front): what a value *means* is separate from how it's *encoded*. Decoded
  values round-trip byte-exact, and new encodings can be added without touching the semantic classes. Link here.

The `index.md` demo reel uses `readme-slice` first, then existing module regions (signer creation, verification,
symmetric encryption, a pkix chain teaser, a JOSE/COSE teaser). The ASN.1 demo sections become a short pointer to
awesn1 (<https://a-sit-plus.github.io/awesn1/>).

### 3.6 README (D-12, **verbatim**) and the readme-slice source

| ID   | Decision |
|------|----------|
| D-12 | **README.md is very minimal**, modelled on `../awesn1/README.md`: logo/badges, a one-paragraph pitch, *Why Signum* (3–5 bullets), a module table (one line per module), *Get started* (coordinates), **one tiny vertical slice**, *What Next* (links into the GitHub Pages manual: overview, each module, examples, extensibility, feature matrix, API docs) and *Contributing*/licence footer. The slice is about 10–15 lines: generate a key and signer, sign, then verify (common code, no platform specifics). GitHub can't resolve includes, so the README fence is **generated**: the `syncReadmeSnippets` task copies region `readme-slice` from the examples sources into the README between `<!-- readme-slice:start -->`/`<!-- readme-slice:end -->` markers. `checkDocsSnippets` fails if the README fence and the region differ. Everything else (rationale, demo reel, ASN.1 material, platform notes) moves to, or already lives in, the manual. |

**Elsewhere**
* `indispensable-asn1.md` (A-asn1): `asn1-seam-tlv` (Signum object → `.asn1.toTlv()` → DER and back),
  `asn1-seam-builder` (awesn1 builder embedding a Signum public key), `asn1-seam-kxs` (`@Serializable` model with a
  Signum type, encoded through `Signum.Der`).
* `index.md` (F-front): no new snippets; reuses `readme-slice` and module regions.
* `README.md`: `readme-slice` (ephemeral signer, sign and verify; common, so it runs on all three targets), written by
  S-sup.

Model the README on `../awesn1/README.md` (read-only). Pitch and *Why Signum* wording come from the current
`index.md`, shortened, not rewritten. Insert the markers `<!-- readme-slice:start -->` / `<!-- readme-slice:end -->`
and generate the fence with `./gradlew syncReadmeSnippets`. **Never hand-edit the fence.**

## 4. Rules

Locked decisions that apply to you (plan §1, **verbatim**):

| ID   | Decision |
|------|----------|
| D-1  | The **source code on this branch is the only source of truth**. Main sources are authoritative for API. Test sources are authoritative for behaviour. Existing docs are authoritative only for *wording and tone*. |
| D-2  | **No verbatim code in the manual.** The only exceptions are inline identifiers in prose (`` `CryptoPublicKey` ``, `` `Signer.sign()` ``) and Maven coordinates written as inline code in prose or tables. Every fenced block contains only `--8<--` includes. This also covers Gradle, Swift, plist and manifest snippets: drop them, write the content as prose or a table, or include them from a real file that CI builds (e.g. the showcase app's `Info.plist`/`AndroidManifest.xml`). The only fence outside the manual is the README's generated `readme-slice` (D-12). |
| D-3  | Assertions live **outside** the included regions, in the same test, right after the region's end marker. |
| D-4  | Examples live in the **test sources of the owning module**. Each module has its own package, `at.asitplus.signum.examples.<module>`. Common code goes in `commonTest`. JCA-specific code goes in `jvmTest`, iOS-specific code in `iosTest`, and Android-specific code in `androidDeviceTest`. Cross-module examples go in the module that already has every needed test dependency (e.g. pkix and josef tests already depend on `:supreme`). Adding a *test-only* project dependency is allowed when it's needed and must be logged. Example agents never edit `*Main` sources. |
| D-5  | The docs build **runs** all examples on three targets: **JVM**, **iOS simulator** and **Android device**. The Android device target is the Gradle managed device `pixelAVD` (Pixel 9 Pro, API 35, `aosp-atd`, defined in `buildlogic/…/SignumConventionsPlugin.kt`) via `pixelAVDAndroidDeviceTest`. `commonTest` is part of the device-test source-set tree, so common examples run on Android as well. **An example is done only once it's green on all three.** The docs build does **not** run the full test suites. Locally, `./gradlew mkDocsBuild` on a Mac runs everything. For CI, see §3.5. |
| D-9  | **Semantic data classes vs. representations** is explained once, precisely, in `indispensable.md`. `index.md` summarises it, and every module page lists its own semantic types and their representations. All of these cross-reference `extensibility.md#representations-and-encoding`. |
| D-10 | **Wording:** keep the existing wording. Allowed light polish: shorter overly long sentences, consistent British English in **Oxford spelling** (`-ize`/`-ization` kept, but `behaviour`, `colour`, `licence` (noun), `centre`; decided 2026-11-30, Q-6) **in prose only**. Identifiers, library names and API terms (`kotlinx.serialization`, `Serializer`, `initialize()`) are never respelled. Anything beyond that goes in the agent's *Wording changes beyond polish* log section for the user to review (§7). The tongue-in-cheek tone is kept but only sprinkled: no more than about one wink per page section, never in reference tables. |
| D-11 | Release naming: coordinates in the manual use **Indispensable 4.0.0 / Supreme 1.0.0**. The CHANGELOG heading stays `## NEXT`. Don't change project versions in Gradle. |
| D-12 | **README.md is very minimal**, modelled on `../awesn1/README.md`: logo/badges, a one-paragraph pitch, *Why Signum* (3–5 bullets), a module table (one line per module), *Get started* (coordinates), **one tiny vertical slice**, *What Next* (links into the GitHub Pages manual: overview, each module, examples, extensibility, feature matrix, API docs) and *Contributing*/licence footer. The slice is about 10–15 lines: generate a key and signer, sign, then verify (common code, no platform specifics). GitHub can't resolve includes, so the README fence is **generated**: the `syncReadmeSnippets` task copies region `readme-slice` from the examples sources into the README between `<!-- readme-slice:start -->`/`<!-- readme-slice:end -->` markers. `checkDocsSnippets` fails if the README fence and the region differ. Everything else (rationale, demo reel, ASN.1 material, platform notes) moves to, or already lives in, the manual. |
| D-13 | **Warden → Warden Supreme** everywhere (<https://a-sit-plus.github.io/warden-supreme/>). Old WARDEN repo links go. |
| D-16 | Nothing is pushed or published. Subagents commit only on their own worktree branches. The orchestrator merges into `docs/overhaul`, which is based on `fix/providerizedEnum-review` (`8ab652651` at handover). Existing untracked files in the main checkout are never touched. |
| D-17 | **Examples show creation, not validation, and no hand-assembled protocols** (user, 2026-11-30). Certificate chains are only *created* in examples. `indispensable-pkix.md` describes the `CertificateValidator`/`CertificateChainValidator` interfaces as extension points, illustrated by one tiny, runnable custom `CertificateValidator` in the general docs (user, 2026-11-30). That is an interface demo, not a chain-validation example. No example may compose primitives into a protocol a user could copy instead of a vetted construction: no ECDH+KDF+AEAD, no envelope encryption or key wrapping (CMS), no hand-written KDF chains for JOSE. The settled catalogue is in §5.1. |
| D-18 | **Document exactly what a custom provider can and cannot extend in this release** (user, 2026-11-30). The verified matrix in §2.1 is the factual base, and docs must not claim more or less than it. Full providerization of the "not extensible" rows is planned, but **not** part of the release these docs target. Docs say so plainly, without promising a version. Where it appears: the matrix as a table in `extensibility.md` (a *What can be extended* section, plus *Current limitations* for the "no" rows; the existing *Encryption and key agreement* section must be reworded, not just annotated); one limitation line in the extensibility admonition of affected module pages (§5.3); an extensibility row/column in `features.md`; E11 stays within X.509/ASN.1. |

**Per-module docs targets (plan §3.3, as implemented):** each examples module runs its examples on a set of
`DocsTarget`s: `JVM`, `IOS_SIMULATOR`, `ANDROID_DEVICE` (pixelAVD), `JS_NODE`. The default is the first three (D-5).
A module declares another set in its `build.gradle.kts` with `signumConventions { docsExampleTargets(DocsTarget.JS_NODE, …) }`
(an orchestrator-owned file: ask for it). Aliases: `docsExamplesJvmTest`, `docsExamplesIosSimulatorArm64Test`,
`docsExamplesPixelAVDAndroidDeviceTest`, `docsExamplesJsNodeTest`. An example is done only when it's green on
**every** target its module declares. Compile-only never counts.

Region and file rules (plan §3.1–3.2, **verbatim**):

#### 3.1 Layout and naming

* Package: `at.asitplus.signum.examples.<module>`, where `<module>` is one of `core`, `pkix`, `josef`, `cosef`,
  `supreme` or `ext`. Platform files use the same package in their platform source set.
* File names: `<Topic>Examples.kt` for general-documentation snippets (e.g. `SignerExamples.kt`,
  `JcaConversionExamples.kt`). `<UseCase>Example.kt` for the real-world examples on `examples.md` (e.g.
  `CertificateChainExample.kt`). File names are unique across the whole repo.
* Suites: one top-level TestBalloon suite per file, named `<FileName>` (e.g. `val CertificateChainExample by
  testSuite { … }`). The suite name prefix is used for filtering (§3.3).
* Region IDs: `<module>-<topic>-<detail>` in kebab case, globally unique (e.g. `pkix-chain-issue-intermediate`,
  `supreme-signer-ios-biometric`, `ext-cursory-register`).
* Markers: `// --8<-- [start:id]` / `// --8<-- [end:id]`. Regions may nest only when both are referenced.

#### 3.2 Region contents

* Regions contain only code a user would actually write. They never contain test scaffolding, assertions,
  `println`, `!!` used as a shortcut, `TODO`, `@Suppress`, or placeholder ellipses.
* **Annotations** use Material code annotations. The marker is a `/* (n)! */` comment inside the region, and the
  numbered list goes directly after the fence on the page. Annotation text lives on the page, not in the code.
  The marker count in a region must equal the list length (the checker enforces this).
* Required opt-ins (`@OptIn(ExperimentalPkiApi::class)` etc.) are visible in the region or stated in the prose.
* Deterministic: fixed clocks/instants, fixed test vectors, temporary keystores, and platform keys deleted in a
  `finally` or teardown. No network. No dependence on the host trust store.
* Every region is used by at least one page, and every behavioural region is executed by a test with an
  assertion after `[end:…]`. Declaration-only regions (e.g. a custom provider class) are executed indirectly by a
  test that uses the declaration.

Style essentials (from `docs/migration-log/STYLE_GUIDE.md`, which you must also read once in full):

### 1. Voice

* **Direct, informal and confident.** Second person for instructions ("simply reference the
  `PlatformSigningProvider` object, and you're good to go!"), first person plural for the authors ("we (A-SIT Plus
  GmbH) need this functionality urgently ourselves").
* **Exclamation marks** for emphasis on caveats and highlights ("This will fail if a key has already been
  generated!"). Keep the existing ones. New ones are fine for real caveats, but don't use more than the
  surrounding text does.
* **Bold whole sentences** for hard warnings in running text ("**Attestation and biometric auth is not supported
  on the simulator!**").
* **Arrow lists:** feature bullets use `&rarr;` to point to where to find more ("Multiplatform, platform-native
  crypto &rarr; Check out the included [CMP demo App](app.md)…").
* **Tongue in cheek, sprinkled:** existing examples are "Only Apple could fix this, but this is unlikely to ever
  happen.", "This is more than a mere lip service…", and "in some areas even exceeding Bouncy Castle!". Allow **at
  most about one per section**. Never put one in tables, reference lists, warnings or security-relevant statements.
  Keep the existing ones if their statement is still true.
* **Short paragraphs**, usually 1–4 sentences. Long sentences may be split (allowed polish). Don't merge
  paragraphs into essays.

### 2. Names and typography

| Thing | Write it as | Notes |
|-------|-------------|-------|
| Product/module names in prose | `_Supreme_`, `_Indispensable_`, `_Indispensable Josef_`, `_Indispensable Cosef_`, `_Indispensable PKIX_` | Italic. `**Supreme**` only in page titles/hero lines, as today. |
| The project | Signum | Plain. |
| awesn1 | awesn1 (prose); *Awesome Syntax Notation 1 (awesn1)* on first mention per page | Lower case, as the awesn1 project writes it. |
| Warden Supreme | _Warden Supreme_ | Never "WARDEN" or "Warden" alone (D-13). |
| Identifiers | `` `CryptoPublicKey` ``, `` `Signer.sign()` `` | Always inline code. Never respell them (D-10). |
| Platforms | JVM, Android, iOS, KMP, CMP | As in existing pages. |
| Coordinates | `` `at.asitplus.signum:supreme:1.0.0` `` inline or in a table | No Gradle fences (D-2). |
| Links into API docs | `dokka/<module>/index.html` relative links | Must resolve in the strict build. |

### 4. Admonitions in use (keep this vocabulary)

| Type | Count | Used for |
|------|------:|----------|
| `!!! tip` / `!!! tip inline end` | 12 | pointers to API docs, recommended practice, side remarks next to code |
| `!!! warning` / `!!! warning inline end` | 7 | behavioural pitfalls, platform limits |
| `!!! note inline end` / `!!! note` | 5 | context beside a code listing |
| `!!! info` / `!!! info inline end` | 5 | background explanations |
| `!!! bug inline end` | 3 | platform bugs (Android key agreement) |
| `!!! abstract` | 1 | summaries |

`inline end` admonitions sit next to a listing. With snippet includes, keep them directly before the fence, as
now. Don't introduce new admonition types (`danger`, `example`, `question`, …) without logging it.

### 5. Spelling

**Oxford spelling** (British English with `-ize`): decided by the user on 2026-11-30 (Q-6).

| Rule | Use | Not |
|------|-----|-----|
| `-ize`/`-ization`/`-izing` stay | initialize, serialization, recognize, specialized, organization | initialise, serialisation, recognise, Organisation |
| `-yse` | analyse, paralyse | analyze |
| `-our` | behaviour, honour, favour, colour | behavior, honor |
| `-re` | centre, metre (unit) | center |
| `licence` (noun) / `license` (verb) | "the Apache licence", "to license" | "the license" (noun) |
| `-ll-` before suffixes | modelling, labelled, cancelled | modeling, labeled |
| `programme` | only for non-software senses; software is `program` | — |
| `defence`, `offence` (nouns) | defence in depth | defense |

The few existing `-ise` forms (`minimise`, `customise`, `utilising`, `Organisation`) are **respelled to `-ize`**
(light polish, no logging needed).

Never respell identifiers, library or product names, RFC/spec titles, or quoted text.

### 6. What counts as "light polish" (no logging needed)

* Splitting a sentence longer than ~35 words, or removing a redundant clause.
* Spelling per §5, typos, grammar and punctuation.
* Fixing a fact (stale API name, wrong behaviour) with the smallest wording change that makes it true. The fact
  itself goes in the agent's *API facts* table.
* Replacing a fence with an include, and adding the annotation list.

Everything else counts as a **wording change beyond polish**: rewording correct sentences, reordering sections,
new tone, new jokes, removing jokes, merging or splitting sections, or new section intros longer than two
sentences. Log it as before → after → reason (plan §6).

## 5. Steps

### Preparation (read-only, allowed from Phase 1 on)

1. Create your log (§7), and snapshot `001-setup`.
2. List the stale claims of `index.md`, `examples.md`, `features.md` and `README.md`, and every Warden/WARDEN
   occurrence repo-wide in `docs/docs/*.md` and `README.md` (`grep -n -i 'warden' docs/docs/*.md README.md`).
   *Done means:* every claim and occurrence has a verdict.
3. Gather the evidence for the `features.md` tables from source (`indispensableTargets()` in
   `buildlogic/src/main/kotlin/at/asitplus/gradle/SignumConventionsPlugin.kt`, `supreme/build.gradle.kts` targets,
   `entries`/algorithm declarations, HPKE suites) into *API facts*. *Done means:* every planned cell has evidence.

### Phase 4 (only after the orchestrator confirms G3)

4. Rewrite `docs/docs/examples.md` from the existing regions (§3.4). Snapshot.
5. Rewrite `docs/docs/index.md` (§3.1, §3.5). Snapshot.
6. Rewrite `docs/docs/features.md` (§3.2, §3.3), with evidence for every cell. Snapshot.
7. Rewrite `README.md` (§3.6), then:
   ```bash
   ./gradlew syncReadmeSnippets
   ```
   *Done means:* the README fence equals region `readme-slice`, and there are no other fences. Snapshot.
8. Warden Supreme sweep: fix your own pages, and file Requests with page:line and replacement for the others.
9. G4 checks:
   ```bash
   ./gradlew --stop; source ~/pyenv/mkdocs-material/bin/activate
   python3 -I docs/tools/check_docs_snippets.py --strict
   ./gradlew mkDocsBuild -Psignum.docs.strictSnippets=true
   ```
   *Done means:* both are green. `mkDocsBuild` runs every example on JVM, iOS simulator, pixelAVD and JS. Hold the
   device lock (§6) for the whole `mkDocsBuild` run.
10. Log every *Wording change beyond polish*. Report `Phase 4 done, waiting for G4`.

## 6. Device-run lock

Device runs (pixelAVD and iOS simulator) are **serialized across all agents** on this machine, because they share
the managed AVD, the simulator and the Keychain. JVM and JS runs are not restricted.

```bash
until mkdir ~/.signum-docs-device.lock 2>/dev/null; do sleep 30; done   # acquire
./gradlew :<module>:docsExamplesIosSimulatorArm64Test                       # or …PixelAVDAndroidDeviceTest
rmdir ~/.signum-docs-device.lock                                            # release, ALWAYS, also after a failure
```

Hold the lock only for the duration of one device task. Never leave it behind: if your run crashes, release it
before anything else. If the lock seems stale (older than 2 hours: `stat -f %Sm ~/.signum-docs-device.lock`), ask
the orchestrator under *Requests*. Don't delete someone else's lock.

`mkDocsBuild` runs device examples, so hold the lock for its full duration.

## 7. Logging and snapshots

Main log: `docs/migration-log/F-front.md`. Template (plan §6), **verbatim**:

```
# <agent-id>: <scope>
## Status            (phase, done / blocked, one line)
## Files touched     (path → why)
## Commands run      (exact command → result: PASS/FAIL + relevant output excerpt)
## Region inventory  (id | file | source set | asserted outcome | used on page#anchor)
## API facts         (claim made in prose/KDoc → evidence path:line or test name)
## Stale claims      (page:line → verdict → evidence)          [Phase 1]
## Catalogue         (general-doc snippets / real-world examples) [Phase 1]
## Wording changes beyond polish (page → before → after → reason)
## Defects found     (symptom → reproducer → suspected location)
## Requests          (to orchestrator / other agent)
## Open questions
```

Rules: append, don't rewrite history. Everything that isn't in the log counts as not done. Claims without
evidence are rejected at the gate.

Snapshots: after **every** completed task (one inventory section, one catalogue entry checked, one region file,
one page section, one fix), and never mid-task. Rules and template (plan §6.1), **verbatim**:

Each agent writes a **snapshot every time it completes a task**: one catalogue item, one region file, one page
section, one KDoc file batch, one gate fix, and so on. It writes nothing mid-task. The goal is that a *different
model* with no prior context can pick up exactly where the last one stopped.

* Path: `docs/migration-log/snapshots/<agent-id>/<NNN>-<kebab-task>.md`, where `NNN` is zero-padded and
  increasing. `docs/migration-log/snapshots/<agent-id>/LATEST.md` is overwritten with a copy of the newest one.
* Each snapshot is committed on the agent's worktree branch together with the work it describes, in one commit
  whose message is `snapshot(<agent-id>): <NNN> <task>`. The working tree is clean after every snapshot.
* Contents (all required, no prose padding):

```
# <agent-id> snapshot <NNN>: <task>
Branch / commit:     <branch> @ <sha of this commit's parent> (+ this commit)
Phase / gate:        <phase>, working towards <gate>
Completed:           <the task just finished, 1–3 lines, with files>
Verified by:         <exact commands run for this task → PASS/FAIL, target(s)>
State of plan:       <checklist of this agent's tasks: [x] done / [ ] open, in order>
Next step:           <the single next action, concrete enough to start without re-reading the sources: file, region id, test>
Decisions made:      <non-obvious choices + why (also mirrored in the main log)>
Pending on others:   <requests sent, to whom, status>
Gotchas:             <things that cost time and would cost the next model time too (flaky target, API trap, filter quirk)>
Resume reading list: <the minimal files to read to resume: plan sections, log, sources>
```

* **Resume protocol** for a new or switched model: read this plan → §6 template → the agent's main log →
  `snapshots/<agent-id>/LATEST.md` → the files in its *Resume reading list*. Then `git status` must be clean and
  `HEAD` must match the snapshot. Continue at *Next step*, and nowhere else.
* The orchestrator snapshots too (`snapshots/orchestrator/`), after every gate and every merge.

---

For you: snapshots go to `docs/migration-log/snapshots/F-front/NNN-<kebab-task>.md` plus `LATEST.md`, and every commit
message is `snapshot(F-front): NNN <task>`. One commit per completed task, containing the work and its snapshot.

## 8. Stop and escalate when …

* An entry of the settled lists can't be implemented as specified (API missing, behaviour differs, a test can't
  be made green on every declared target): flag it `not feasible` with evidence in *Catalogue*. **Don't**
  redesign it, and don't replace it with something else.
* You find a library defect: log it under *Defects found* with a minimal reproducer. Never fix `*Main`.
* You need a change to a file you don't own (test dependency, `mkdocs.yml` `base_path`, nav, build files): file a
  *Request*, and continue with other work until it's done.
* A fact in plan §2.1 or §5.3.1 no longer holds on the branch: stop writing about it and request a decision.
* Anything here conflicts with the plan or with what you see in the code: the plan wins over this brief, the code
  wins over both. Stop and ask under *Requests*; don't guess.
* A target run fails for reasons outside your code (emulator, simulator, Gradle infrastructure): retry once, then
  report it with the full error under *Requests*.
* A region you need doesn't exist: file a Request to its owner, and don't write example code.
* A `features.md` cell can't be backed by source or tests: leave it out and ask. Never fill a cell from memory.
* The cryptography-kotlin docs can't be reached, or contradict the existing comparison: record what you found and ask.

## 9. Gotchas

* TestBalloon filter patterns need a **trailing `*`**. `--tests "pkg.Suite"` silently runs nothing and passes.
  Always use `pkg.Suite*` or `pkg.*`.
* Suite selection is by the Kotlin **`package` declaration**, not the directory. Every example file must declare
  `package at.asitplus.signum.examples.<module>` and live under `…/kotlin/at/asitplus/signum/examples/<module>/`.
* **Docs mode** turns on whenever a `docsExamples*` or `mkDocs*` task is requested. It filters *every* test task to
  `at.asitplus.signum.examples.*`, so it refuses to run together with plain test tasks (`jvmTest`, `jsNodeTest`,
  `iosSimulatorArm64Test`, `pixelAVDAndroidDeviceTest`, `allTests`, `check`). Run those separately.
* The `docsExamples*` aliases are registered after evaluation. Call them by task name (`./gradlew :supreme:docsExamplesJvmTest`).
* The Gradle daemon keeps the PATH it started with. For mkdocs: `./gradlew --stop`, then
  `source ~/pyenv/mkdocs-material/bin/activate`, then Gradle; or `export MKDOCS=~/pyenv/mkdocs-material/bin/mkdocs`.
* Native test results are named `TEST-iosSimulatorArm64Test.<Suite>.xml`. Device results are in
  `<module>/build/outputs/androidTest-results/managedDevice/androidmain/pixelAVD/`. Use them as evidence that a
  suite actually ran (a green task with zero executed examples proves nothing).
* The first pixelAVD run per module installs and boots the emulator (1–2 minutes overhead).
* `checkDocsSnippets` is report-only until G4. Run it anyway (`python3 -I docs/tools/check_docs_snippets.py`) and fix
  every violation in your files.
* Base: `docs/overhaul` sits on `fix/providerizedEnum-review` @ `8ab652651`. `InvalidSignature` lives in
  `at.asitplus.signum.indispensable.sign` (Supreme only keeps a deprecated typealias).
* `-Psignum.docs.strictSnippets=true` makes `checkDocsSnippets` fail the build. At G4 that's expected to be green.
* `mkdocs build --strict` fails on dead links, including `dokka/…` links. Point them at existing dokka pages only.
* The old `indispensable-asn1.md` dokka links are A-asn1's to remove. Don't touch them.
* The extensibility admonition's link target `examples.md#bring-your-own-signature-scheme` must exist: keep that exact
  heading.

## 10. Resume protocol

1. Read this brief completely.
2. Read `docs/migration-log/F-front.md` (your main log).
3. Read `docs/migration-log/snapshots/F-front/LATEST.md` and the files in its *Resume reading list*.
4. `git status` must be clean, and `git log -1` must be the snapshot's commit (or its parent plus the snapshot
   commit). If not, stop and ask the orchestrator under *Requests*.
5. Continue at *Next step*, and nowhere else.

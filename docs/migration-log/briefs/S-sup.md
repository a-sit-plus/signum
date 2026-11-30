# S-sup brief: Supreme manual (common and JVM), E9, README slice

> Self-contained: read this file completely, then only the files it names. If this brief and `DOCS_MIGRATION_PLAN.md`
> disagree, the plan wins. Stop and ask the orchestrator via the *Requests* section of your log.

## 0. Context

Signum is a Kotlin Multiplatform crypto/PKI library (`indispensable*` data modules, `supreme` crypto provider). Its
MkDocs manual (`docs/docs/*.md`) is badly out of date, and this migration rewrites it against the current source.
**D-2: the manual contains no verbatim code.** Every code fence is a `--8<--` include of a named region in test
sources (package `at.asitplus.signum.examples.<module>`), which compiles and runs, with assertions outside the region.
You work in your own git worktree on branch `docs/overhaul-S-sup`, created by the orchestrator from the current
`docs/overhaul` HEAD. The library base is `fix/providerizedEnum-review` @ `8ab652651`.

## 1. Goal and definition of done

* **Phase 1 (sweep and catalogue check):** `docs/migration-log/S-sup.md` contains a capability inventory, a
  stale-claim list for `docs/docs/supreme.md` (common/JVM parts), a semantic-types ↔ representations table for
  Supreme's types, and a catalogue check of every entry in §3 below (verified with `path:line`, or flagged `not
  feasible`). *Done means:* every entry in §3 has a verdict with evidence, and nothing else was changed.
* **Phase 2 (examples):** every region in §3 exists in `supreme/src/{commonTest,jvmTest}/kotlin/at/asitplus/signum/examples/supreme/`
  and is green on every target its source set runs on (commonTest: JVM, iOS simulator, pixelAVD; jvmTest: JVM). E9
  and `readme-slice` are complete. *Done means:* the region inventory is complete and evidenced by test reports from
  every target, and the full `:supreme:jvmTest` passed once.
* **Phase 3 (page):** `docs/docs/supreme.md` is rewritten in place to plan §5.3 (structure, admonition with Supreme's
  limitation line), with S-plat's blocks from `docs/migration-log/S-plat-sections.md` merged **verbatim**.
  *Done means:* no non-include fences, every stale claim fixed, and `mkdocs build --strict` passes on your branch
  for `supreme.md` (other pages may still warn).

## 2. Files

Your row of plan §4.1 (**verbatim**):

| Agent    | Pages owned | Code owned | May request (via log) |
|----------|-------------|------------|-----------------------|
| S-sup    | `supreme.md` (common + JVM parts, HPKE, symmetric, KDF, MAC, digest, asymmetric enc., key agreement) | `supreme/src/{commonTest,jvmTest}/kotlin/at/asitplus/signum/examples/supreme/**` | — |

`supreme.md` is shared by S-sup and S-plat. S-sup owns the file. S-plat delivers its sections as finished Markdown
blocks in `docs/migration-log/S-plat-sections.md`, and S-sup merges them verbatim during Phase 3.

Never touch, under any circumstances:
* any `*Main` source set (`src/commonMain`, `src/jvmMain`, `src/iosMain`, `src/androidMain`, …). Library defects go to your log's *Defects found*, never into code;
* shared files owned by the orchestrator: `docs/mkdocs.yml`, `docs/tools/**`, `docs/migration-log/README.md`, every `build.gradle.kts`, `settings.gradle.kts`, `buildlogic/**`, `.github/workflows/**`, `CHANGELOG.md`. Ask for changes under *Requests* in your log;
* other agents' files (their rows in plan §4.1), the plan, the orchestrator brief, and other agents' logs/snapshots;
* the user's untracked files: `.codex/`, `repo/`, `review/`, `buildlogic/gradle.properties`, `demoapp/main.json`, `demoapp/composeApp/src/jvmMain/kotlin/at/asitplus/cryptotest/App.jvm.kt`, `docs/.cache/`, `docs/provider-opening/`, `docs/OVERHAUL_PLAN.md`, `mergeplan.md`, `COSEF_IMPLEMENTATION_PLAN.md`, `EXTERNAL_CURVE_TEST_PLAN.md`, `PROVIDER_ENTRIES_PLAN.md`. Never read the plan files among them for guidance;
* never push, publish, tag, change project versions, or merge branches yourself.

## 3. Settled inputs you implement

These lists are **settled with the user**. Verify every entry or flag it `not feasible`. **Never add, drop or
redesign entries.**

### 3.1 Your general-documentation snippets (plan §5.1.1, **verbatim**; your rows are the common/JVM ones, the platform rows belong to S-plat)

**`supreme.md`** (S-sup: common and JVM; S-plat: Android and iOS tabs, delivered as blocks)

| Section | Snippets | Source set |
|---|---|---|
| Provider initialization | `supreme-init` (`Signum.installSupreme()`), `supreme-init-jks` (JVM `JKSProvider`: file-backed and in-memory) | common, jvm |
| Key generation **[tabs]** | `supreme-keygen-{jvm,android,ios}`: **one annotated snippet per tab** (G-6) covering the `createSigningKey` DSL: EC/RSA, purposes, hardware backing, auth/biometrics, StrongBox (Android), Secure Enclave (iOS) | jvm, androidDevice, ios |
| Loading and deleting keys **[tabs]** | `supreme-keyload-*`, `supreme-keydelete-*` (`getSignerForKey`, `deleteSigningKey`) | jvm, androidDevice, ios |
| Ephemeral signers | `supreme-ephemeral` (`Signer.Ephemeral { ec { … } }`, RSA variant) | common |
| Private keys | `supreme-privkey-signer`, `supreme-privkey-export` (`exportPrivateKey`) | common |
| Signing and verification | `supreme-sign`, `supreme-verify` (`Signer.sign`, `SignatureResult` handling, `verifierFor`/`makeVerifier`, success vs. `InvalidSignature`) | common |
| Digests and HMAC | `supreme-digest`, `supreme-hmac` | common |
| KDFs | `supreme-kdf-{hkdf,pbkdf2,scrypt}` (`KDF.deriveKey`) | common |
| Symmetric encryption | `supreme-sym-{gcm,chacha,cbc-hmac,custom-cbc-hmac,import-export,sealedbox-reconstruct}`; keep the existing type-safety/contracts prose. The explicit-nonce API (`discouraged` package) is **mentioned only**, with why it's discouraged, and gets no snippet (G-4). | common |
| Asymmetric encryption | `supreme-rsa-enc` (`encryptorFor`/`decryptorFor`, RSA-OAEP) | common |
| Key agreement **[tabs]** | `supreme-ecdh-ephemeral` (common), `supreme-ecdh-platform-{android,ios}`; keep the Android key-agreement bug warning | common, androidDevice, ios |
| HPKE | `supreme-hpke-base`: **base mode only**; auth/PSK modes in prose (G-5) | common |
| Attestation | `supreme-attestation-{android,ios}`: **request and read only**; verification links to Warden Supreme (G-3) | androidDevice, ios |
| RFC 9380 hash-to-curve | prose only | — |

Decisions behind this list (user, 2026-11-30): **G-1** tiny runnable custom validator; **G-2** keep minimal general
snippets even where an example goes deeper; **G-3** attestation request and read only; **G-4** explicit-nonce API
mentioned, no snippet; **G-5** HPKE base mode only; **G-6** one annotated key-generation snippet per platform tab.

The `readme-slice` entry from plan §5.1.1 "Elsewhere" is yours (**verbatim**):

**Elsewhere**
* `indispensable-asn1.md` (A-asn1): `asn1-seam-tlv` (Signum object → `.asn1.toTlv()` → DER and back),
  `asn1-seam-builder` (awesn1 builder embedding a Signum public key), `asn1-seam-kxs` (`@Serializable` model with a
  Signum type, encoded through `Signum.Der`).
* `index.md` (F-front): no new snippets; reuses `readme-slice` and module regions.
* `README.md`: `readme-slice` (ephemeral signer, sign and verify; common, so it runs on all three targets), written by
  S-sup.

Concretely: region `readme-slice` in `supreme/src/commonTest/kotlin/at/asitplus/signum/examples/supreme/ReadmeExample.kt`
(suite `ReadmeExample`): about 10–15 lines, common code, no platform specifics. Generate an ephemeral key/signer,
sign, then verify. It's also the first snippet of `index.md`. F-front generates the README fence from it with
`./gradlew syncReadmeSnippets`. Keep it dependency-light and readable on its own.

### 3.2 Your real-world example (plan §5.1, **verbatim**)

**Example catalogue for `examples.md` (settled with the user on 2026-11-30, D-17).** Phase 1 only checks it:
every API and behaviour named here must be confirmed in the sources and tests (`path:line`) before Phase 2, or
the item is flagged to the orchestrator. Nothing is added beyond this list without the user's approval.

| # | Example | Content | Owner | Status |
|---|---------|---------|-------|--------|
| E9 | **Password-protected data at rest (NIST)** | Settled (Q-7): key from the password with PBKDF2-HMAC-SHA256 per [NIST SP 800-132](https://csrc.nist.gov/pubs/sp/800/132/final) (random salt per message, so every message gets a fresh key), AES-256-GCM per [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final), with salt and iteration count bound as associated data so parameter tampering fails. Minimal container (version, iterations, salt, sealed box). The prose cites SP 800-132's sections on salt length and iteration count, says that its 2010 minimum iteration count is outdated (NIST decided in 2023 to revise SP 800-132), and names a current recommendation (e.g. OWASP's PBKDF2-HMAC-SHA256 figure). The implementing agent quotes every number from the source documents with section references and never from memory. Round trip, wrong password, tampered parameters and tampered ciphertext must fail. The age scrypt recipient was considered and not chosen. Fernet is **rejected**: it has only a GitHub-hosted community spec and no IETF/NIST standing. | S-sup | settled |

E9 rules on top of the row:
* Every number (salt length, iteration count, IV/nonce length, tag length, per-key invocation limits) is **quoted
  from the source documents with section references**: NIST SP 800-132 (<https://csrc.nist.gov/pubs/sp/800/132/final>),
  NIST SP 800-38D (<https://csrc.nist.gov/pubs/sp/800/38/d/final>), and the current recommendation you cite (e.g. the
  OWASP Password Storage Cheat Sheet's PBKDF2-HMAC-SHA256 figure). **Never from memory.** Record each quote and its
  section in *API facts*.
* State plainly that SP 800-132 dates from 2010, that its minimum iteration count is outdated, and that NIST decided
  in 2023 to revise SP 800-132 (<https://csrc.nist.gov/news/2023/decision-to-revise-nist-sp-800-132>). Check the
  revision's current status on csrc.nist.gov and record what you found, with the date.
* A fresh random salt per message means a fresh key per message. Salt and iteration count are bound as associated
  data. Container: version, iterations, salt, sealed box.
* Assertions: round trip; a wrong password fails; tampered parameters (salt or iteration count) fail; tampered
  ciphertext fails. Use a **low** iteration count in the test and say in prose (and in the region annotation) what
  a production value must be, per the cited source.
* Lives in `commonTest` (so it runs on JVM, iOS simulator and pixelAVD) as `PasswordProtectedDataExample.kt`, regions
  `supreme-e9-*`.

Rejected examples, which must not reappear (plan §5.1, **verbatim**):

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

### 3.3 The admonition and Supreme's limitation line (plan §5.3, **verbatim**)

* Extensibility admonition (fixed text; agents only change `<what>`):

  ```
  !!! tip "Extensible by design"
      Signum is open for extension: third-party libraries can add <what> that integrate with the rest of Signum just like the built-ins do.
      See [Extensibility](extensibility.md) for how this works, and the [cursory signature scheme](examples.md#bring-your-own-signature-scheme) for a complete walkthrough.
      <limitation line, only on affected pages (D-18), e.g.: "Symmetric and asymmetric encryption, HPKE, and key-agreement schemes other than ECDH cannot yet be extended by custom providers; see [current limitations](extensibility.md#current-limitations).">
  ```

  Affected pages and their limitation line (§2.1 "no" rows): `supreme.md` (symmetric/asymmetric encryption, HPKE,
  non-ECDH key agreement), `indispensable.md` (the corresponding encryption/agreement types), `indispensable-josef.md`
  (JOSE algorithms are a closed set), `indispensable-cosef.md` (COSE algorithms are a closed set).

`supreme.md`'s limitation line, as you will write it:
> Symmetric and asymmetric encryption, HPKE, and key-agreement schemes other than ECDH cannot yet be extended by
> custom providers; see [current limitations](extensibility.md#current-limitations).

### 3.4 Extensibility facts you write about (plan §2.1, **verbatim**)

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

### 3.5 Required facts for your prose

* `InvalidSignature` is `at.asitplus.signum.indispensable.sign.InvalidSignature` (moved from Supreme; a deprecated
  typealias `at.asitplus.signum.supreme.sign.InvalidSignature` remains). `SignatureVerifier.verify` returns
  `SignatureVerifier.Success` or throws `InvalidSignature`. Snippets import the Indispensable class.
* HPKE: base mode only in a snippet (`supreme-hpke-base`). Auth/PSK modes are prose only (G-5). X25519/X448 KEMs are
  unsupported (`HPKE.kt:228-229`).
* The explicit-nonce API in the `discouraged` package (`andPredefinedNonce`) is **mentioned only**, with the reason
  it is discouraged (nonce reuse destroys GCM/ChaCha20-Poly1305 security). No snippet (G-4).
* Hash-to-curve (RFC 9380): one short prose paragraph, no snippet.
* Each primitive section behind a rejected example (key agreement, KDFs, AEAD, key wrap, HPKE) carries one short note
  that higher-level protocols should come from vetted constructions, not ad-hoc assembly.
* Platform-conversion and platform-key content is S-plat's. Don't write it yourself.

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

Module page structure (plan §5.3, **verbatim**):

* **Structure of each module page:** banner/badge → title → overview bullets → *Using it in your Projects*
  (coordinates as inline code/table, D-2) → **extensibility admonition** → *Semantic types and representations*
  (table from Phase 1 plus a one-paragraph link to `indispensable.md#…` and `extensibility.md#representations-and-encoding`)
  → general documentation (platform tabs where needed) → links to the relevant `examples.md` sections.

Phase 2 rules (plan §5.2, **verbatim**):

#### 5.2 Phase 2: implement examples (S-*, A-asn1)

* Write the regions per §3, following the approved catalogue only.
* Run the filtered example tasks for your module on **all three targets**: `docsExamplesJvmTest`,
  `docsExamplesIosSimulatorArm64Test` and `docsExamplesPixelAVDAndroidDeviceTest`. Record the exact commands and
  results in the log. A region that is green on only some targets is not done. If a common example legitimately
  can't run on a target (e.g. a JCA-only API), it belongs in that target's source set, not in `commonTest`.
  Platform-specific behaviour (StrongBox, biometrics, key agreement on the AVD) must be asserted for what the AVD
  actually provides, and the docs must state where real hardware behaves differently. Then run the module's **full** `jvmTest`
  once, to prove the new suites don't break or slow down existing ones.
* When an example exposes a library bug: **don't** fix `*Main`. Log it under *Defects found*, with a minimal
  reproducer. Leave the example out, or adjust it to the documented behaviour only if the orchestrator agrees.
* Log the **region inventory**: id → file → source set → asserted outcome → page(s) that will include it.

## 5. Steps

### Phase 1: sweep and catalogue check (no page edits, no example code)

##### 5.1 Phase 1: sweep and catalogue (all S-* agents, plus A-asn1)

For the owned module(s), read **all** test sources (listed below) and the public API in `*Main`. Produce
`docs/migration-log/<agent>.md` with:

* **Capability inventory:** each public capability → the test file(s) that exercise it → the target(s) covered.
  This is the factual base for the pages.
* **Stale-claim list:** every statement on the owned page(s) checked as `correct` / `outdated` / `wrong` /
  `removed API`, each with evidence (`path:line`).
* **Semantic types ↔ representations table** for the module (e.g. `CryptoPublicKey` ↔ SubjectPublicKeyInfo
  DER/PEM, JWK (josef), COSE_Key (cosef), JCA `PublicKey`, `SecKeyRef`).
* **Catalogue check** (both lists are settled: the §5.1 example catalogue and the §5.1.1 general-documentation
  snippet list): for every entry the agent owns, confirm the API and behaviour in sources and tests (`path:line`,
  target source set, test the snippet will be derived from) or flag it as `not feasible` with evidence. Agents never
  add, drop or redesign entries themselves. Flags go to the orchestrator, who decides with the user.

Your sweep list (plan §5.1, **verbatim**; non-exhaustive, so `find supreme/src/commonTest supreme/src/jvmTest -name '*.kt'`):

* **S-sup**: `00ApiTest`, `0000RsaEncrpytionTest`, `00Symmetric*`, `DigestTests`, `MACTest`, `KDFTest`,
  `ScryptTest`, `KeyAgreementTest`, `HPKETests`, `PrivateKeyCommonTests`, `EphemeralSignerCommonTests`,
  `*VerifierCommonTests`, `VerifierTests`, `RsaSsaPss*`, `RFC9380Test`, `JKSProviderTest`, `ConfigTests`,
  `DSL*Demonstration`.

Target-specific structure rule: JCA ↔ Signum conversions, iOS `SecKey` conversions and Android KeyStore usage are
**general documentation** in the module pages, with JVM | Android | iOS content tabs where a concept differs per
platform. They are *not* examples. `examples.md` holds only workflows.

1. Create your log from the template (§7) and snapshot `001-setup`. *Done means:* the log exists and is committed.
2. Read `docs/docs/supreme.md` and list every claim (common/JVM parts) under *Stale claims* with a verdict and
   evidence. *Done means:* every paragraph and fence of your parts has a verdict.
3. Write the capability inventory (capability → test file(s) → targets). *Done means:* every public entry point you
   document is mapped.
4. For every entry in §3.1 and §3.2 (including `readme-slice`), confirm the API in `supreme/src/commonMain` /
   `indispensable/src/commonMain` (`path:line`) and the test it will be derived from. Flag `not feasible` otherwise.
   *Done means:* every entry has a verdict. Snapshot after each section of the table.
5. Write the semantic-types ↔ representations table for Supreme's types (`SymmetricKey`, `SealedBox`, `Signer`,
   `PrivateKey` export, …) following plan §5.3.1 terminology (semantic class / representation / wire model /
   platform type). *Done means:* the table is in the log.
6. Report completion under *Status* (`Phase 1 done, waiting for G1`) and stop.

### Phase 2: examples (only after the orchestrator confirms G1)

7. For each §3.1/§3.2 entry, create the example file(s) per the region rules. Common code goes in `commonTest`;
   JCA/JKS-only code goes in `jvmTest`. One file per topic, one suite per file. Snapshot after each file.
8. Run, for each file as you go:
   ```bash
   ./gradlew :supreme:docsExamplesJvmTest
   ```
   and, holding the device lock (§6):
   ```bash
   ./gradlew :supreme:docsExamplesIosSimulatorArm64Test
   ./gradlew :supreme:docsExamplesPixelAVDAndroidDeviceTest
   ```
   *Done means:* the test reports of every target contain your suite (see §9 for the file locations), all green.
9. Check regions against the checker:
   ```bash
   python3 -I docs/tools/check_docs_snippets.py
   ```
   *Done means:* no violation names one of your files except "region … is not used by any page" (pages come in
   Phase 3).
10. Run the module's full JVM suite once, separately (not in docs mode):
    ```bash
    ./gradlew :supreme:jvmTest
    ```
    *Done means:* PASS, recorded in the log. If it fails in tests you didn't write, record it and ask.
11. Complete the *Region inventory* and report `Phase 2 done, waiting for G2`.

### Phase 3: page (only after G2)

12. Wait until `docs/migration-log/S-plat-sections.md` is final (S-plat reports it in its log). Then rewrite
    `docs/docs/supreme.md` in place: replace every fence with includes and annotation lists, fix stale claims, add the
    admonition with Supreme's limitation line, the semantic-types table, platform tabs (pymdownx.tabbed
    `=== "JVM"` / `=== "Android"` / `=== "iOS"`) with S-plat's blocks merged **verbatim**, and links to E9 and the
    other `examples.md` sections. Snapshot after each section.
13. Build and check:
    ```bash
    ./gradlew --stop; source ~/pyenv/mkdocs-material/bin/activate
    (cd docs && mkdocs build --strict -d /tmp/signum-site-S-sup)
    python3 -I docs/tools/check_docs_snippets.py
    ```
    *Done means:* no warnings caused by `supreme.md`, no fence violations in `supreme.md`, and every annotation count
    matches.
14. Log every *Wording change beyond polish*. Report `Phase 3 done, waiting for G3`.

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

## 7. Logging and snapshots

Main log: `docs/migration-log/S-sup.md`. Template (plan §6), **verbatim**:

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

For you: snapshots go to `docs/migration-log/snapshots/S-sup/NNN-<kebab-task>.md` plus `LATEST.md`, and every commit
message is `snapshot(S-sup): NNN <task>`. One commit per completed task, containing the work and its snapshot.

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
* E9: a number can't be found in the cited documents, or the documents contradict each other: stop and ask.
* S-plat's blocks contradict your sections, or are late for Phase 3: ask; don't write platform content yourself.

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
* `KeyAgreementPrivateValue.ECDH.Ephemeral` selects any `InMemoryKeysProvider` whose signer implements
  `UsableECDHPrivateValue` (since `b614594f6`). The common ECDH snippet uses this API.
* scrypt is pure common Kotlin and slow on device. Use small cost parameters in tests, and state production values
  in prose with a source.

## 10. Resume protocol

1. Read this brief completely.
2. Read `docs/migration-log/S-sup.md` (your main log).
3. Read `docs/migration-log/snapshots/S-sup/LATEST.md` and the files in its *Resume reading list*.
4. `git status` must be clean, and `git log -1` must be the snapshot's commit (or its parent plus the snapshot
   commit). If not, stop and ask the orchestrator under *Requests*.
5. Continue at *Next step*, and nowhere else.

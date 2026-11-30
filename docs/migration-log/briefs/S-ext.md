# S-ext brief: extensibility.md, E11 cursory scheme, E13 (optional), E14 cryptography-kotlin on the web

> Self-contained: read this file completely, then only the files it names. If this brief and `DOCS_MIGRATION_PLAN.md`
> disagree, the plan wins. Stop and ask the orchestrator via the *Requests* section of your log.

## 0. Context

Signum is a Kotlin Multiplatform crypto/PKI library (`indispensable*` data modules, `supreme` crypto provider). Its
MkDocs manual (`docs/docs/*.md`) is badly out of date, and this migration rewrites it against the current source.
**D-2: the manual contains no verbatim code.** Every code fence is a `--8<--` include of a named region in test
sources (package `at.asitplus.signum.examples.<module>`), which compiles and runs, with assertions outside the region.
You work in your own git worktree on branch `docs/overhaul-S-ext`, created by the orchestrator from the current
`docs/overhaul` HEAD. The library base is `fix/providerizedEnum-review` @ `8ab652651`.

## 1. Goal and definition of done

* **Phase 1:** `docs/migration-log/S-ext.md` contains a capability inventory of every extension point (plan §2.1 "yes"
  and "interfaces only" rows), a stale-claim list for `docs/docs/extensibility.md`, and a catalogue check of every
  entry in §3 (E11, E13, E14 and the `ext-*` snippets). For E13, the feasibility verdict against its hard limits.
  For E14, a port plan from the spike. *Done means:* every entry has a verdict with evidence.
* **Phase 2:** the `ext-*` regions and E11 exist in `extensibility-test/src/*Test/kotlin/at/asitplus/signum/examples/ext/`,
  green on JVM, iOS simulator and pixelAVD (platform-specific ones on their target). E13 exists too if it's feasible.
  E14 lives in the new JS module (package `at.asitplus.signum.examples.ck`) and is green on `docsExamplesJsNodeTest`.
  *Done means:* the region inventory is complete and evidenced by the test reports of every declared target.
* **Phase 3:** `docs/docs/extensibility.md` is rewritten in place per §3 (including *What can be extended*, *Current
  limitations*, the reworded *Encryption and key agreement* section, and the annotated cursory section that
  `examples.md` links to). *Done means:* no non-include fences, every statement matches plan §2.1 exactly, and
  `mkdocs build --strict` shows no warnings from this page.

## 2. Files

Your row of plan §4.1 (**verbatim**):

| Agent    | Pages owned | Code owned | May request (via log) |
|----------|-------------|------------|-----------------------|
| S-ext    | `extensibility.md` | `extensibility-test/src/*Test/kotlin/at/asitplus/signum/examples/ext/**` | — |

Additionally, after the orchestrator has created it on your Request: the E14 module's test sources
(`examples-cryptography-kotlin/src/*Test/kotlin/at/asitplus/signum/examples/ck/**`). The orchestrator owns its `build.gradle.kts`,
the `settings.gradle.kts` entry and `mkdocs.yml` `base_path`.

Never touch, under any circumstances:
* any `*Main` source set (`src/commonMain`, `src/jvmMain`, `src/iosMain`, `src/androidMain`, …). Library defects go to your log's *Defects found*, never into code;
* shared files owned by the orchestrator: `docs/mkdocs.yml`, `docs/tools/**`, `docs/migration-log/README.md`, every `build.gradle.kts`, `settings.gradle.kts`, `buildlogic/**`, `.github/workflows/**`, `CHANGELOG.md`. Ask for changes under *Requests* in your log;
* other agents' files (their rows in plan §4.1), the plan, the orchestrator brief, and other agents' logs/snapshots;
* the user's untracked files: `.codex/`, `repo/`, `review/`, `buildlogic/gradle.properties`, `demoapp/main.json`, `demoapp/composeApp/src/jvmMain/kotlin/at/asitplus/cryptotest/App.jvm.kt`, `docs/.cache/`, `docs/provider-opening/`, `docs/OVERHAUL_PLAN.md`, `mergeplan.md`, `COSEF_IMPLEMENTATION_PLAN.md`, `EXTERNAL_CURVE_TEST_PLAN.md`, `PROVIDER_ENTRIES_PLAN.md`. Never read the plan files among them for guidance;
* never push, publish, tag, change project versions, or merge branches yourself.

## 3. Settled inputs you implement

These lists are **settled with the user**. Verify every entry or flag it `not feasible`. **Never add, drop or
redesign entries.**

### 3.1 Your snippets (plan §5.1.1, **verbatim**)

**`extensibility.md`** (S-ext; only the "yes" rows of §2.1)

| Section | Snippets (based on `extensibility-test`) |
|---|---|
| Registration and ordering | `ext-register-order` |
| Digest, MAC, KDF providers | `ext-digest-provider`, `ext-mac-provider`, `ext-kdf-provider` |
| Signatures | the shared E11 cursory regions |
| Curves | `ext-curve-provider` |
| Key stores **[tabs]** | `ext-keystore-{jks,android,ios}` |
| Platform mappings **[tabs]** | `ext-mapping-{jca,ios}` |
| PKIX types | `ext-pkix-{extension,attribute,othername}` |
| DSL extensibility | `ext-dsl` |
| What can be extended / current limitations | the §2.1 table, prose only |

Decisions behind this list (user, 2026-11-30): **G-1** tiny runnable custom validator; **G-2** keep minimal general
snippets even where an example goes deeper; **G-3** attestation request and read only; **G-4** explicit-nonce API
mentioned, no snippet; **G-5** HPKE base mode only; **G-6** one annotated key-generation snippet per platform tab.

### 3.2 Your examples (plan §5.1, **verbatim**)

**Example catalogue for `examples.md` (settled with the user on 2026-11-30, D-17).** Phase 1 only checks it:
every API and behaviour named here must be confirmed in the sources and tests (`path:line`) before Phase 2, or
the item is flagged to the orchestrator. Nothing is added beyond this list without the user's approval.

| # | Example | Content | Owner | Status |
|---|---------|---------|-------|--------|
| E11 | **Bring your own signature scheme** | The cursory scheme from `extensibility-test`, annotated step by step: registration, key/signature formats, signer, verifier, use in X.509/ASN.1. **No JOSE/COSE** (closed algorithm sets, D-18), and the example says so in one sentence linking to the limitations. Regions are shared with `extensibility.md`. | S-ext | settled, required |
| E13 | **Custom representation** (optional, feasibility-gated) | A **reduced** custom representation of one `indispensable`/`indispensable-pkix` semantic class, inspired by the test-only `J509` JSON format (`indispensable-pkix/src/commonTest/kotlin/J509.kt`, 229 LoC, too exhaustive to show). Uses `SignumEncodingHelpers.decodeFrom`/`encodeTo`, shows source retention (S6–S9) in the new format and equality across formats (S10). **Hard limits:** under 100 LoC including the model; public API only, so **no `@SignumInternals` opt-in** (J509 needs one for its unknown carriers, so leave those out); runs on all three targets. If either limit can't be met, S-ext flags `not feasible` at G1 and E13 is dropped without replacement. Lives in `extensibility-test` (`examples/ext`) and is cross-referenced from `extensibility.md#representations-and-encoding` and §5.3.1 S16. | S-ext | optional |
| E14 | **Signum on the web with cryptography-kotlin** (separate example block, user 2026-11-30) | A cryptography-kotlin provider (about 90 code lines) implementing `SignatureVerifierProvider` and `InMemoryKeysProvider` on top of cryptography-kotlin's WebCrypto backend. Shown, annotated: registration; the provider's own `ec { }` block via `EphemeralSignerConfiguration._algSpecific.defaultOption(...)`; ephemeral sign and verify; tampering rejected with Indispensable's `InvalidSignature`; signer for an existing key (sync factory, async import on first `sign`); private-key export; X.509 certificate signature verification on the web. Prose stresses that **no Signum source changes were needed**: the public provider API was enough. Source: spike branch `spike/ck-provider` (`16d823962`), to be turned into examples (package `at.asitplus.signum.examples.ck`, test sources) in a new unpublished module with a JS target. Wasm optional if it works unchanged. Cross-referenced from `extensibility.md` and from "Signum vs. cryptography-kotlin" in `features.md`. Its module declares `docsExampleTargets(DocsTarget.JS_NODE)` (§3.3; infra in place and proven). | S-ext | settled |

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

### 3.3 The extensibility matrix: the factual base of your page (plan §2.1, **verbatim**)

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

Your page must state **exactly** this: no more, no less (D-18). The table appears in a *What can be extended*
section, and the "no" rows in *Current limitations*, without promising a version. The existing *Encryption and key
agreement* section reads as if external algorithms were supported. **Reword it**; don't just add a note. Mind the
ECDH split: ECDH key agreement **is** extensible (`InMemoryKeysProvider` + `UsableECDHPrivateValue`); other
agreement schemes are not. Certificate validation is **interfaces only**: the user implements them, and there's no
built-in implementation.

### 3.4 Content already in `extensibility.md` that you must keep (added by the review commit `b614594f6`)

Convert it into the new structure, but keep the substance:
* failing providers are skipped while contributing `entries` (the other providers' entries remain available);
* `ServiceLoader` registration is not synchronized: register before other threads use Signum, never from inside a
  provider callback, and concurrent registration and lookup is unsupported (e.g. `ConcurrentModificationException`);
* Android: an `initKeyGenSpec` that throws counts as a decline (so it must be side-effect free); other generation
  exceptions propagate, and Supreme removes entries left by the failed attempt;
* iOS opaque signers never reach the Keychain `SecKey` path (that throws `UnsupportedCryptoException`);
  `trySetupUninterruptedSigning` evaluates the device-owner policy through `preAuthenticateOpaque`, which can be
  overridden.

### 3.5 Rules for provider authors that your page must state

* **Factories are synchronous; operations are `suspend`.** `verifierFor` and `createSignerForKey` only validate and
  wire things up. `sign`, `verify` and `exportPrivateKey` are `suspend`, so async work (e.g. WebCrypto key import) goes
  there. This was verified on the spike (`16d823962`) and is deliberate design.
* **Key-configuration DSL hook:** a provider adds its own block on the public hook
  `EphemeralSignerConfiguration._algSpecific`, e.g. `val EphemeralSignerConfiguration.ec get() =
  _algSpecific.defaultOption("CK_ECDSA", ::CkEcdsaConfiguration)`, read through `DSL.options(config.ec)`.
  `defaultOption` applies the defaults when nothing is configured and yields `null` when another provider's option
  was chosen, so the provider declines. This is the `ext-dsl` snippet. Design note for the prose: two providers each
  defining their own `ec` block don't share configuration vocabulary.
* Verification failure is reported with `at.asitplus.signum.indispensable.sign.InvalidSignature` (Indispensable, so
  that providers without Supreme can use it).
* Registration order: call `Signum.installIndispensable()` (and `Signum.installSupreme()` where relevant) before
  registering overrides. Later registrations win.

### 3.6 E11 details

Take the cursory scheme from `extensibility-test/src/commonTest/kotlin/at/asitplus/signum/supreme/sign/ExtensibilityTest.kt`
into `examples/ext` regions (`ext-cursory-*`): registration, key/signature formats, signer, verifier, and use in
X.509/ASN.1. **No JOSE/COSE**, because their algorithm sets are closed (D-18). Say so in one sentence linking to
*Current limitations*. The regions are shared with `examples.md` (F-front includes them, and the heading there is
"Bring your own signature scheme", anchor `#bring-your-own-signature-scheme`).

### 3.7 E14 details (port, never merge)

1. Read the spike without checking it out: `git show 16d823962:ck-provider-spike/build.gradle.kts`,
   `git show 16d823962:ck-provider-spike/src/commonMain/kotlin/at/asitplus/signum/ckspike/CryptographyKotlinProvider.kt`,
   `git show 16d823962:ck-provider-spike/src/commonTest/kotlin/at/asitplus/signum/ckspike/CkProviderSpikeTest.kt`.
   Branch `spike/ck-provider` is **never merged**. It's based on pre-review code.
2. File a *Request* for the orchestrator to create an unpublished module (name it in the request, e.g.
   `examples-cryptography-kotlin`), included like `extensibility-test` (non-publish builds only), with a JS target
   (`js { nodejs() }`), the Signum conventions, `signumConventions { docsExampleTargets(DocsTarget.JS_NODE) }`
   (plus the Android namespace the conventions require), dependencies on `:indispensable` and
   `dev.whyoleg.cryptography:cryptography-core` + `cryptography-provider-webcrypto` **0.6.0**, and its examples
   source root in `mkdocs.yml` `base_path`.
3. Port the provider and tests into **test sources** of that module, package `at.asitplus.signum.examples.ck`
   (examples live in test sources, D-4), as annotated regions (`ck-*`). Show: registration; the provider's own `ec { }`
   block; ephemeral sign and verify; tampering rejected with Indispensable's `InvalidSignature`; signer for an
   existing key (sync factory, async import on first `sign`); private-key export; X.509 certificate signature
   verification on the web.
4. Optional, recommended: make the signer implement `UsableECDHPrivateValue` via cryptography-kotlin's ECDH, so that
   Signum's own ECDH entry points run on cryptography-kotlin, and the typed `EcdsaAlgorithm.signerFor` works
   (it casts to `ECDSASigner`). Otherwise use `SignatureAlgorithm.signerFor` and say why. WebCrypto can't sign
   pre-hashed input. Say so.
5. The prose stresses that **no Signum source changes were needed**: the public provider API was enough.
   `extensibility.md` cross-references E14, and F-front writes the `examples.md` block from your regions and
   cross-references it from "Signum vs. cryptography-kotlin".
6. Wasm is optional, only if it works unchanged (and the orchestrator must declare the target).

### 3.8 Shared facts with S-core (word-for-word agreement)

`indispensable.md`'s "Semantic Data Classes vs. Representations" section (S-core) and your
`#representations-and-encoding` section must agree **word for word** on shared facts. The outline (plan §5.3.1,
**verbatim**):

##### 5.3.1 "Semantic Data Classes vs. Representations": settled outline (user, 2026-11-30)

**Terminology (binding for every page and for KDoc):**
* **semantic class**: what a value means, independent of encoding;
* **representation**: an encoded form;
* **wire model**: a serializable format class (awesn1 models, `JwsRaw`, `CoseBytes`, …);
* **platform type**: JCA/SecKey objects. These are never called representations.

**Scope (binding):** in this release, **only `indispensable` and `indispensable-pkix`** follow the semantic class ↔
representation design with the shared `sourceRepresentation` machinery. JOSE and COSE do not. The docs state
this plainly as current behaviour, without promising a version (D-18 style). Internal background, not for the docs:
JOSE/COSE are expected to adopt it later and only partly (public keys, algorithm identifiers, signatures), staying
separate modules.

Statements, in page order. Each one is written only if its evidence holds on the branch. Re-verify and cite
`path:line` or the test name in the log.

| # | Statement | Evidence | Snippet |
|---|-----------|----------|---------|
| S1 | Semantic classes (e.g. `PublicKey`, `PrivateKey`, `Signature`, `SignatureAlgorithm`, `Digest`, `MessageAuthenticationCode`, `Certificate`/`TbsCertificate`, `CertificationRequest`, `CertificateExtension`, `AttributeTypeAndValue`, `GeneralName`, `CsrAttribute`) implement `WithSourceRepresentation` | interface declarations in `indispensable`/`indispensable-pkix` `commonMain` | — |
| S2 | Representations in this release: awesn1 wire models, TLV, DER, PEM | `X509Representations.kt` | `core-semantic-explicit-vs-provider-conversion` |
| S3 | Public constructors take semantic values. Semantic classes need no contextual serializer registration | `extensibility.md` (current), constructors | same |
| S4 | ASN.1 accessors `.asn1.toRepresentation()/toTlv()/toDer()/toPem()` and `fromAsn1(...)` overloads all use the single `Signum.Der` | `X509Representations.kt:67-98` | same |
| S5 | JWK/COSE_Key and JCA/SecKey conversions exist but retain no source | `JcaExtensions.kt` (no `decodeFrom`), josef/cosef `SourceRepresentationIsolationTest` | — |
| S6 | A decoded value retains its source, and encoding to the same type returns it as received (byte-exact, including non-canonical but accepted input) | `Encodable.kt` `encodeTo` | `core-semantic-decode-retains-source` |
| S7 | Encoding to another format is computed fresh, never cached, and doesn't replace the source | pkix test "A different source representation converts … without being replaced" | same |
| S8 | Constructed values have no source, even after encoding; copies drop the source | pkix tests "Programmatic … retain no source …", "Copying a decoded extension encodes the new fields …" | `core-semantic-construct-no-source` |
| S9 | `sourceFormat` reports the source type or `<no source>` | `Encodable.kt` | either snippet |
| S10 | Equality compares meaning, not retained bytes | pkix test "Provider-decoded and constructed names agree on equality and hash codes" | `core-semantic-equality` |
| S11 | `Signature` equality short-cuts when both carry the same retained source (optimization only) | `Signature.kt:50` | — |
| S12 | Unknown/malformed values become unknown carriers that keep value and reason, round-trip, and don't hide the enclosing structure | pkix tests "Malformed recognized extension bodies are unknown and round-trip", "Unknown ASN.1 qualifiers remain nested opaque values …" | cross-ref `pkix-unknown-retained` |
| S13 | JOSE/COSE decoding does not write the semantic source slot | josef/cosef `SourceRepresentationIsolationTest` | — |
| S14 | JOSE/COSE keep received bytes in their own wire models (`JwsRaw`/`.Raw`, `CoseBytes.rawProtectedHeader`) so signatures verify over what was received | josef `JwsVerifierTest`, cosef `CoseProtectedHeaderVerificationTest` | — |
| S15 | Platform types are converted on demand and keep no source | `JcaExtensions.kt`, iOS conversions | — |
| S16 | Because meaning isn't tied to an encoding, new representations plug in via providers without changing semantic classes. Rules for authors live in `extensibility.md#representations-and-encoding` (fresh instances from decoders, `ImplementationError` on reuse; sources out of equality; format tags on wire models) | `Encodable.kt` `decodeFrom` | E13 if feasible |
| S17 | C509 is not implemented | `extensibility.md` (current) | — |


Reconcile the wording with S-core through *Requests* (the orchestrator relays), and record the agreed sentences in
your log. S16 is yours to explain in depth (rules for authors). E13, if feasible, illustrates it.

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

### Phase 1: sweep and catalogue check

Your sweep list (plan §5.1, **verbatim**):

* **S-ext**: all of `extensibility-test/**`, in particular `ExtensibilityTest.kt` (the cursory signature scheme),
  `ExternalCurve*`, `ExternalCertificateTest`, `OtherNameConversionTest`, `ExternalIosAliasTest`,
  `AndroidProviderReuseTests`.

1. Create your log (§7), and snapshot `001-setup`.
2. List the stale claims in `docs/docs/extensibility.md` (every section; mark the review-commit text from §3.4 as
   "keep"). *Done means:* every paragraph and fence has a verdict.
3. Re-verify every §2.1 row at its cited evidence (open the lines) and record the result under *API facts*.
   *Done means:* all rows confirmed, or a mismatch filed as a Request.
4. Catalogue check for every `ext-*` entry and E11/E13/E14. For E13, measure the feasible LoC and whether
   `@SignumInternals` is needed. *Done means:* every entry has a verdict.
5. File the E14 module Request (§3.7 step 2). Report `Phase 1 done, waiting for G1` and stop.

### Phase 2: examples (only after G1)

6. Write the `ext-*` and E11 example files (`extensibility-test/src/{commonTest,jvmTest,iosTest,androidDeviceTest}/kotlin/at/asitplus/signum/examples/ext/`)
   and E13 if feasible. Snapshot after each file.
7. Run:
   ```bash
   ./gradlew :extensibility-test:docsExamplesJvmTest
   ```
   and, holding the device lock (§6):
   ```bash
   ./gradlew :extensibility-test:docsExamplesIosSimulatorArm64Test
   ./gradlew :extensibility-test:docsExamplesPixelAVDAndroidDeviceTest
   ```
   *Done means:* your suites appear, green, in every target's reports.
8. Once the orchestrator has created the E14 module: port E14 (§3.7), then
   ```bash
   ./gradlew :examples-cryptography-kotlin:docsExamplesJsNodeTest
   ```
   *Done means:* every `ck-*` suite is green in `examples-cryptography-kotlin/build/test-results/jsNodeTest/`. Prove that the
   examples really execute (e.g. that a tampered-signature assertion would fail) at least once, and log how.
9. Run the full suites once, separately: `./gradlew :extensibility-test:jvmTest` (and `:examples-cryptography-kotlin:jsNodeTest`).
   *Done means:* PASS, recorded in the log.
10. `python3 -I docs/tools/check_docs_snippets.py`. *Done means:* no violation in your files except "not used by
    any page". Report `Phase 2 done, waiting for G2`.

### Phase 3: page (only after G2)

11. Rewrite `docs/docs/extensibility.md` in place: replace every fence; align it with the current provider and
    registration API; add *What can be extended* (the §2.1 table) and *Current limitations*; reword *Encryption and
    key agreement*; keep the §3.4 content; add the provider-author rules (§3.5); add the annotated cursory-scheme
    section; cross-reference E14 and E13. Platform-specific provider snippets go in tabs. Snapshot after each section.
12. Build and check:
    ```bash
    ./gradlew --stop; source ~/pyenv/mkdocs-material/bin/activate
    (cd docs && mkdocs build --strict -d /tmp/signum-site-S-ext)
    python3 -I docs/tools/check_docs_snippets.py
    ```
    *Done means:* no warnings from `extensibility.md`, and no fence or annotation violations in it.
13. Log every *Wording change beyond polish*. Report `Phase 3 done, waiting for G3`.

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

Main log: `docs/migration-log/S-ext.md`. Template (plan §6), **verbatim**:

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

For you: snapshots go to `docs/migration-log/snapshots/S-ext/NNN-<kebab-task>.md` plus `LATEST.md`, and every commit
message is `snapshot(S-ext): NNN <task>`. One commit per completed task, containing the work and its snapshot.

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
* E13 exceeds 100 LoC or needs `@SignumInternals`: flag `not feasible`. E13 is then dropped without replacement.
* E14 needs a Signum source change to work: stop. The premise of E14 is that none is needed.
* The E14 module Request hasn't been fulfilled when you reach Phase 2 step 8: do the other steps first, and ask
  again.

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
* The spike's `InvalidSignatureException` is obsolete. Use Indispensable's `InvalidSignature`.
* WebCrypto key import is async. Do it inside `sign`/`verify` (lazily), never in the synchronous factories.
* `extensibility-test` is included only for non-publish builds. Never run publish tasks.
* Extensibility tests register providers globally (`ServiceLoader`). Keep example suites independent of registration
  order, and don't register from inside provider callbacks.

## 10. Resume protocol

1. Read this brief completely.
2. Read `docs/migration-log/S-ext.md` (your main log).
3. Read `docs/migration-log/snapshots/S-ext/LATEST.md` and the files in its *Resume reading list*.
4. `git status` must be clean, and `git log -1` must be the snapshot's commit (or its parent plus the snapshot
   commit). If not, stop and ask the orchestrator under *Requests*.
5. Continue at *Next step*, and nowhere else.

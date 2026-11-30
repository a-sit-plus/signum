# Signum manual: style guide

Extracted on 2026-11-30 from the manual as it stood at `fix/providerizedEnum` (`docs/docs/*.md`). It describes how
the existing manual reads, so that agents edit **in that voice** rather than in their own (DOCS_MIGRATION_PLAN.md
D-10, §7). If this guide and the existing page disagree, the existing page wins. Log the disagreement.

## 1. Voice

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

## 2. Names and typography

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

## 3. Structure conventions

* Module page order: banner images (light/dark) → Maven Central badge → `# Title` → overview bullet list →
  `!!! tip` pointing at the API docs → `## Using it in your Projects` → **extensibility admonition** (§3.3 of the
  plan; added by this migration) → content sections.
* Heading casing: **Title Case** for `#`/`##`/`###` ("Key Design Principles", "Signature Creation", "Using it in
  your Projects"; note the lower-case *it*/*in*/*your*). Keep the existing headings where the topic still exists,
  because anchors are linked from other pages.
* Cross-references use relative Markdown links with anchors (`features.md#supported-algorithms`). Check anchors
  after renaming a heading.

## 4. Admonitions in use (keep this vocabulary)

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

## 5. Spelling

> **Pending user decision (Q-6).** The existing prose is mostly US spelling with `-ize` (serialization ×20+,
> initialization, recognize, behavior, honor), plus a few British `-ise` forms (minimise, customise,
> Organisation). D-10 asks for consistent British English. Two options:
>
> * **A: British `-ise`** (initialise, serialisation, behaviour). Prose "serialisation" will sit next to
>   `kotlinx.serialization`/`Serializer` identifiers.
> * **B: Oxford British `-ize`** (initialize, serialization, but behaviour, colour, licence (noun), centre).
>   Also valid British English, matches the kotlinx/API vocabulary and touches fewer lines.
>
> Until the user decides, agents **must not respell `-ize`/`-ise` words**. They fix only `-or`→`-our`
> (behaviour, honour, favour, colour), `-er`→`-re` (centre), `program`→`programme` (non-software sense only),
> `license`→`licence` (noun), and obvious typos. All of these apply under both options.

Never respell identifiers, library or product names, RFC/spec titles, or quoted text.

## 6. What counts as "light polish" (no logging needed)

* Splitting a sentence longer than ~35 words, or removing a redundant clause.
* Spelling per §5, typos, grammar and punctuation.
* Fixing a fact (stale API name, wrong behaviour) with the smallest wording change that makes it true. The fact
  itself goes in the agent's *API facts* table.
* Replacing a fence with an include, and adding the annotation list.

Everything else counts as a **wording change beyond polish**: rewording correct sentences, reordering sections,
new tone, new jokes, removing jokes, merging or splitting sections, or new section intros longer than two
sentences. Log it as before → after → reason (plan §6).

# K-sup brief: KDoc alignment for `supreme` and `internals`

> This brief is self-contained. If it conflicts with `DOCS_MIGRATION_PLAN.md`, the plan wins: stop, and ask the orchestrator through the *Requests* section of your log.

## 0. Context

* Repository: `/Users/bpruenster/Documents/0000_OSS/signum` (Kotlin Multiplatform crypto library *Signum*).
* Work only in your own git worktree on branch `docs/overhaul-K-sup`, created by the orchestrator from the current
  `docs/overhaul` tip. The library base is `fix/providerizedEnum-review` @ `8ab652651`.
* The documentation migration replaces outdated docs with docs backed by compiled, executed examples. Your part is
  **KDoc only**: comments in the main sources of `supreme` (all of its `*Main` source sets: `commonMain`,
  `androidJvmMain`, `androidMain`, `jvmMain`, `iosMain`) and `internals`.
* You start **after Gate G1** (the orchestrator tells you). The Phase 1 stale-claim lists in
  `docs/migration-log/S-sup.md` and `S-plat.md` exist by then. Use them.
* K-data does the same for the four `indispensable*` modules. You never touch its files, and it never touches yours.

## 1. Goal and definition of done

Every public and protected declaration in your modules' `*Main` sources has KDoc that matches the current code, has
resolving `[links]`, mentions no removed or renamed API, and uses Oxford-spelling British English in prose.

Done means all of these hold, recorded in your log:
1. The comment-only check (§5 step 7) prints nothing.
2. Your modules' dokka unresolved-link count is zero, or each remaining one is listed and explained.
3. The stale-reference grep (§5 step 3) has no unexplained hits in your files.
4. Every public declaration added since `2d0546d72` in your modules has KDoc. Older undocumented declarations are
   listed, not written.
5. Snapshots are committed and the working tree is clean.

## 2. Files

**You own** (the plan's ownership row, verbatim): `| K-sup | — | KDoc in \`supreme/src/*Main/**\`, \`internals/src/*Main/**\` | — |`

Concretely: comment lines in `supreme/src/*Main/**` and `internals/src/*Main/**`.

**You also write:** `docs/migration-log/K-sup.md` (your log) and `docs/migration-log/snapshots/K-sup/**`.

**You may request (via the log):** nothing structural. If a KDoc can't be made true without a code change, log it
under *Defects found*.

**Never touch:**
* any non-comment line of any source file;
* `indispensable*/**` (K-data's), test sources, `internals-test/**`, `cinterop/**`, build files, `settings.gradle.kts`, `buildlogic/**`,
  `.github/**`, `docs/docs/**`, `docs/mkdocs.yml`, `docs/tools/**`, `CHANGELOG.md`, `DOCS_*.md`;
* the user's untracked files: `.codex/`, `repo/`, `review/`, `buildlogic/gradle.properties`, `demoapp/main.json`,
  `demoapp/composeApp/src/jvmMain/kotlin/at/asitplus/cryptotest/App.jvm.kt`, `docs/.cache/`,
  `docs/provider-opening/`, and every `*_PLAN.md` except `DOCS_MIGRATION_PLAN.md`;
* every other plan or review file (`docs/OVERHAUL_PLAN.md`, `mergeplan.md`, `review/**`). Don't read them for guidance.

## 3. Settled inputs (verbatim from the plan)

**D-15:** KDoc is in scope (Phase 5). The same rules apply: it must match current behaviour, every `[link]` must
resolve, there are no references to removed API, and it uses British English in prose.

**§5.5 Phase 5: KDoc (K-data, K-sup).** For every public and protected declaration in the owned `*Main` sources:

* Its KDoc matches the current signature and behaviour (parameters, return type, `suspend`, thrown exceptions vs.
  `KmmResult`).
* `[links]` resolve. Use `dokkaGenerate` output as the oracle, and record every unresolved-link warning in the log
  before and after.
* No references to removed or renamed API (`JwsSigned`, `JsonWebToken`, `EphemeralKey`, the
  `indispensable.asn1` packages, old DSL names, and so on). Build the list from the Phase 1 stale-claim lists and
  the CHANGELOG.
* British English in prose, under the same exemptions as D-10.
* Public declarations **added since 3.24.0** (`git diff 2d0546d72..HEAD`) that have no KDoc get a concise one.
  Older undocumented declarations are only listed in the log, not written.
* Edit only comments. No code changes. Proof: `git diff -U0` contains only comment lines. Add a check script in
  the log.

**G5:** the orchestrator verifies the comment-only diff, re-runs `dokkaGenerate`, and confirms the
unresolved-link count dropped to zero or that the remaining ones are explained.

**Terminology (binding for every page and for KDoc, plan §5.3.1):**
* **semantic class**: what a value means, independent of encoding;
* **representation**: an encoded form;
* **wire model**: a serializable format class (awesn1 models, `JwsRaw`, `CoseBytes`, …);
* **platform type**: JCA/SecKey objects. These are never called representations.

Scope note from §5.3.1: in this release, only `indispensable` and `indispensable-pkix` use the semantic class ↔
representation design with the shared `sourceRepresentation` machinery. JCA and `SecKey` objects are **platform
types**, never representations. Supreme's KDoc must not call them representations.

## 4. Rules

* **D-1:** the source on this branch is the only source of truth. Main sources are authoritative for API, test
  sources for behaviour. Every behavioural statement you write must be backed by code or a test, recorded in the
  *API facts* table of your log (`path:line` or test name).
* **D-10 (spelling):** Oxford spelling in prose: keep `-ize`/`-ization` (`initialize`, `serialization`), but use
  `behaviour`, `colour`, `licence` (noun), `centre`, `analyse`, `defence`, `modelling`. **Never respell identifiers,
  library names, API terms or quoted spec text** (`kotlinx.serialization`, `Serializer`, `initialize()`). Fix
  existing `-ise` forms to `-ize`. Keep the existing tone, and don't rewrite correct KDoc in your own voice.
* **D-16:** never push, publish, tag or change versions. Commit only on `docs/overhaul-K-sup`.
* `InvalidSignature` now lives at `at.asitplus.signum.indispensable.sign.InvalidSignature`. A deprecated typealias
  remains in Supreme (`supreme/src/commonMain/kotlin/at/asitplus/signum/supreme/sign/InvalidSignatureDeprecated.kt`).
  KDoc in Supreme that names `InvalidSignature` must link the Indispensable one.
* No statements about future versions or planned features.

## 5. Steps

1. **Set up and record the baseline.** In your worktree run `git log -1 --oneline` and `git status`, and record
   both. Record the base ref you diff against: `BASE=$(git merge-base HEAD docs/overhaul)`.
   *Done means:* the log has *Status*, the base SHA and a clean `git status`.

2. **Dokka baseline.** Run `./gradlew dokkaGenerate --console=plain > /tmp/K-sup-dokka-before.log 2>&1`. Count the
   unresolved-link warnings for your modules. Dokka 2 reports them as lines containing `Couldn't resolve link`;
   confirm the exact wording in the output, and record the pattern you used. Example:
   `grep -E "Couldn't resolve link" /tmp/K-sup-dokka-before.log | grep -E '(supreme|internals)/' | sort -u > /tmp/K-sup-unresolved-before.txt; wc -l /tmp/K-sup-unresolved-before.txt`.
   If the warnings carry no module path, attribute them by the package or class name in the message
   (`at.asitplus.signum.supreme…`, `at.asitplus.signum.dsl…`, `at.asitplus.signum.ecmath…`, internals packages).
   Note: `internals` is excluded from the published dokka aggregate (root `build.gradle.kts`), so its KDoc has no
   dokka oracle. Check its links by reading.
   *Done means:* the log lists every unresolved link of your modules (or the count plus the file), with the pattern used.

3. **Stale-reference sweep.** Grep comment text in your modules for removed or renamed API:
   ```
   grep -rnE 'JwsSigned|JsonWebToken|EphemeralKey|indispensable\.asn1|supreme\.sign\.InvalidSignature|KmmResult|getOrThrow|PlatformSigningProvider' \
     supreme/src/*Main internals/src/*Main
   ```
   Extend the pattern with every renamed or removed name in `CHANGELOG.md` `## NEXT` and in the Phase 1 stale-claim
   lists (`docs/migration-log/S-sup.md`, `S-plat.md`), including old DSL names. `PlatformSigningProvider` is in the
   pattern only to check that every mention matches the current API. For each hit in a **comment**: rewrite it to the
   current API (verify the API exists at `path:line`), or delete the stale sentence. For `KmmResult`: check whether
   the declaration still returns `KmmResult`; if it now throws or is `suspend`, fix the KDoc. Hits in code are not
   yours. Note them only if they look like defects.
   *Done means:* every comment hit is fixed or explained in the log.

4. **Declaration sweep, file by file.** Process `internals` first, then `supreme` by source set: `commonMain`, `androidJvmMain`,
   `jvmMain`, `androidMain`, `iosMain`. For every public or protected declaration with KDoc, check:
   parameters (names and meaning), return type, `suspend`, thrown exceptions vs. `KmmResult`, behavioural claims
   (verify against code or tests), `[links]`, spelling, and terminology (§3). Fix only what's wrong. Use the
   *API facts* table for every behavioural claim you add or change.
   *Done means:* a file batch is finished; take a snapshot after **each file batch** (one package or ~10 files).

5. **New public declarations without KDoc.** List declarations added since `2d0546d72`:
   ```
   for m in supreme internals; do
     git diff 2d0546d72..HEAD --unified=0 -- "$m/src/*Main/**" \
       | grep -E '^\+\s*(public\s+|protected\s+)?((sealed|data|open|abstract|inline|value|enum|annotation|fun|operator|suspend|override|const|expect|actual)\s+)*(class|interface|object|fun|val|var|typealias)\b' \
       | grep -vE '\b(private|internal)\b'
   done
   ```
   For each one, open the file. If it's public API (not `internal`, not `private`, not in a private or internal
   container) and has no KDoc, write a concise one (one to three sentences, facts verified). Older undocumented
   declarations you meet in step 4 are **only listed** in the log under *Open questions*, heading "Undocumented,
   pre-3.24.0".
   *Done means:* every listed new declaration has KDoc or a log line saying why not (e.g. `override` inheriting docs).

6. **Dokka after.** Re-run step 2 into `/tmp/K-sup-dokka-after.log` and `/tmp/K-sup-unresolved-after.txt`.
   *Done means:* the count is zero, or each remaining entry has an explanation in the log (e.g. a link into another
   module that dokka can't resolve).

7. **Comment-only proof.** Run both checks and paste the commands and their output (it must be empty) into the log:
   ```
   # (a) line-based: changed lines must all be comment lines
   git diff -U0 "$BASE" -- 'supreme/src/*Main/**' 'internals/src/*Main/**' \
     | grep '^[+-]' | grep -vE '^(\+\+\+|---)' \
     | grep -vE '^[+-]\s*(\*|/\*\*|/\*|\*/|//)' \
     | grep -vE '^[+-]\s*$'
   ```
   Edge cases that (a) can't judge: a code line with a trailing `// comment`, a KDoc that starts on a code line, or
   blank lines inside comments. So also run (b), which compares each changed file with all comments removed:
   ```
   cat > /tmp/kdoc_only_check.py <<'PY'
   import re, subprocess, sys
   base = sys.argv[1]
   files = subprocess.run(["git", "diff", "--name-only", base, "--", "supreme/src/*Main/**", "internals/src/*Main/**"],
                          capture_output=True, text=True).stdout.split()
   def strip(src):
       src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)          # block and KDoc comments
       src = re.sub(r"(?m)//[^\n\"]*$", "", src)                 # line comments (not inside simple strings)
       return re.sub(r"\s+", " ", src).strip()
   bad = []
   for f in files:
       old = subprocess.run(["git", "show", f"{base}:{f}"], capture_output=True, text=True).stdout
       new = open(f, encoding="utf-8").read()
       if strip(old) != strip(new):
           bad.append(f)
   print("\n".join(bad))
   sys.exit(1 if bad else 0)
   PY
   python3 -I /tmp/kdoc_only_check.py "$BASE"
   ```
   (b) must print nothing and exit 0. Keep the script outside the repository, and paste its text into your log.
   *Done means:* both (a) and (b) are empty, and recorded.

8. **Compile sanity.** Run
   `./gradlew :internals:compileKotlinJvm :supreme:compileKotlinJvm :supreme:compileKotlinIosSimulatorArm64`
   plus Supreme's Android main compilation (find the exact task with
   `./gradlew :supreme:tasks --all | grep -iE 'compile.*android.*Kotlin'` and record it).
   A comment edit can break compilation, e.g. through an unclosed `/*` in KDoc: Kotlin block comments nest, so
   `roots/*.cer` inside KDoc opens a new comment.
   *Done means:* BUILD SUCCESSFUL is recorded.

9. **Hand over.** Set *Status* to "done, ready for G5" and take the final snapshot.

## 6. Logging and snapshots

Main log `docs/migration-log/K-sup.md`. Append, never rewrite history. Anything not in the log counts as not done,
and claims without evidence are rejected at the gate.
```
# K-sup: KDoc alignment for supreme and internals
## Status            (phase, done / blocked, one line)
## Files touched     (path → why)
## Commands run      (exact command → result: PASS/FAIL + relevant output excerpt)
## Region inventory  (n/a for K-sup)
## API facts         (claim made in KDoc → evidence path:line or test name)
## Stale claims      (file:line → old text → new text / deleted → evidence)
## Catalogue         (n/a for K-sup)
## Wording changes beyond polish (file → before → after → reason)
## Defects found     (symptom → reproducer → suspected location)
## Requests          (to orchestrator / other agent)
## Open questions    (incl. "Undocumented, pre-3.24.0" list)
```

**Snapshots:** after every completed task (each step above; for step 4, after each file batch), write
`docs/migration-log/snapshots/K-sup/<NNN>-<kebab-task>.md` (`NNN` zero-padded and increasing), copy it over
`docs/migration-log/snapshots/K-sup/LATEST.md`, and commit the snapshot together with the work it describes in one
commit `snapshot(K-sup): <NNN> <task>`. Leave the working tree clean after every snapshot. Never snapshot mid-task.
```
# K-sup snapshot <NNN>: <task>
Branch / commit:     <branch> @ <sha of this commit's parent> (+ this commit)
Phase / gate:        <phase>, working towards <gate>
Completed:           <the task just finished, 1–3 lines, with files>
Verified by:         <exact commands run for this task → PASS/FAIL, target(s)>
State of plan:       <checklist of this agent's tasks: [x] done / [ ] open, in order>
Next step:           <the single next action, concrete enough to start without re-reading the sources: file, declaration>
Decisions made:      <non-obvious choices + why (also mirrored in the main log)>
Pending on others:   <requests sent, to whom, status>
Gotchas:             <things that cost time and would cost the next model time too>
Resume reading list: <the minimal files to read to resume>
```

## 7. Stop and escalate when …

* a KDoc can only be made true by changing code: log it under *Defects found*, leave the code alone, and move on;
* a declaration's behaviour is unclear and no test or code path settles it: ask under *Requests*, and don't guess;
* the comment-only check fails and you can't see why;
* you would need to touch a file outside your ownership (e.g. K-sup's modules);
* the base moved (`git merge-base --is-ancestor fix/providerizedEnum-review HEAD` fails), or a fact in the plan no
  longer holds.

## 8. Gotchas

* Kotlin block comments **nest**: `/*` inside KDoc (e.g. a path glob `roots/*.cer`) opens a nested comment and
  breaks compilation. Write `roots/<name>.cer` or use backticks without `/*`.
* Dokka may not resolve links across modules. Explain these instead of "fixing" them with fully qualified names
  that don't exist.
* `@SignumInternals` / `@PublishedApi internal` declarations are not public API for this task.
* `SecretExposure`-guarded APIs (e.g. `exportPrivateKey`) must keep their warning tone in KDoc.
* Many types are interfaces with providers (`ServiceLoader`). The extensibility facts are fixed in plan §2.1. Don't
  claim more or less extensibility in KDoc.
* Platform source sets (`androidMain`, `iosMain`) often carry the richest KDoc (key-store behaviour, StrongBox,
  Secure Enclave, legacy iOS key tags). The review commit `b614594f6` changed iOS legacy-key lookup (restored) and
  Android `initKeyGenSpec` decline and rollback, and `8ab652651` changed iOS rollback. KDoc must describe that code.
* The extensibility facts for Supreme are in plan §2.1: symmetric and asymmetric encryption, HPKE and non-ECDH key
  agreement are **not** provider-extensible; ECDH via `InMemoryKeysProvider` + `UsableECDHPrivateValue` **is**.
* Running `dokkaGenerate` is slow, so run it only in steps 2 and 6.

## 9. Resume protocol

A new or switched model reads, in order: this brief → `docs/migration-log/K-sup.md` →
`docs/migration-log/snapshots/K-sup/LATEST.md` → the files in its *Resume reading list*. Then it checks that
`git status` is clean and that `HEAD` matches the snapshot's commit, and continues at *Next step*, nowhere else.

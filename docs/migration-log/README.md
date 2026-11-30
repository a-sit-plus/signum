# Documentation migration logs

Working records for [DOCS_MIGRATION_PLAN.md](../../DOCS_MIGRATION_PLAN.md). These files are **not** part of the
published manual (mkdocs only builds `docs/docs/`).

## Index

| File | Owner | Contents |
|------|-------|----------|
| [../../DOCS_ORCHESTRATOR_BRIEF.md](../../DOCS_ORCHESTRATOR_BRIEF.md) | user → orchestrator | How to run the plan: state, pre-flight, phase procedure, verification, escalation |
| [STYLE_GUIDE.md](STYLE_GUIDE.md) | orchestrator | Voice, typography, admonitions, spelling, what counts as polish |
| [00-infra.md](00-infra.md) | orchestrator | Phase 0: baseline, TestBalloon filter spike, Gradle/CI wiring, exact commands |
| `<agent-id>.md` | each agent | Main log (template below) |
| `snapshots/<agent-id>/NNN-*.md`, `LATEST.md` | each agent | Resume points after every completed task (plan §6.1) |
| (catalogues) | orchestrator | Settled in DOCS_MIGRATION_PLAN.md §5.1 (examples) and §5.1.1 (general-docs snippets) |
| `STYLE_DEVIATIONS.md` | orchestrator (G6) | All wording changes beyond polish, for user review |
| `DEFECTS.md` | orchestrator (G6) | Library defects found while writing examples |
| `changelog-vet.md`, `changelog.patch` | X-log | CHANGELOG vetting (plan §5.7) |

## Agent IDs

`orchestrator`, `A-asn1`, `S-core`, `S-pkix`, `S-josef`, `S-cosef`, `S-sup`, `S-plat`, `S-ext`, `F-front`,
`K-data`, `K-sup`, `X-app`, `X-log`.

## Main log template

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

## Snapshot template (plan §6.1)

```
# <agent-id> snapshot <NNN>: <task>
Branch / commit:     <branch> @ <sha of this commit's parent> (+ this commit)
Phase / gate:        <phase>, working towards <gate>
Completed:           <the task just finished, 1–3 lines, with files>
Verified by:         <exact commands run for this task → PASS/FAIL, target(s)>
State of plan:       <checklist of this agent's tasks: [x] done / [ ] open, in order>
Next step:           <the single next action, concrete enough to start without re-reading the sources>
Decisions made:      <non-obvious choices + why>
Pending on others:   <requests sent, to whom, status>
Gotchas:             <things that cost time and would cost the next model time too>
Resume reading list: <the minimal files to read to resume>
```

## Gate checklist

| Gate | Criterion (plan section) | Status |
|------|--------------------------|--------|
| G0 | Docs mode filters correctly on JVM, iOS simulator, pixelAVD; checker and CI wiring in place (§5.0) | **met 2026-11-30** ([Phase 0 evidence](00-infra.md), [preflight](snapshots/orchestrator/020-preflight.md)); GitHub execution pending |
| G1 | Inventories vetted (≥ 20 % evidence spot-check), `not feasible` flags resolved with the user (§5.1) | **met 2026-11-30** ([G1 review](snapshots/orchestrator/024-g1-and-web-example.md)) |
| G2 | `./gradlew docsExamples` green on all declared targets from clean (§5.2) | in progress |
| G3 | Module pages: strict mkdocs build, checker strict for module pages (§5.3) | open |
| G4 | Front pages, README; checker strict repo-wide (§5.4) | open |
| G5 | KDoc: comment-only diff, unresolved dokka links explained or zero (§5.5) | open |
| G6 | Integration on macOS, fact re-verification, deviations and defects compiled (§5.8) | open |

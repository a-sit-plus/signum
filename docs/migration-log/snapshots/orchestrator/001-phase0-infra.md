# orchestrator snapshot 001: Phase 0 (infrastructure, spike, baseline)
Branch / commit:     docs/overhaul @ 62258f5c8 (+ this commit "snapshot(orchestrator): 001 phase0-infra")
Phase / gate:        Phase 0 done, G0 met; next: Phase 1 (sweep + catalogue), working towards G1
Completed:           Docs-mode wiring (buildlogic DocsExamples.kt + SignumConventionsPlugin hook), root tasks
                     docsExamples/syncReadmeSnippets/checkDocsSnippets, docs/tools/check_docs_snippets.py, mkdocs.yml
                     (annotate, tabbed, snippets base_path/check_paths), docs-check.yml + publish workflows gated on a
                     Linux/KVM pixelAVD job, STYLE_GUIDE.md, migration-log README, 00-infra.md, plan §3.3 note + Q-6.
Verified by:         See 00-infra.md "Commands run" #3–#13. Positive and negative filter proofs PASS on JVM,
                     iosSimulatorArm64 and pixelAVD; full `./gradlew mkDocsBuild` runs examples on all three targets
                     and the checker (107 expected violations, report-only). mkdocs --strict fails only on the 2
                     pre-existing dead dokka links in indispensable-asn1.md (baseline).
State of plan:       [x] Phase 0  [ ] Q-6 spelling decision (user)  [ ] Phase 1 launch: A-asn1, S-core, S-pkix,
                     S-josef, S-cosef, S-sup, S-plat, S-ext (sweep+catalogue), X-app, X-log  [ ] G1 vetting
                     [ ] G1 user catalogue approval  [ ] Phase 2 … G6
Next step:           Create worktree branches docs/overhaul-<agent-id> off docs/overhaul HEAD and launch the ten
                     Phase 1 agents with briefs = plan §1, §3, §5.1 (+ §5.6 for X-app, §5.7 for X-log), §6, §6.1, §7
                     and STYLE_GUIDE.md; they write docs/migration-log/<agent-id>.md and snapshots, no page edits.
Decisions made:      No separate plugin id; alias tasks + docs-mode filter instead of cloned test tasks; checker
                     reports per fence; CI split Linux(pixelAVD)→macOS(docs); mkdocs-material pin stays 9.5.40.
Pending on others:   User: Q-6 (spelling variant); OK to install actionlint (optional).
Gotchas:             TestBalloon patterns need trailing `*`; selection is by `package` declaration, not directory;
                     restart the Gradle daemon with the mkdocs venv active (or set MKDOCS); docs mode cannot be
                     combined with plain test tasks; InfraProbeExample must be deleted at G2.
Resume reading list: DOCS_MIGRATION_PLAN.md (§1, §3.3 note, §4, §5.1, §8), docs/migration-log/README.md,
                     docs/migration-log/00-infra.md, docs/migration-log/STYLE_GUIDE.md,
                     buildlogic/src/main/kotlin/at/asitplus/gradle/DocsExamples.kt

# Orchestrator snapshot 027: G3 and G4 met; user-facing docs complete

Branch / commit: `docs/overhaul` @ `d5bf5a4b1` (+ this snapshot)

Phase / gate: G3 and G4 met. Remaining: Phase 5 (KDoc, G5) and G6 integration (CI first run, showcase-app workflow, STYLE_DEVIATIONS review).

Completed: Phase 3 module pages merged (`d2b5c2030`) and integrated (`e1fe654f0`: nav adds Indispensable PKIX and "ASN.1 (awesn1)", cross-page anchors, D-11 coordinates, Enumerable row, PKIX link from COSE). Phase 4 front pages and README merged (`d5bf5a4b1`): examples.md E1–E11 and E14 walkthroughs with all anchors, index.md, features.md (heading "Signum vs. cryptography-kotlin" cross-referencing E14), minimal README with the generated `readme-slice`.

Verified by: `mkdocs build --strict` on the merged tree (existing Dokka output, copied CHANGELOG) — PASS, no warnings, no missing-anchor notices. `python3 -I docs/tools/check_docs_snippets.py --strict` — 184 regions, 184 referenced, 0 violations. Warden sweep — only "Warden Supreme" remains. Examples: G2 run (snapshot 026); A-asn1's reworked seam regions afterwards green on JVM, iOS simulator and pixelAVD.

State of plan: [x] G0 [x] G1 [x] G2 [x] G3 [x] G4 [ ] G5 KDoc [ ] G6 integration.

Decisions made: Kept `indispensable.md`'s "ASN.1 Engine Addons" section, reframed via source representations (supersedes A-asn1's removal request). Per the user, planning files (`DOCS_MIGRATION_PLAN.md`, `DOCS_ORCHESTRATOR_BRIEF.md`, `docs/migration-log/`) are removed from git after this snapshot and kept locally (listed in `.git/info/exclude`).

Open for later: KDoc (K-data, K-sup); first GitHub run of the docs workflows (Q-1); showcase-app CI workflow with `ARCHS=arm64 ONLY_ACTIVE_ARCH=NO` (X-app request); Q-4 missing main-branch CI ports; Q-11 actionlint findings; STYLE_DEVIATIONS review (Q-5); F-front notes (cryptography-kotlin docs 404s, extension count wording, no PKIX logo asset).

Resume reading list: this snapshot; the local (untracked) migration log and plan.

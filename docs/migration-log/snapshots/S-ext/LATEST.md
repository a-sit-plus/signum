# S-ext snapshot 007: retention wording and KDF claim fix
Branch / commit: docs/overhaul-S-ext @ ec7240f63 (+ this commit)
Phase / gate: Phase 3, working towards G3
Completed: S6 retention sentence aligned to wire-model wording; E13 and PKIX annotations softened; KDF fallback claim verified in NotQuiteSweetSpi.kt:38-70 and reworded.
Verified by: mkdocs build --strict (only indispensable-asn1.md warnings, not mine); check_docs_snippets.py (no violations in extensibility.md).
State of plan: [x] representations section [x] page rewrite [ ] G3 review
Next step: address G3 feedback; F-front must provide examples.md anchors #bring-your-own-signature-scheme and #signum-on-the-web-with-cryptography-kotlin and use ck-* regions.
Decisions made: matrix omits the dispatch-evidence column; old DER-template fences became prose (no regions exist).
Pending on others: F-front anchors/ck regions.
Gotchas: expand region ids to path:id includes with a script.
Resume reading list: docs/migration-log/S-ext.md

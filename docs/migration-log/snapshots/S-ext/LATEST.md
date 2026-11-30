# S-ext snapshot 006: extensibility.md rewrite (Phase 3)
Branch / commit: docs/overhaul-S-ext @ fe78f9cef (+ this commit)
Phase / gate: Phase 3, working towards G3
Completed: full rewrite of docs/docs/extensibility.md (what can be extended, current limitations, registration, representations, providers, tabs, DSL); representations section committed first in fe78f9cef.
Verified by: mkdocs build --strict (only indispensable-asn1.md warnings, not mine); check_docs_snippets.py (no violations in extensibility.md).
State of plan: [x] representations section [x] page rewrite [ ] G3 review
Next step: address G3 feedback; F-front must provide examples.md anchors #bring-your-own-signature-scheme and #signum-on-the-web-with-cryptography-kotlin and use ck-* regions.
Decisions made: matrix omits the dispatch-evidence column; old DER-template fences became prose (no regions exist).
Pending on others: F-front anchors/ck regions.
Gotchas: expand region ids to path:id includes with a script.
Resume reading list: docs/migration-log/S-ext.md

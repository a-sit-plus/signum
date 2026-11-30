# S-josef snapshot 006: page rewrite
Branch / commit:     docs/overhaul-S-josef @ parent of this commit (+ this commit)
Phase / gate:        Phase 3, working towards G3
Completed:           `docs/docs/indispensable-josef.md` rewritten in place: all fences are includes or inline; stale claims fixed; JWE scope, semantic-types table, extensibility admonition and Migration section written. Log updated.
Verified by:         `mkdocs build --strict` (only pre-existing indispensable-asn1.md dokka-link warnings; josef page clean, anchor INFOs for pages not yet landed) PASS; `python3 -I docs/tools/check_docs_snippets.py | grep indispensable-josef.md` no violations; remaining "region not used" only for E4-E6 regions awaiting `examples.md`.
State of plan:       [x] Phase 1 [x] Phase 2 [x] Phase 3 page [ ] G3 review fixes
Next step:           Address G3 review comments; once F-front lands E4-E6 on `examples.md`, confirm anchors `#issue-and-verify-a-jwt`, `#multi-signer-jws`, `#jwks-and-key-rotation`.
Decisions made:      Migration moved to page end; targets sentence replaced per `indispensableTargets()`; admonition `<what>` generic.
Pending on others:   F-front: examples.md E4-E6 + anchors; S-core: `indispensable.md#semantic-types-and-representations`; S-ext: `extensibility.md#current-limitations`.
Gotchas:             Signing-input `text` fence had to become inline code (checker rejects verbatim fences).
Resume reading list: docs/docs/indispensable-josef.md, docs/migration-log/S-josef.md

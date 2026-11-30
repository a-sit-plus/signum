# S-cosef snapshot 003: phase 3 page
Branch / commit:     docs/overhaul-S-cosef @ parent of this commit (+ this commit)
Phase / gate:        Phase 3 complete, working towards G3
Completed:           `docs/docs/indispensable-cosef.md` rewritten with 11 include fences and annotations; Gradle fence replaced by inline coordinate; log updated.
Verified by:         `mkdocs build --strict` -> only 2 `indispensable-asn1.md` warnings (not mine); `check_docs_snippets.py` -> no violations for the page (E7/E8 regions unused until F-front's examples.md).
State of plan:       [x] request :supreme [x] Phase 1 [x] Phase 2 [x] Phase 3 page
Next step:           none; wait for G3. At integration: link `indispensable-pkix.md` in the x5chain warning; ensure anchors exist (see log "Phase 3").
Decisions made:      E7/E8 walkthroughs live on examples.md (F-front); Mac0 note says no constant-time comparison exists in Signum.
Pending on others:   F-front anchors `#cose_sign1-as-a-cwt`, `#cose_mac0`, `#bring-your-own-signature-scheme`; S-ext `#current-limitations`; S-core `#semantic-types-and-representations`.
Gotchas:             Missing anchors only log INFO in mkdocs; missing pages are warnings.
Resume reading list: docs/migration-log/S-cosef.md (Phase 3 section), the page.

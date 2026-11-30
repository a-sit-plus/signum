# orchestrator snapshot 009: semantic-vs-representation outline settled (§5.3.1), optional E13
Branch / commit:     docs/overhaul @ 0a49619b0 (+ this commit "snapshot(orchestrator): 009 semantic-outline")
Phase / gate:        Phase 0 done (G0 met); pre-handover design with the user; working towards Phase 1 launch
Completed:           Plan §5.3.1: binding terminology (semantic class / representation / wire model / platform type),
                     binding scope (only indispensable + indispensable-pkix use the sourceRepresentation machinery in
                     this release; JOSE/COSE stated plainly as not yet, no version promise), statements S1–S17 with
                     evidence and snippet mapping, index summary, per-module table rule. New optional example E13
                     (reduced custom representation inspired by test-only J509): under 100 LoC, public API only (no
                     @SignumInternals), all three targets, otherwise dropped at G1.
Verified by:         Encodable.kt (SourceRepresentationStorage single slot; decodeFrom sets it and throws
                     ImplementationError on same-type reuse; encodeTo returns the retained model if the type matches);
                     X509Representations.kt:67-98; Signature.kt:50 presentAndEquals shortcut; JcaExtensions.kt has no
                     decodeFrom; josef/cosef SourceRepresentationIsolationTest ("… decoding does not write
                     representation storage"); pkix PkixEncodingTest/J509Test names; J509.kt has 229 LoC with a file-level
                     @SignumInternals opt-in (ServiceLoader.UnknownShim carriers).
State of plan:       [x] Phase 0  [x] Q-6..Q-9  [x] E1–E11 (+E13 optional)  [x] D-17/D-18 + §2.1  [x] §5.1.1
                     [x] §5.3.1  [ ] awesn1 notice page (tone + parity approach)  [ ] feature-matrix rows
                     [ ] handover briefs / orchestrator brief for GPT-6.2 sol  [ ] Phase 1 … G6
Next step:           Propose the awesn1 notice page: structure, tone sample sentences, parity-table method, seam snippets.
Decisions made:      User: terminology defaults; JOSE/COSE scope wording; J509 not in the docs, reduced variant optional.
Pending on others:   none
Gotchas:             Internal roadmap (JOSE/COSE partial adoption later) is background only and must not appear in the docs.
Resume reading list: DOCS_MIGRATION_PLAN.md (§1, §2.1, §5.1, §5.1.1, §5.3.1, §8), this snapshot

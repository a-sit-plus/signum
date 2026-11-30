# S-plat snapshot 005: phase3-blocks
Branch / commit:     docs/overhaul-S-plat @ parent (+ this commit)
Phase / gate:        Phase 3, blocks delivered
Completed:           docs/migration-log/S-plat-sections.md: A1 mobile init (prose), A2 keygen tabs, A3a/A3b load/delete tabs, A4 attestation tabs, A5 platform ECDH tabs (for S-sup), B1 iOS tab (for S-core). Same file holds both parts.
Verified by:         blocks pasted into a temporary docs/docs page and checked with python3 -I docs/tools/check_docs_snippets.py: no fence or annotation violation (temp page removed)
State of plan:       [x] Phase 1 [x] Phase 2 [x] Phase 3 blocks [ ] S-sup / S-core confirm merge
Next step:           Wait for S-sup / S-core merge confirmation; fix reported wording issues only
Decisions made:      include paths are base_path-relative (at/asitplus/...); tabs "Android"/"iOS" meant to join S-sup's JVM tab group
Pending on others:   S-sup merges Part A, S-core merges Part B
Gotchas:             macOS sed -i needs different syntax; use perl
Resume reading list: docs/migration-log/S-plat-sections.md

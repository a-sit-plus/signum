# S-pkix snapshot 003: semantic representations
Branch / commit:     docs/overhaul-S-pkix @ beacc843b (+ this commit)
Phase / gate:        Phase 1, working towards G1
Completed:           Added the PKIX semantic type to ASN.1 representation table and source-retention evidence to docs/migration-log/S-pkix.md.
Verified by:         Source reads of PKIX/core interfaces and common PkixEncodingTest, SignumDerTest, UnknownPkixValueTest → PASS; no Gradle/device commands.
State of plan:       [x] capability inventory; [x] stale-claim list; [x] semantic types ↔ representations; [ ] catalogue check; [ ] G1 review
Next step:           Check E1–E3 and each pkix-* item against source/test evidence, explicitly flagging target/fixture blockers; snapshot 004.
Decisions made:      Retention is stated for decoded ASN.1-backed values; construction starts with no source as asserted by PkixEncodingTest. Trust/validation objects have no representation and are marked N/A.
Pending on others:   Existing page-owner requests and commonTest :supreme dependency request remain pending.
Gotchas:             The J509 JSON model is test-only and excluded from the docs/table. Do not conflate it with a supported semantic representation.
Resume reading list: docs/migration-log/briefs/S-pkix.md §§3,5,7; docs/migration-log/S-pkix.md; DOCS_MIGRATION_PLAN.md §§5.3.1,5.1.1; indispensable-pkix/src/commonTest/kotlin/PkixEncodingTest.kt.

# A-asn1 snapshot 001 — comparison sources

**Branch / commit** `docs/overhaul-A-asn1` @ `aa8667a5dcb2f2f7eaa8067f847fdaf7cf92b55e` (+ this commit)

**Phase / gate** Phase 1, working towards G1. Paused for the requested worker restart.

**Completed** Prepared the tag sources, old page and six pinned awesn1 source archives. Recorded provenance, candidate published anchors, Maven evidence and initial file pointers in `docs/migration-log/A-asn1.md`.

**Verified by** `git rev-parse 3.26.0^{}`, `git ls-tree -r --name-only 3.26.0 -- indispensable-asn1/src indispensable-oids/src`, `git show "3.26.0:$source_file"`, `unzip -qo "$jar[1]" -d "/private/tmp/signum-A-asn1-audit/new/$module"`, `shasum "$jar[1]"` and `curl -fsSL` commands in the log all passed on the completed attempts.

**State of plan**

- [x] Read brief, referenced plan sections and style guide.
- [x] Prepare versioned comparison sources and release page.
- [ ] Inventory all shipped public declarations.
- [ ] Map declarations and verify anchors. Escalate any parity gaps.
- [ ] Classify stale claims and file removal requests.
- [ ] Verify the three catalogue entries with source and test evidence.
- [ ] Send Phase 1 findings and await G1.
- [ ] Implement and run seam examples after G1.
- [ ] Rewrite and verify the page after G2.

**Next step** Inventory public declarations at tag 3.26.0. Start with the extracted files under `/private/tmp/signum-A-asn1-audit/old/` and obtain the official `indispensable-oids-3.26.0-sources.jar` from Maven Central for generated OIDs. Record file, declaration, and source line in `docs/migration-log/A-asn1.md`. Include the tracked Android/JVM JCA extensions.

**Decisions made** Use the pinned root KMP source archives for API comparison and published HTML for anchor verification. The tagged OIDs Gradle script identifies generated sources, so the tracked source tree alone is insufficient for the shipped inventory.

**Pending on others** Worker restart requested. No G1 decision requested at this preparation checkpoint.

**Gotchas** The attached checkout needs narrowly scoped escalation for writes and commits. In zsh, use `source_file` for the extraction loop because `path` controls command lookup. If temporary inputs are gone after restart, recreate them using the extraction commands in the log.

**Resume reading list** `docs/migration-log/briefs/A-asn1.md`, `docs/migration-log/A-asn1.md`, plan §§5.1, 5.1.1, 5.3.2 and 6.1, and the extracted release sources.

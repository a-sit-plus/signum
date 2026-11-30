# A-asn1 snapshot 002 — Phase 1 audit checkpoint

**Branch / commit** `docs/overhaul-A-asn1` @ pending this commit

**Phase / gate** Phase 1, G1 not ready: exhaustive declaration map remains incomplete; builder seam is source-level feasible.

**Completed** Retrieved the 3.26.0 indispensable-oids sources JAR (including generated OID declarations); confirmed awesn1 0.10.1 capability families; checked Signum TLV/DER, `Signum.Der`, and source-level public-key builder feasibility; documented stale-page dispositions and page-owner removal requests in `docs/migration-log/A-asn1.md`.

**Verified by** `curl` + `unzip` of Maven Central's `indispensable-oids-3.26.0-sources.jar`; source inspection of the six 0.10.1 source archives; `X509Representations.kt`, `TbsCertificateEncodingTest.kt` and `Signum.kt` references recorded in the log; tracked text search of README and assigned docs.

**State of plan**

- [x] Read assigned inputs and preserve prior snapshot.
- [x] Prepare pinned artifacts and obtain generated OID sources.
- [ ] Enumerate and map every public declaration and overload.
- [ ] Finalize builder-integration feasibility.
- [x] Record old-page stale-claim inventory.
- [x] File cross-page removal requests in log; no other owner's page edited.
- [ ] Send completed G1 findings and await orchestrator review.
- [ ] Phase 2 and Phase 3 not started; no examples/page edits, Gradle or device builds.

**Requests** Assign owners for `examples.md` and `features.md`; Phase 2 to compile/assert the builder expression that embeds the Signum public key representation.

**Next step** Complete declaration-level API list from tag sources and generated OID archive, map each to 0.10.1 with evidence and published docs anchor; then replace this checkpoint with G1-ready snapshot.

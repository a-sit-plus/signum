# A-asn1 snapshot 003 — Phase 1 parity audit

**Branch / commit** `docs/overhaul-A-asn1` @ pending this commit

**Phase / gate** Phase 1 audit complete; G1 blocked pending disposition of three dropped generic utility declarations (`Enumerable`, `Enumeration<T>`, `Enumeration.entries`).

**Completed** Compared all 629 unique declarations (630 PSI inventory rows including one duplicate) in the old inventory against awesn1 0.10.1 by source group; compared all 2,759 generated OID values by numeric OID. Results: 2,737 same name/value, 22 renamed by OID, no missing values. Recorded feature groups, evidence, official published anchors, the 22 OID renames, stale claims, page-removal requests and builder seam feasibility in `docs/migration-log/A-asn1.md`.

**Definite loss** Old `indispensable-asn1` also exported generic `Enumerable` and `Enumeration<T>` (three declarations including `entries`); no awesn1 equivalent exists. This is outside the ASN.1 engine capability set but is an artifact-level API break, so G1 is blocked pending review.

**Builder seam** Use `+ publicKey.asn1.toTlv()`, which supplies an `Asn1Element` to the valid builder overload. `SubjectPublicKeyInfo` does not implement `Asn1Encodable`. Behavioural compilation/assertion remains Phase 2.

**State of plan**

- [x] Complete declaration and OID parity audit with source evidence and published docs anchors.
- [x] Record stale claims and cross-page removal requests; no other pages edited.
- [x] Confirm builder seam source-level feasibility.
- [ ] Obtain orchestrator/user disposition of the dropped generic utility API before G1.
- [ ] Phase 2 examples and Phase 3 page rewrite not started.

**Verification** Inventory counts and OID statuses read directly from `/private/tmp/signum-A-asn1-audit/{old-public-declarations,new-public-declarations,oid-parity}.tsv`; source archives and hashes recorded in snapshot 001 and the migration log. No builds or tests were run. No push.

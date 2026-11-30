# orchestrator snapshot 010: awesn1 notice page spec settled (§5.3.2)
Branch / commit:     docs/overhaul @ 5cee92b66 (+ this commit "snapshot(orchestrator): 010 awesn1-page")
Phase / gate:        Phase 0 done (G0 met); pre-handover design with the user; working towards Phase 1 launch
Completed:           Plan §5.3.2: facts, 6-part structure, approved tone samples, feature-comparison method (3.26.0
                     public declarations vs. awesn1 0.10.1 source jars from the Gradle cache), nav label
                     "ASN.1 (awesn1)". User: docs say to swap coordinates; Maven relocation is out of scope.
Verified by:         git ls-tree 3.26.0 (indispensable-asn1: 18 files; indispensable-oids present in 3.26.0 settings);
                     indispensable/build.gradle.kts:82-84 api(awesn1 crypto/oids/kxs-io); no relocation publication
                     in build logic; awesn1 0.10.1 *-sources.jar in ~/.gradle cache; local ../awesn1 is 0.11.0-SNAPSHOT
                     (newest tag 0.9.0); awesn1 docs nav includes hardening.md.
State of plan:       [x] Phase 0  [x] Q-6..Q-9  [x] E1–E11 (+E13 optional)  [x] D-17/D-18 + §2.1  [x] §5.1.1
                     [x] §5.3.1  [x] §5.3.2  [ ] feature-matrix rows  [ ] orchestrator handover brief  [ ] Phase 1 … G6
Next step:           Propose the feature-matrix (features.md) rows and columns, built from §2.1 and the source.
Decisions made:      User: swap coordinates in the docs, no relocation.
Pending on others:   none
Gotchas:             Don't compare against the local awesn1 checkout. Use the 0.10.1 jars.
Resume reading list: DOCS_MIGRATION_PLAN.md (§1, §2.1, §5.1, §5.1.1, §5.3.1, §5.3.2, §8), this snapshot

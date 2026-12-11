# Name-Matching Corpora

`corpora.tar.gz` holds unmodified files from two third-party repositories, used by the JVM tests in
`at.asitplus.signum.indispensable.pki.nameprep` to test Signum's distinguished-name parsing and matching against an
RFC 4518 oracle (ICU4J's `RFC4518_LDAP_CI` profile).

| Directory in the tarball | Source | Commit | Licence |
|---|---|---|---|
| `boringssl/` | <https://github.com/google/boringssl> | `df4897da95e3951167c49fc6969b263fe42baad0` | Apache-2.0 (`boringssl/LICENSE`) |
| `openssl-fuzz-corpora/` | <https://github.com/openssl/fuzz-corpora> | `9f780c2b4b8e96cdcf17792f3d6ade354cccb04a` | Apache-2.0 (`openssl-fuzz-corpora/LICENSE.txt`) |

From BoringSSL: `fuzz/cert_corpus`, the three `fuzz/verify_name_match_*_corpus` directories and
`pki/testdata/verify_name_match_unittest/names`. From OpenSSL's fuzz corpora: `x509`.

The tarball is generated, not edited: change a commit in `indispensable/build.gradle.kts` and run
`./gradlew :indispensable:refreshNameCorpora`. That task needs `sh`, `git` and network access, so it is for
maintainers only and never part of a normal build. Its output is reproducible: the same commits give the same bytes.

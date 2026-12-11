# Name-Matching Corpora

`corpora.zip` holds unmodified files from two third-party repositories. The JVM tests in
`at.asitplus.signum.indispensable.pki.nameprep` use them as input names: real certificates, fuzzer seeds and
BoringSSL's hand-written name vectors.

| Directory in the zip | Source | Commit | Licence |
|---|---|---|---|
| `boringssl/` | <https://github.com/google/boringssl> | `df4897da95e3951167c49fc6969b263fe42baad0` | Apache-2.0 (`boringssl/LICENSE`) |
| `openssl-fuzz-corpora/` | <https://github.com/openssl/fuzz-corpora> | `9f780c2b4b8e96cdcf17792f3d6ade354cccb04a` | Apache-2.0 (`openssl-fuzz-corpora/LICENSE.txt`) |

From BoringSSL: `fuzz/cert_corpus`, `fuzz/verify_name_match_normalizename_fuzzer_corpus` and
`pki/testdata/verify_name_match_unittest/names`. From OpenSSL's fuzz corpora: `x509`.

## Refreshing

Change the commits above, then rebuild the zip from an empty directory:

```shell
git clone https://github.com/google/boringssl && git -C boringssl checkout <commit>
git clone https://github.com/openssl/fuzz-corpora && git -C fuzz-corpora checkout <commit>
mkdir -p corpora/boringssl/fuzz corpora/boringssl/pki/testdata/verify_name_match_unittest corpora/openssl-fuzz-corpora
cp boringssl/LICENSE corpora/boringssl/
cp -r boringssl/fuzz/cert_corpus boringssl/fuzz/verify_name_match_normalizename_fuzzer_corpus corpora/boringssl/fuzz/
cp -r boringssl/pki/testdata/verify_name_match_unittest/names corpora/boringssl/pki/testdata/verify_name_match_unittest/
cp -r fuzz-corpora/x509 fuzz-corpora/LICENSE.txt corpora/openssl-fuzz-corpora/
(cd corpora && zip -qrX ../corpora.zip .)
```

# S-josef Phase 1 — capability inventory

Source set prefixes below are `indispensable-josef/src/<set>/kotlin/at/asitplus/signum/indispensable/josef/`.
`commonTest` is shared by JVM, iOS simulator and Android device through the KMP source-set tree; `jvmTest` covers JVM only.

| Public capability | Exercising tests and evidence | Targets evidenced |
|---|---|---|
| JWK model serialization, EC/RSA thumbprints (including metadata-independent RFC 7638 vector), RSA unsigned integer encoding | `commonTest/JsonWebKeyTest.kt:29-84`; curve mapping and unsupported curves `commonTest/JwkCurveTest.kt:19-40` | common targets |
| JWK mappings, key IDs, symmetric/public/private conversions | `jvmTest/JwkTest.kt` and `jvmTest/JsonWebKeyJvmTest.kt`; JVM-only key conversion evidence | JVM |
| JWK thumbprint URI and DID key interoperability | `jvmTest/ConversionTest.kt`; `jvmTest/JwsCompactVectorTest.kt:20-31` | JVM |
| JOSE algorithm identifiers, enumeration, JSON serialization and conversion to/from Signum algorithms | `commonTest/JwsAlgorithmConversionsTest.kt:42-66`; `commonTest/JweAlgorithmConversionsTest.kt:57-78`; `commonTest/JwsAlgorithmTest.kt` | common targets |
| Raw JWS compact/flattened/general decoding, encoding, byte preservation, conversions and typed views | `commonTest/JwsSerializationTest.kt`; `commonTest/JwsCustomHeaderTest.kt`; `commonTest/JwsGeneralTypedTest.kt`; `commonTest/JwsTypedTest.kt`; `commonTest/JwsHeaderPartsTest.kt`; `commonTest/JwsHeaderWrappedTest.kt` | common targets |
| JWS signing compact/flattened/general; typed serializers, custom header/payload serializer use, header placement and dispatch | `jvmTest/JwsSignerTest.kt:45-250`; `jvmTest/JwsJvmTest.kt:26-78` | JVM only (uses Supreme dependency only in jvmTest) |
| JWS verification, unprotected-header edits remain valid; protected header, payload, signature and key tampering fail | `jvmTest/JwsVerifierTest.kt:38-186`; compact external vector `jvmTest/JwsCompactVectorTest.kt:20-31` | JVM only |
| JWE algorithm identifier conversions | `commonTest/JweAlgorithmConversionsTest.kt:57-78` | common targets |
| JWE compact parsing, retained protected header and interop | `jvmTest/JweEncryptedTest.kt` | JVM only; cryptographic interop test also uses Nimbus |
| JWT standard claims and NumericDate serialization | `commonTest/NumericDateTest.kt`; verification `jvmTest/NumericDateVerificationTest.kt:20-37` | common claims; verification JVM only |
| Source-representation isolation for JOSE algorithm codecs | `jvmTest/SourceRepresentationIsolationTest.kt:20-84` | JVM only |
| JWKS model (`keys` collection) | Declaration `commonMain/JsonWebKeySet.kt:11-15`; no dedicated behavioural test found in the complete Josef common/JVM test-file inventory | API common; behavior not independently tested |

This inventory reflects existing tests only; it does not imply that JVM-only signer tests satisfy the planned three-target examples. The `:supreme` dependency is currently confined to `jvmTest` (`indispensable-josef/build.gradle.kts:27-32`).

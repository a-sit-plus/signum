# S-josef Phase 1 — semantic types and representations

| Semantic type | JOSE representation(s) | Retains source? | Evidence |
|---|---|---|---|
| `JsonWebKey` | JWK JSON object / `JsonWebKeySet.keys` member | No | `JsonWebKey.kt:38-...`; `JsonWebKeySet.kt:11-15`; `SourceRepresentationIsolationTest.kt:31-34,77-84` verifies JOSE JSON algorithm decoding does not write source storage. |
| Signum `PublicKey` / `PrivateKey` | `JsonWebKey`; mapping to/from JWK supports built-in key families and rejects external curves | No | `JsonWebKey.kt:297-323,404-429,439-457`; source slot isolation is a separate property from JWK `keyId`. |
| Signum `SymmetricKey` | JWK `oct` (`k`) representation | No | `JsonWebKey.kt:365-399,432-436`; secret JWK should not be included in a public JWKS. |
| Semantic JWS payload, custom header, signature | `JwsCompact` / `JwsFlattened` / `JwsGeneral` typed views | No source-slot retention; view retains its raw wire value | `JwsTyped.kt:6-18`; `SourceRepresentationIsolationTest.kt:31-34`. |
| Received JWS wire value | `JwsCompact.Raw`, `JwsFlattened.Raw`, `JwsGeneral.Raw` and per-signature `SignatureElement` | Keeps original JOSE wire bytes in its own raw fields, not the semantic source slot | `JwsRaw.kt:22-...`; `jvmTest/JwsVerifierTest.kt:38-186`; `commonTest/JwsSerializationTest.kt`. |
| JWE header / encrypted value | `JweHeader`, `JweEncrypted` compact five-part representation | No semantic source slot; JWE model retains received protected-header bytes | `JweEncrypted.kt:16-90`; `JweHeader.kt:163-188`; `jvmTest/JweEncryptedTest.kt`. |
| JWT claims | Application payload implementing `JwtPayload`; encoded as JWS payload JSON | No | `JwtPayload.kt:22-106`; `NumericDateTest.kt`. |

S5/S13 apply: JOSE decoding does not retain/write a semantic source representation. S14 is distinct: received JWS and JWE wire models preserve their own cryptographically significant bytes for round-trip and verification behavior.

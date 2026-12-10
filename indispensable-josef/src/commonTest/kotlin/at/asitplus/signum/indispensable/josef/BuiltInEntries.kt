package at.asitplus.signum.indispensable.josef

// Test-only lists of the built-in JOSE values. The library does not enumerate JOSE identifiers (providers add
// signature algorithms), so tests that iterate over the built-ins use these.

/** The built-in ECDSA JWS algorithms. */
internal val JwsAlgorithm.Signature.EC.Companion.entries: Set<JwsAlgorithm.Signature.EC>
    get() = linkedSetOf(JwsAlgorithm.Signature.EC.ES256, JwsAlgorithm.Signature.EC.ES384, JwsAlgorithm.Signature.EC.ES512)

/** The built-in RSA JWS algorithms, including `RS1`. */
internal val JwsAlgorithm.Signature.RSA.Companion.entries: Set<JwsAlgorithm.Signature.RSA>
    get() = linkedSetOf(
        JwsAlgorithm.Signature.RSA.PS256, JwsAlgorithm.Signature.RSA.PS384, JwsAlgorithm.Signature.RSA.PS512,
        JwsAlgorithm.Signature.RSA.RS256, JwsAlgorithm.Signature.RSA.RS384, JwsAlgorithm.Signature.RSA.RS512,
        JwsAlgorithm.Signature.RSA.NON_JWS_SHA1_WITH_RSA,
    )

/** The built-in JWS signature algorithms: ECDSA, then RSA. */
internal val JwsAlgorithm.Signature.Companion.entries: Set<JwsAlgorithm.Signature>
    get() = LinkedHashSet<JwsAlgorithm.Signature>(JwsAlgorithm.Signature.EC.entries)
        .apply { addAll(JwsAlgorithm.Signature.RSA.entries) }

/** The JWS MAC algorithms. */
internal val JwsAlgorithm.MAC.Companion.entries: Set<JwsAlgorithm.MAC>
    get() = linkedSetOf(
        JwsAlgorithm.MAC.HS256, JwsAlgorithm.MAC.HS384, JwsAlgorithm.MAC.HS512, JwsAlgorithm.MAC.UNOFFICIAL_HS1,
    )

/** The built-in JWS algorithms: MAC, then signature algorithms. */
internal val JwsAlgorithm.Companion.entries: Set<JwsAlgorithm>
    get() = LinkedHashSet<JwsAlgorithm>(JwsAlgorithm.MAC.entries).apply { addAll(JwsAlgorithm.Signature.entries) }

/** The HPKE integrated encryption algorithms. */
internal val JweAlgorithm.HPKE.Companion.entries: Set<JweAlgorithm.HPKE>
    get() = linkedSetOf(
        JweAlgorithm.HPKE_0, JweAlgorithm.HPKE_1, JweAlgorithm.HPKE_2, JweAlgorithm.HPKE_3,
        JweAlgorithm.HPKE_4, JweAlgorithm.HPKE_5, JweAlgorithm.HPKE_6, JweAlgorithm.HPKE_7,
    )

/** The HPKE key encryption algorithms. */
internal val JweAlgorithm.HPKE_KE.Companion.entries: Set<JweAlgorithm.HPKE_KE>
    get() = linkedSetOf(
        JweAlgorithm.HPKE_0_KE, JweAlgorithm.HPKE_1_KE, JweAlgorithm.HPKE_2_KE, JweAlgorithm.HPKE_3_KE,
        JweAlgorithm.HPKE_4_KE, JweAlgorithm.HPKE_5_KE, JweAlgorithm.HPKE_6_KE, JweAlgorithm.HPKE_7_KE,
    )

/** The symmetric key wrapping algorithms. */
internal val JweAlgorithm.Symmetric.Companion.entries: Set<JweAlgorithm.Symmetric>
    get() = linkedSetOf(
        JweAlgorithm.A128KW, JweAlgorithm.A192KW, JweAlgorithm.A256KW,
        JweAlgorithm.A128GCMKW, JweAlgorithm.A192GCMKW, JweAlgorithm.A256GCMKW,
    )

/** The known JWE algorithms. */
internal val JweAlgorithm.Companion.entries: Set<JweAlgorithm>
    get() = linkedSetOf<JweAlgorithm>(
        JweAlgorithm.ECDH_ES, JweAlgorithm.A128KW, JweAlgorithm.A192KW, JweAlgorithm.A256KW,
        JweAlgorithm.A128GCMKW, JweAlgorithm.A192GCMKW, JweAlgorithm.A256GCMKW,
        JweAlgorithm.RSA_OAEP_256, JweAlgorithm.RSA_OAEP_384, JweAlgorithm.RSA_OAEP_512,
    ).apply { addAll(JweAlgorithm.HPKE.entries); addAll(JweAlgorithm.HPKE_KE.entries) }

/** The built-in JOSE algorithms: JWS MAC, JWE, then JWS signature algorithms. */
internal val JsonWebAlgorithm.Companion.entries: Set<JsonWebAlgorithm>
    get() = LinkedHashSet<JsonWebAlgorithm>(JwsAlgorithm.MAC.entries).apply {
        addAll(JweAlgorithm.entries)
        addAll(JwsAlgorithm.Signature.entries)
    }

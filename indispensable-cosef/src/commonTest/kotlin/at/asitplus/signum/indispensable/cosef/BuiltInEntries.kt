package at.asitplus.signum.indispensable.cosef

// Test-only lists of the built-in COSE values. The library does not enumerate COSE identifiers (providers add
// signature algorithms), so tests that iterate over the built-ins use these.

/** The built-in COSE signature algorithms, in the order the built-in provider claims them. */
internal val CoseAlgorithm.Signature.Companion.entries: Set<CoseAlgorithm.Signature>
    get() = linkedSetOf(
        CoseAlgorithm.Signature.ESP256, CoseAlgorithm.Signature.ES256,
        CoseAlgorithm.Signature.ESP384, CoseAlgorithm.Signature.ES384,
        CoseAlgorithm.Signature.ESP512, CoseAlgorithm.Signature.ES512,
        CoseAlgorithm.Signature.PS256, CoseAlgorithm.Signature.PS384, CoseAlgorithm.Signature.PS512,
        CoseAlgorithm.Signature.RS256, CoseAlgorithm.Signature.RS384, CoseAlgorithm.Signature.RS512,
        CoseAlgorithm.Signature.RS1,
    )

/** The COSE MAC algorithms. */
internal val CoseAlgorithm.MAC.Companion.entries: Set<CoseAlgorithm.MAC>
    get() = linkedSetOf(
        CoseAlgorithm.MAC.HS256, CoseAlgorithm.MAC.HS256_64, CoseAlgorithm.MAC.HS384, CoseAlgorithm.MAC.HS512,
        CoseAlgorithm.MAC.UNOFFICIAL_HS1,
    )

/** The COSE content encryption algorithms. */
internal val CoseAlgorithm.SymmetricEncryption.Companion.entries: Set<CoseAlgorithm.SymmetricEncryption>
    get() = linkedSetOf(
        CoseAlgorithm.SymmetricEncryption.A128GCM, CoseAlgorithm.SymmetricEncryption.A192GCM,
        CoseAlgorithm.SymmetricEncryption.A256GCM, CoseAlgorithm.SymmetricEncryption.ChaCha20Poly1305,
    )

/** The symmetric COSE algorithms: MAC, then content encryption. */
internal val CoseAlgorithm.Symmetric.Companion.entries: Set<CoseAlgorithm.Symmetric>
    get() = LinkedHashSet<CoseAlgorithm.Symmetric>(CoseAlgorithm.MAC.entries)
        .apply { addAll(CoseAlgorithm.SymmetricEncryption.entries) }

/** The built-in data integrity algorithms: MAC, then signature algorithms. */
internal val CoseAlgorithm.DataIntegrity.Companion.entries: Set<CoseAlgorithm.DataIntegrity>
    get() = LinkedHashSet<CoseAlgorithm.DataIntegrity>(CoseAlgorithm.MAC.entries)
        .apply { addAll(CoseAlgorithm.Signature.entries) }

/** The COSE hash algorithms. */
internal val CoseAlgorithm.Hash.Companion.entries: Set<CoseAlgorithm.Hash>
    get() = linkedSetOf(
        CoseAlgorithm.Hash.SHA1, CoseAlgorithm.Hash.SHA256, CoseAlgorithm.Hash.SHA384, CoseAlgorithm.Hash.SHA512,
    )

/** The HPKE integrated encryption algorithms. */
internal val CoseAlgorithm.HPKE.Companion.entries: Set<CoseAlgorithm.HPKE>
    get() = linkedSetOf(
        CoseAlgorithm.HPKE_0, CoseAlgorithm.HPKE_1, CoseAlgorithm.HPKE_2, CoseAlgorithm.HPKE_3,
        CoseAlgorithm.HPKE_4, CoseAlgorithm.HPKE_5, CoseAlgorithm.HPKE_6, CoseAlgorithm.HPKE_7,
    )

/** The HPKE key encryption algorithms. */
internal val CoseAlgorithm.HPKE_KE.Companion.entries: Set<CoseAlgorithm.HPKE_KE>
    get() = linkedSetOf(
        CoseAlgorithm.HPKE_0_KE, CoseAlgorithm.HPKE_1_KE, CoseAlgorithm.HPKE_2_KE, CoseAlgorithm.HPKE_3_KE,
        CoseAlgorithm.HPKE_4_KE, CoseAlgorithm.HPKE_5_KE, CoseAlgorithm.HPKE_6_KE, CoseAlgorithm.HPKE_7_KE,
    )

/** The built-in COSE algorithms: the fixed families first, then the signature algorithms. */
internal val CoseAlgorithm.Companion.entries: Set<CoseAlgorithm>
    get() = LinkedHashSet<CoseAlgorithm>(CoseAlgorithm.Symmetric.entries).apply {
        addAll(CoseAlgorithm.Hash.entries)
        addAll(CoseAlgorithm.HPKE.entries)
        addAll(CoseAlgorithm.HPKE_KE.entries)
        addAll(CoseAlgorithm.Signature.entries)
    }

/** The known COSE key types. */
internal val CoseKeyType.Companion.entries: Set<CoseKeyType>
    get() = linkedSetOf(CoseKeyType.EC2, CoseKeyType.RSA, CoseKeyType.SYMMETRIC, CoseKeyType.AKP)

/** The key operations of RFC 9052 Table 5. */
internal val CoseKeyOperation.Companion.entries: Set<CoseKeyOperation>
    get() = linkedSetOf(
        CoseKeyOperation.SIGN, CoseKeyOperation.VERIFY, CoseKeyOperation.ENCRYPT, CoseKeyOperation.DECRYPT,
        CoseKeyOperation.WRAP_KEY, CoseKeyOperation.UNWRAP_KEY, CoseKeyOperation.DERIVE_KEY,
        CoseKeyOperation.DERIVE_BITS, CoseKeyOperation.MAC_CREATE, CoseKeyOperation.MAC_VERIFY,
    )

/** The built-in COSE elliptic curves. */
internal val CoseEllipticCurve.Companion.entries: Set<CoseEllipticCurve>
    get() = linkedSetOf(CoseEllipticCurve.P256, CoseEllipticCurve.P384, CoseEllipticCurve.P521)

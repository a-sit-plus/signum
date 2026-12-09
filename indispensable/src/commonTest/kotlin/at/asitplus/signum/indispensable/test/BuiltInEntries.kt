@file:OptIn(HazardousMaterials::class)

package at.asitplus.signum.indispensable.test

import at.asitplus.signum.HazardousMaterials
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.WellKnownDigest
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.symmetric.BlockCipher
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm

// Test-only lists of the built-in presets. The library does not enumerate open types (providers add values), so tests
// that iterate over the built-ins use these.

/** The built-in curves. */
internal val ECCurve.Companion.entries: Set<ECCurve>
    get() = linkedSetOf(ECCurve.SECP_256_R_1, ECCurve.SECP_384_R_1, ECCurve.SECP_521_R_1)

/** The built-in ECDSA presets. */
internal val EcdsaAlgorithm.Companion.entries: Set<EcdsaAlgorithm>
    get() = linkedSetOf(EcdsaAlgorithm.withSHA256, EcdsaAlgorithm.withSHA384, EcdsaAlgorithm.withSHA512)

/** The built-in RSA presets. */
internal val RsaAlgorithm.Companion.entries: Set<RsaAlgorithm>
    get() = linkedSetOf(
        RsaAlgorithm.withSHA256andPKCS1Padding, RsaAlgorithm.withSHA384andPKCS1Padding,
        RsaAlgorithm.withSHA512andPKCS1Padding, RsaAlgorithm.withSHA256andPSSPadding,
        RsaAlgorithm.withSHA384andPSSPadding, RsaAlgorithm.withSHA512andPSSPadding,
    )

/** The built-in signature algorithm presets: ECDSA, then RSA. */
internal val SignatureAlgorithm.Companion.entries: Set<SignatureAlgorithm>
    get() = LinkedHashSet<SignatureAlgorithm>(EcdsaAlgorithm.entries).apply { addAll(RsaAlgorithm.entries) }

/** The PKCS #1 v1.5 presets. */
internal val RsaAlgorithm.Parameters.Pkcs1Padded.Companion.entries: Set<RsaAlgorithm.Parameters.Pkcs1Padded>
    get() = linkedSetOf(
        RsaAlgorithm.Parameters.Pkcs1Padded.SHA1, RsaAlgorithm.Parameters.Pkcs1Padded.SHA256,
        RsaAlgorithm.Parameters.Pkcs1Padded.SHA384, RsaAlgorithm.Parameters.Pkcs1Padded.SHA512,
    )

/** The PKCS #1 v1.5 and default PSS presets. */
internal val RsaAlgorithm.Parameters.Companion.entries: Set<RsaAlgorithm.Parameters<*>>
    get() = LinkedHashSet<RsaAlgorithm.Parameters<*>>(RsaAlgorithm.Parameters.Pkcs1Padded.entries).apply {
        add(RsaAlgorithm.Parameters.PssPadded.DEFAULT_SHA512)
        add(RsaAlgorithm.Parameters.PssPadded.DEFAULT_SHA256)
        add(RsaAlgorithm.Parameters.PssPadded.DEFAULT_SHA384)
    }

/** The well-known digests. */
internal val Digest.Companion.entries: Set<Digest> get() = WellKnownDigest.entries

/** All AES-CBC-HMAC algorithms of this definition. */
internal val SymmetricEncryptionAlgorithm.Companion.AESDefinition.CbcDefinition.HmacDefinition.entries: Set<SymmetricEncryptionAlgorithm.AES.CBC.HMAC>
    get() = linkedSetOf(SHA_256, SHA_384, SHA_512, SHA_1)

/** All AES-CBC algorithms of this definition. */
internal val SymmetricEncryptionAlgorithm.Companion.AESDefinition.CbcDefinition.entries: Set<SymmetricEncryptionAlgorithm.AES.CBC<*>>
    get() = linkedSetOf<SymmetricEncryptionAlgorithm.AES.CBC<*>>(PLAIN).apply { addAll(HMAC.entries) }

/** All AES key wrapping algorithms of this definition. */
internal val SymmetricEncryptionAlgorithm.Companion.AESDefinition.WrapDefinition.entries: Set<SymmetricEncryptionAlgorithm.AES.WRAP>
    get() = linkedSetOf(RFC3394)

/** All AES algorithms of this definition. */
internal val SymmetricEncryptionAlgorithm.Companion.AESDefinition.entries: Set<SymmetricEncryptionAlgorithm.AES<*, *>>
    get() = linkedSetOf<SymmetricEncryptionAlgorithm.AES<*, *>>(GCM, ECB, ECB_NOPADDING).apply {
        addAll(CBC.entries); addAll(WRAP.entries)
    }

/** The built-in symmetric encryption algorithms: ChaCha20-Poly1305, then AES-128, AES-192 and AES-256. */
internal val SymmetricEncryptionAlgorithm.Companion.entries: Set<SymmetricEncryptionAlgorithm<*, *>>
    get() = linkedSetOf<SymmetricEncryptionAlgorithm<*, *>>(SymmetricEncryptionAlgorithm.ChaCha20Poly1305).apply {
        addAll(SymmetricEncryptionAlgorithm.AES.entries)
    }

/** The built-in AES algorithms. */
internal val SymmetricEncryptionAlgorithm.AES.Companion.entries: Set<SymmetricEncryptionAlgorithm.AES<*, *>>
    get() = linkedSetOf<SymmetricEncryptionAlgorithm.AES<*, *>>().apply {
        for (aes in listOf(SymmetricEncryptionAlgorithm.AES_128, SymmetricEncryptionAlgorithm.AES_192, SymmetricEncryptionAlgorithm.AES_256))
            addAll(aes.entries)
    }

/** The built-in block cipher modes. */
internal val BlockCipher.ModeOfOperation.Companion.entries: Set<BlockCipher.ModeOfOperation>
    get() = linkedSetOf(BlockCipher.ModeOfOperation.GCM, BlockCipher.ModeOfOperation.CBC, BlockCipher.ModeOfOperation.ECB)

@file:OptIn(at.asitplus.signum.SignumInternals::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.SignumEncodingHelpers.decodeFrom
import at.asitplus.signum.indispensable.SignumEncodingHelpers.encodeWith
import at.asitplus.signum.indispensable.installIndispensable
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaSignature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.providerEntries

/**
 * Contributes COSE signature algorithms ([CoseAlgorithm.Signature]) and converts [Signature]s to and from their COSE
 * signature value form ([CoseSignatureValue], the content of the `signature` byte string of `COSE_Sign1` and
 * `COSE_Signature`, RFC 9052 Section 4).
 *
 * Register implementations with `ServiceLoader.register<CoseSignatureAlgorithmProvider>(…)` after
 * [Signum.installCosef]. Providers registered later are consulted first, in both directions:
 * - **Decoding** an identifier yields the value of the newest provider that lists it in [knownCoseAlgorithms], so a
 *   provider may shadow a built-in identifier (e.g. `-7`).
 * - **Encoding** a [SignatureAlgorithm] ([SignatureAlgorithm.toCoseAlgorithm]) yields the value of the newest provider
 *   that claims it in [encodeToCose].
 *
 * Identifiers of non-providerized families ([CoseAlgorithm.MAC], [CoseAlgorithm.SymmetricEncryption],
 * [CoseAlgorithm.Hash], [CoseAlgorithm.HPKE], [CoseAlgorithm.HPKE_KE]) are never taken over.
 *
 * Signature values are looked up keyed on the [SignatureAlgorithm], in the same order. For every lookup, a `null`
 * result declines and lets the next provider try. A non-fatal exception is collected and the next provider is tried
 * as well, so a provider must claim exactly its own algorithms and must not accept alternative encodings.
 *
 * This interface has no member names in common with `JwsSignatureAlgorithmProvider` of _Indispensable Josef_ or with
 * the ASN.1 format providers of _Indispensable_, so one object can implement all of them.
 */
interface CoseSignatureAlgorithmProvider {
    /**
     * COSE signature algorithms of this provider. Contributes to [CoseAlgorithm.Signature.entries].
     *
     * Return the same instances on every access: COSE algorithms are compared by identity. A value listed here
     * shadows an older value with the same identifier when decoding. Listing a value only makes its identifier
     * decodable; signers emit it only if [encodeToCose] claims its algorithm.
     */
    val knownCoseAlgorithms: Iterable<CoseAlgorithm.Signature> get() = emptyList()

    /**
     * The COSE signature algorithm that signers of [value] emit; `null` if this provider does not claim [value].
     *
     * Claim the algorithms whose signers should emit one of your identifiers, and return a value listed in
     * [knownCoseAlgorithms], so that the emitted identifier decodes again. Decline an algorithm that you only add
     * another identifier for: claiming it changes the `alg` that its signers emit, since the newest provider claiming
     * an algorithm wins.
     */
    fun encodeToCose(value: SignatureAlgorithm): CoseAlgorithm.Signature? = null

    /**
     * Parses a COSE signature value for [signatureAlgorithm]; `null` if this provider does not handle
     * [signatureAlgorithm].
     *
     * Construct a fresh [Signature] of the scheme directly from [CoseSignatureValue.bytes] and validate the length
     * (e.g. `RsaSignature(bytes)`). Do not go through the X.509 signature value form (`fromRawSignatureValue`), whose
     * content is DER for ECDSA: COSE requires the IEEE P1363 form (RFC 9053 Section 2.1).
     *
     * Throws if this provider handles [signatureAlgorithm], but [signature] is invalid for it. Must return a fresh
     * instance: the result retains [signature] as its source representation, so a shared or cached instance would
     * leak that representation to other callers.
     */
    fun parseCoseSignature(signatureAlgorithm: SignatureAlgorithm, signature: CoseSignatureValue): Signature?

    /**
     * The COSE signature value of [value]; `null` if this provider does not handle it. Encode to the scheme's raw
     * bytes, never DER for ECDSA.
     */
    fun encodeToCose(value: Signature): CoseSignatureValue? = null
}

/**
 * The COSE form of a signature value: the bytes of the `signature` byte string of a `COSE_Sign1` or `COSE_Signature`
 * (RFC 9052 Section 4.2 and 4.1). For ECDSA, these are the IEEE P1363 bytes `r || s` (RFC 9053 Section 2.1), for RSA
 * the raw signature (RFC 8230 Section 2, RFC 8812 Section 2).
 *
 * A [Signature] decoded from a COSE structure retains its [CoseSignatureValue] as source representation, so that
 * [coseBytes] reproduces the received bytes. Instances copy their bytes defensively and are equal if their bytes are.
 */
class CoseSignatureValue(bytes: ByteArray) {
    private val value = bytes.copyOf()

    /** A copy of the signature value bytes. */
    val bytes: ByteArray get() = value.copyOf()

    override fun equals(other: Any?): Boolean = (other is CoseSignatureValue) && value.contentEquals(other.value)
    override fun hashCode(): Int = value.contentHashCode()
    override fun toString(): String = "CoseSignatureValue(${value.toHexString()})"
}

/**
 * The built-in COSE signature algorithms: ECDSA (`ES256`, `ES384`, `ES512`, and the fully-specified `ESP256`,
 * `ESP384`, `ESP512`), RSASSA-PSS (`PS256`, `PS384`, `PS512`) and RSASSA-PKCS1-v1_5 (`RS256`, `RS384`, `RS512`,
 * `RS1`). Installed by [Signum.installCosef].
 *
 * ECDSA signature values are parsed as IEEE P1363 bytes of the algorithm's required curve, or of any even length for
 * curveless algorithms (the verifier checks the length against the key's curve). DER is never accepted.
 */
object IndispensableCoseSignatureAlgorithms : CoseSignatureAlgorithmProvider {
    override val knownCoseAlgorithms: Iterable<CoseAlgorithm.Signature>
        get() = listOf(
            CoseAlgorithm.Signature.ESP256,
            CoseAlgorithm.Signature.ES256,
            CoseAlgorithm.Signature.ESP384,
            CoseAlgorithm.Signature.ES384,
            CoseAlgorithm.Signature.ESP512,
            CoseAlgorithm.Signature.ES512,
            CoseAlgorithm.Signature.PS256,
            CoseAlgorithm.Signature.PS384,
            CoseAlgorithm.Signature.PS512,
            CoseAlgorithm.Signature.RS256,
            CoseAlgorithm.Signature.RS384,
            CoseAlgorithm.Signature.RS512,
            CoseAlgorithm.Signature.RS1,
        )

    /**
     * Claims the built-in value whose `algorithm` equals [value]: ECDSA without a required curve as `ES256`, `ES384` or
     * `ES512`, ECDSA bound to its NIST curve as the fully-specified `ESP256`, `ESP384` or `ESP512`
     * ([RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html#name-elliptic-curve-digital-sign)), and RSA with
     * default parameters as `PS*` or `RS*`.
     */
    override fun encodeToCose(value: SignatureAlgorithm): CoseAlgorithm.Signature? =
        knownCoseAlgorithms.firstOrNull { it.algorithm == value }

    override fun parseCoseSignature(signatureAlgorithm: SignatureAlgorithm, signature: CoseSignatureValue): Signature? =
        when (signatureAlgorithm) {
            is EcdsaAlgorithm -> signature.bytes.let { bytes ->
                signatureAlgorithm.requiredCurve?.let { EcdsaSignature.fromP1363Bytes(it, bytes) }
                    ?: EcdsaSignature.fromP1363Bytes(bytes)
            }

            is RsaAlgorithm -> RsaSignature(signature.bytes)
            else -> null
        }

    override fun encodeToCose(value: Signature): CoseSignatureValue? = when (value) {
        is EcdsaSignature.DefiniteLength -> CoseSignatureValue(value.p1363Bytes)
        is EcdsaSignature.IndefiniteLength ->
            throw UnsupportedCryptoException("Cannot convert indefinite length ECDSA signature to COSE")

        is RsaSignature -> CoseSignatureValue(value.rawBytes)
        else -> null
    }
}

private val initializeCosef by lazy {
    Signum.installIndispensable()
    ServiceLoader.register<CoseSignatureAlgorithmProvider>(IndispensableCoseSignatureAlgorithms)
    ServiceLoader.register<CosePublicKeyFormatProvider>(IndispensableCoseKeyFormats)
}

/**
 * Installs _Indispensable_, the built-in COSE signature algorithms ([IndispensableCoseSignatureAlgorithms]) and the
 * built-in COSE key representation provider ([IndispensableCoseKeyFormats]). Installation happens once. Every COSE
 * lookup installs implicitly; call this explicitly before registering your own [CoseSignatureAlgorithmProvider]s or
 * [CosePublicKeyFormatProvider]s, so that they take precedence.
 */
fun Signum.installCosef() {
    initializeCosef
}

/** The registered COSE signature providers, newest first, after installing the built-ins. */
private fun coseSignatureProviders(): ServiceLoader.ServiceProviders<CoseSignatureAlgorithmProvider> {
    Signum.installCosef()
    return ServiceLoader.load<CoseSignatureAlgorithmProvider>()
}

/** All values of the non-providerized families, in the order decoding searches them. */
internal val nonProviderizedCoseAlgorithms: Set<CoseAlgorithm> by lazy {
    CoseAlgorithm.Symmetric.entries + CoseAlgorithm.Hash.entries + CoseAlgorithm.HPKE.entries +
            CoseAlgorithm.HPKE_KE.entries
}

private val nonProviderizedCoseIdentifiers: Set<CoseIdentifier> by lazy {
    nonProviderizedCoseAlgorithms.mapTo(HashSet()) { it.identifier }
}

/** Backs [CoseAlgorithm.Signature.entries]. */
internal fun currentCoseSignatureAlgorithms(): Set<CoseAlgorithm.Signature> {
    Signum.installCosef()
    val reserved = nonProviderizedCoseIdentifiers
    return providerEntries<CoseSignatureAlgorithmProvider, _> { knownCoseAlgorithms }
        .filterTo(LinkedHashSet()) { it.identifier !in reserved }
}

/**
 * Decodes [value] for [algorithm] through the registered providers (newest first). The result retains [value] as its
 * source representation.
 *
 * @throws UnsupportedCryptoException if no provider handles [algorithm] or every one that does rejects [value]
 */
internal fun decodeCoseSignature(algorithm: SignatureAlgorithm, value: CoseSignatureValue): Signature {
    val signature = coseSignatureProviders().get(algorithm) { parseCoseSignature(it, value) }
    return decodeFrom<CoseSignatureValue, Signature> { signature }(value)
}

/**
 * The COSE signature value bytes of this signature (RFC 9052 Section 4): IEEE P1363 `r || s` for ECDSA, the raw
 * signature for RSA, or whatever the registered [CoseSignatureAlgorithmProvider]s produce. A signature decoded from a
 * COSE structure returns the received bytes.
 *
 * @throws UnsupportedCryptoException if no registered provider encodes this signature, e.g. for an
 * [EcdsaSignature.IndefiniteLength]
 */
val Signature.coseBytes: ByteArray
    get() {
        Signum.installCosef()
        return encodeWith<CoseSignatureAlgorithmProvider, CoseSignatureValue, Signature> { encodeToCose(it) }.bytes
    }

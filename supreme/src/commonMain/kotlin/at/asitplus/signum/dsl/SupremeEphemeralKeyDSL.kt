package at.asitplus.signum.dsl

import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.WellKnownDigest
import at.asitplus.signum.indispensable.nativeDigest
import at.asitplus.signum.indispensable.sign.RsaAlgorithm

/** Configuration of an ephemeral ECDSA signer. Select it using [EphemeralSignerConfiguration.ec]. */
class EphemeralEcdsaConfiguration : EphemeralSignerConfiguration.AlgorithmSpecific() {
    /**
     * The curve to operate on. Defaults to [secp256r1][ECCurve.SECP_256_R_1], the curve that StrongBox and the
     * Secure Enclave support, so that ephemeral and hardware-backed keys share a default.
     */
    var curve: ECCurve = ECCurve.SECP_256_R_1
    /** The digest to sign over. Explicit `null` to sign over raw input. Omit to derive from curve. */
    internal var _digestSpecified = false
    /**
     * The digest to sign over. Omit to derive from curve. Explicit `null` signs the raw input as the digest: it must
     * already be a digest, at most as long as the curve's native digest, or signing throws [IllegalArgumentException].
     * A digest of your own needs a registered
     * [DigestOperationProvider][at.asitplus.signum.indispensable.digest.DigestOperationProvider].
     */
    var digest: Digest? = null
        get() = if (_digestSpecified) field else curve.nativeDigest
        set(value) { field = value; _digestSpecified = true }
}

/** Configuration of an ephemeral RSA signer. Select it using [EphemeralSignerConfiguration.rsa]. */
class EphemeralRsaConfiguration : EphemeralSignerConfiguration.AlgorithmSpecific() {
    /**
     * The digest to sign over. Defaults to [SHA256][WellKnownDigest.SHA256]. _Supreme_'s own RSA signers support
     * [WellKnownDigest]s only; any other digest needs an
     * [InMemoryKeysProvider][at.asitplus.signum.indispensable.sign.InMemoryKeysProvider] that supports it.
     */
    var digest : Digest = WellKnownDigest.SHA256
    /** The padding algorithm to use. Defaults to [PSS][RsaAlgorithm.Padding.PSS]. */
    var padding : RsaAlgorithm.Padding = RsaAlgorithm.Padding.PSS
    /** The bit size of the generated key. Defaults to 3072 bits. */
    var bits: Int = 3072
}

/**
 * Generates an ephemeral elliptic-curve (ECDSA) key. This is the default: a block that selects no algorithm, such as
 * an empty `Signer.Ephemeral { }`, generates a P-256 key that signs with SHA-256.
 */
val EphemeralSignerConfiguration.ec get() =
    _algSpecific.defaultOption("SIGNUM_ECDSA", ::EphemeralEcdsaConfiguration)

/** Generates an ephemeral RSA key. */
val EphemeralSignerConfiguration.rsa get() =
    _algSpecific.option("SIGNUM_RSA", ::EphemeralRsaConfiguration)

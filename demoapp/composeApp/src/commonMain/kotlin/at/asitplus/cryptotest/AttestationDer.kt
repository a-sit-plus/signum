package at.asitplus.cryptotest

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation
import at.asitplus.signum.indispensable.Attestation
import at.asitplus.signum.indispensable.IosHomebrewAttestation
import at.asitplus.signum.indispensable.SelfAttestation
import at.asitplus.signum.indispensable.asn1

/**
 * The DER the ASN.1 viewer can show for [attestation], concatenated:
 * * Android Key Attestation: the certificate chain.
 * * iOS App Attest: the certificate chain (`attStmt.x5c`). The attestation object itself is CBOR, `authData` is a
 *   WebAuthn authenticator-data blob, and the receipt (`attStmt.receipt`) is BER with indefinite lengths, which a DER
 *   viewer rejects; none of these are shown.
 * * Self attestation: the certificate.
 *
 * Null if there is nothing ASN.1 to show.
 */
fun attestationDer(attestation: Attestation): ByteArray? = when (attestation) {
    is AndroidKeystoreAttestation -> attestation.certificateChain.map { it.asn1.toDer() }.reduce(ByteArray::plus)
    is SelfAttestation -> attestation.certificate.asn1.toDer()
    is IosHomebrewAttestation -> catchingUnwrapped { appAttestDer(attestation.attestation) }.getOrNull()
}

/** The certificates in `attStmt.x5c` of an App Attest attestation object, concatenated. */
private fun appAttestDer(attestationObject: ByteArray): ByteArray? {
    val root = MiniCbor(attestationObject).read() as? Map<*, *> ?: return null
    val statement = root["attStmt"] as? Map<*, *> ?: return null
    val certificates = (statement["x5c"] as? List<*>).orEmpty().filterIsInstance<ByteArray>()
    return certificates.takeIf { it.isNotEmpty() }?.reduce(ByteArray::plus)
}

/**
 * Just enough CBOR (RFC 8949) to walk an App Attest attestation object: definite-length integers, byte and text
 * strings, arrays and maps. Anything else throws.
 */
private class MiniCbor(private val bytes: ByteArray) {
    private var pos = 0

    private fun byte(): Int = bytes[pos++].toInt() and 0xff

    private fun argument(info: Int): Long = when (info) {
        in 0..23 -> info.toLong()
        24 -> byte().toLong()
        25 -> (0 until 2).fold(0L) { acc, _ -> (acc shl 8) or byte().toLong() }
        26 -> (0 until 4).fold(0L) { acc, _ -> (acc shl 8) or byte().toLong() }
        27 -> (0 until 8).fold(0L) { acc, _ -> (acc shl 8) or byte().toLong() }
        else -> throw IllegalArgumentException("Unsupported CBOR length encoding $info")
    }

    private fun take(length: Long): ByteArray =
        bytes.copyOfRange(pos, (pos + length.toInt()).also { pos = it })

    fun read(): Any {
        val initial = byte()
        val length = argument(initial and 0x1f)
        return when (initial ushr 5) {
            0 -> length
            1 -> -1 - length
            2 -> take(length)
            3 -> take(length).decodeToString()
            4 -> List(length.toInt()) { read() }
            5 -> (0 until length).associate { read() to read() }
            else -> throw IllegalArgumentException("Unsupported CBOR major type ${initial ushr 5}")
        }
    }
}

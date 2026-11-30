package at.asitplus.signum.examples.cosef

import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.cosef.toCoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseHeader
import at.asitplus.signum.indispensable.mac.mac
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.TbsCertificate
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import com.ionspin.kotlin.bignum.integer.BigInteger
import kotlin.time.Instant

/** Test scaffolding (not included in the manual): a self-signed certificate, DER-encoded. */
internal suspend fun selfSignedCertificateDer(signer: Signer, commonName: String = "Example CWT Issuer"): ByteArray {
    val name = Name.fromString("CN=$commonName")
    return signer.sign(
        TbsCertificate(
            serialNumber = BigInteger.fromInt(1),
            signatureAlgorithm = signer.signatureAlgorithm,
            issuerName = name,
            validFrom = Instant.parse("2025-01-01T00:00:00Z"),
            validUntil = Instant.parse("2035-01-01T00:00:00Z"),
            subjectName = name,
            publicKey = signer.publicKey,
        )
    ).asn1.toDer()
}

/** CBOR byte string header (major type 2) plus content. */
internal fun ByteArray.cborBstr(): ByteArray = when {
    size < 24 -> byteArrayOf((0x40 + size).toByte())
    size < 256 -> byteArrayOf(0x58, size.toByte())
    size < 65536 -> byteArrayOf(0x59, (size shr 8).toByte(), size.toByte())
    else -> error("fixture too large")
} + this

private fun headerEntries(h: CoseHeader) =
    coseCompliantSerializer.encodeToByteArray(CoseHeader.serializer(), h).drop(1).toByteArray()

/**
 * Test scaffolding simulating a foreign COSE implementation: the protected header entries (the algorithm, `typ` and
 * every single-entry header in [extras]) are written in the opposite order from the one Signum uses. Returns the
 * authenticated protected header bytes (the content of the byte string).
 */
private fun foreignProtectedHeader(algorithm: CoseAlgorithm, typ: String, extras: List<CoseHeader>): ByteArray {
    val entries = extras.map(::headerEntries) + listOf(headerEntries(CoseHeader(type = typ)), headerEntries(CoseHeader(algorithm = algorithm)))
    return byteArrayOf((0xA0 + entries.size).toByte()) + entries.fold(byteArrayOf()) { a, e -> a + e }
}

/** A complete COSE_Sign1 with a foreign-ordered protected header (see [foreignProtectedHeader]). */
internal suspend fun foreignOrderedSign1(
    signer: Signer,
    typ: String,
    payload: ByteArray,
    extras: List<CoseHeader> = emptyList(),
): ByteArray {
    val protectedBytes = foreignProtectedHeader(signer.signatureAlgorithm.toCoseAlgorithm(), typ, extras)
    val sigStructure = byteArrayOf(0x84.toByte(), 0x6A) + "Signature1".encodeToByteArray() +
            protectedBytes.cborBstr() + byteArrayOf().cborBstr() + payload.cborBstr()
    val signature = signer.sign(sigStructure).signature
    return byteArrayOf(0x84.toByte()) + protectedBytes.cborBstr() + byteArrayOf(0xA0.toByte()) +
            payload.cborBstr() + signature.coseBytes.cborBstr()
}

/** A complete COSE_Mac0 with a foreign-ordered protected header (see [foreignProtectedHeader]). */
internal suspend fun foreignOrderedMac0(
    algorithm: CoseAlgorithm.MAC,
    key: ByteArray,
    typ: String,
    payload: ByteArray,
    extras: List<CoseHeader> = emptyList(),
): ByteArray {
    val protectedBytes = foreignProtectedHeader(algorithm, typ, extras)
    val macStructure = byteArrayOf(0x84.toByte(), 0x64) + "MAC0".encodeToByteArray() +
            protectedBytes.cborBstr() + byteArrayOf().cborBstr() + payload.cborBstr()
    val tag = algorithm.mac(key, macStructure)
    return byteArrayOf(0x84.toByte()) + protectedBytes.cborBstr() + byteArrayOf(0xA0.toByte()) +
            payload.cborBstr() + tag.cborBstr()
}

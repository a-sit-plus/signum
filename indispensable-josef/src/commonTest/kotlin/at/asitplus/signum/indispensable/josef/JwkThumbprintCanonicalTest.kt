package at.asitplus.signum.indispensable.josef

import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe

private fun hex(s: String) = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

/**
 * RFC 7638 hashes the canonical members of RFC 7518: full-length EC coordinates (Section 6.2.1.2 and 6.2.1.3) and
 * minimal-length RSA integers (Section 2). Decoding accepts padded forms, so the thumbprint must canonicalize them:
 * the same key always has the same thumbprint.
 */
val JwkThumbprintCanonicalTest by matrixSuite {
    // P-256 base point G: a valid public key.
    val gx = hex("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296")
    val gy = hex("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5")
    val ecCanonical = JsonWebKey(type = JwkType.EC, curve = JwkCurve.P256, x = gx, y = gy)

    // Any odd modulus with e < n constructs an RsaPublicKey.
    val n = ByteArray(256) { 0xC5.toByte() }
    val e = byteArrayOf(0x01, 0x00, 0x01)
    val rsaCanonical = JsonWebKey(type = JwkType.RSA, n = n, e = e)

    listOf(
        Triple("EC x with a leading zero octet", ecCanonical, ecCanonical.copy(x = byteArrayOf(0) + gx)),
        Triple("EC y with 32 leading zero octets", ecCanonical, ecCanonical.copy(y = ByteArray(32) + gy)),
        Triple("RSA n with a leading zero octet", rsaCanonical, rsaCanonical.copy(n = byteArrayOf(0) + n)),
        Triple("RSA e with leading zero octets", rsaCanonical, rsaCanonical.copy(e = byteArrayOf(0, 0) + e)),
    ).asData(nameFn = { "A JWK with ${it.first}" }) - { (_, canonical, padded) ->
        "decodes to the same key" {
            padded.toPublicKey() shouldBe canonical.toPublicKey()
        }
        "has the thumbprint of the canonical key" {
            padded.jwkThumbprint shouldBe canonical.jwkThumbprint
        }
        "keeps its thumbprint through the decoded key" {
            padded.toPublicKey().jsonWebKey.jwkThumbprint shouldBe canonical.jwkThumbprint
        }
    }

    "A zero RSA integer keeps one octet in the minimal JWK" {
        rsaCanonical.copy(e = byteArrayOf(0, 0)).toMinimalJsonWebKey().e.contentEquals(byteArrayOf(0)) shouldBe true
    }
}

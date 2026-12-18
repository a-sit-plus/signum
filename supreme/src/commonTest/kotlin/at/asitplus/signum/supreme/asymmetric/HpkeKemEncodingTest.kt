package at.asitplus.signum.supreme.asymmetric

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.agree.KeyAgreementPrivateValue
import at.asitplus.signum.supreme.agree.Ephemeral
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe

private class KemCase(val name: String, val kem: HPKE.DHKEM, val npk: Int, val curve: ECCurve)

// RFC 9180 Section 7.1: Npk = Nenc = 1 + 2 * coordinate bytes
private val nistKems = listOf(
    KemCase("DHKEM(P-256, HKDF-SHA256)", HPKE.KEM.DHKEM_P256_HKDF_SHA256, 65, ECCurve.SECP_256_R_1),
    KemCase("DHKEM(P-384, HKDF-SHA384)", HPKE.KEM.DHKEM_P384_HKDF_SHA384, 97, ECCurve.SECP_384_R_1),
    KemCase("DHKEM(P-521, HKDF-SHA512)", HPKE.KEM.DHKEM_P521_HKDF_SHA512, 133, ECCurve.SECP_521_R_1),
)

@OptIn(SecretExposure::class)
val HpkeKemEncodingTest by matrixSuite {
    nistKems.asData(nameFn = { it.name }) - { case ->
        "reports Npk and Nenc as RFC 9180 specifies" {
            case.kem.Npk.bytes.toInt() shouldBe case.npk
            case.kem.Nenc.bytes.toInt() shouldBe case.npk
        }
        "serializes public keys as uncompressed points of Npk bytes" {
            val (_, pk) = case.kem.GenerateKeyPair()
            val encoded = case.kem.SerializePublicKey(pk)
            encoded.size shouldBe case.npk
            encoded[0] shouldBe 0x04.toByte()
        }
        "encapsulates to an uncompressed point of Nenc bytes" {
            val (_, pk) = case.kem.GenerateKeyPair()
            val enc = case.kem.Encap(pk).encapsulatedSecret
            enc.size shouldBe case.npk
            enc[0] shouldBe 0x04.toByte()
        }
        "serializes a generated private key, which decapsulates after deserialization" {
            val (sk, pk) = case.kem.GenerateKeyPair()
            val serialized = case.kem.SerializePrivateKey(sk)
            serialized.size shouldBe case.kem.Nsk.bytes.toInt()
            val encapsulated = case.kem.Encap(pk)
            case.kem.Decap(encapsulated.encapsulatedSecret, case.kem.DeserializePrivateKey(serialized)) shouldBe encapsulated.sharedSecret
        }
        "refuses to serialize a private key that is not exposed" {
            val opaque = KeyAgreementPrivateValue.ECDH.Ephemeral(case.curve)
            shouldThrow<UnsupportedCryptoException> { case.kem.SerializePrivateKey(opaque) }
        }
        // Documented leniency: decoding also accepts compressed points
        "decodes a compressed public key to the same key" {
            val (_, pk) = case.kem.GenerateKeyPair()
            val compressed = pk.asPublicKey().toAnsiX963Encoded(useCompressed = true)
            case.kem.SerializePublicKey(case.kem.DeserializePublicKey(compressed)) shouldBe case.kem.SerializePublicKey(pk)
        }
        "derives a different secret from a re-encoded encapsulated key" {
            val (sk, pk) = case.kem.GenerateKeyPair()
            val encapsulated = case.kem.Encap(pk)
            val compressedEnc = case.kem.DeserializePublicKey(encapsulated.encapsulatedSecret).asPublicKey()
                .toAnsiX963Encoded(useCompressed = true)
            case.kem.Decap(encapsulated.encapsulatedSecret, sk) shouldBe encapsulated.sharedSecret
            case.kem.Decap(compressedEnc, sk) shouldNotBe encapsulated.sharedSecret
        }
    }
}

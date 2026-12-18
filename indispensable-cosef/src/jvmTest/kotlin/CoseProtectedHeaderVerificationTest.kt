import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseContentType
import at.asitplus.signum.indispensable.cosef.typed
import at.asitplus.signum.indispensable.cosef.CoseMac0
import at.asitplus.signum.indispensable.cosef.CoseSign
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.CoseWgEmptyMapExample
import at.asitplus.signum.indispensable.cosef.coseBytes
import at.asitplus.signum.indispensable.cosef.EmptyCoseHeader
import at.asitplus.signum.indispensable.cosef.TestCoseHeader
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import kotlinx.serialization.encodeToByteArray
import at.asitplus.signum.indispensable.getJCASignatureInstance
import at.asitplus.signum.indispensable.jcaSignatureBytes
import at.asitplus.signum.indispensable.parseJCASignature
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.matthewnelson.encoding.base16.Base16
import io.matthewnelson.encoding.base64.Base64
import io.matthewnelson.encoding.core.Decoder.Companion.decodeToByteArray
import kotlinx.serialization.builtins.ByteArraySerializer
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.random.Random

/**
 * Status list CWT (tagged `COSE_Sign1`) from `https://dev.revocation.eudiw.dev`, signed with an
 * EUDI Wallet Reference Implementation test certificate contained in `x5chain` of the protected header.
 * Its protected header is encoded with the keys in order 1 (alg), 16 (typ), 33 (x5chain).
 */
private val eudiwStatusListCwt = (
        "0oRZA5WjASYQeBphcHBsaWNhdGlvbi9zdGF0dXNsaXN0K2N3dBghWQNwMIIDbDCCAxKgAwIBAgIUe4Kzlw4Ssz8pooCGrSEpkjac" +
                "V/EwCgYIKoZIzj0EAwIwVzEZMBcGA1UEAwwQUElEIElzc3VlciBDQSAwMjEtMCsGA1UECgwkRVVESSBXYWxsZXQgUmVmZXJlbmNl" +
                "IEltcGxlbWVudGF0aW9uMQswCQYDVQQGEwJMVTAeFw0yNjA5MjkxMjAxMjFaFw0yNzEyMjMxMjAxMjBaMHExGTAXBgNVBAMMEFBJ" +
                "RCBEUyAtIDAwMyBERVYxGDAWBgNVBGEMD0xFSUVVLTEyMzQ1Njc4OTEtMCsGA1UECgwkRVVESSBXYWxsZXQgUmVmZXJlbmNlIElt" +
                "cGxlbWVudGF0aW9uMQswCQYDVQQGEwJMVTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABORnbm/HI77Uib1+xkP6lJ68zsrLv0G8" +
                "DcTYAomX/wF48wOCIps9L6I2DuxE+8L5TQiloXIuOGP1A5wAqfbq33GjggGgMIIBnDAMBgNVHRMBAf8EAjAAMB8GA1UdIwQYMBaA" +
                "FFxi+9GmJnpnPzVXFDj4B1jgh7PwMFkGCCsGAQUFBwEBBE0wSzBJBggrBgEFBQcwAoY9aHR0cHM6Ly9wcmVwcm9kLnBraS5ldWRp" +
                "dy5kZXYvYWlhL1BJRElzc3VlckNBMDItTFUuY2FjZXJ0LnBlbTAqBgNVHREEIzAhhh9odHRwczovL2VjLmRldi5pc3N1ZXIuZXVk" +
                "aXcuZGV2MC4GA1UdIAQnMCUwIwYDKgMEMBwwGgYIKwYBBQUHAgEWDmV4YW1wbGUucG9saWN5MBsGA1UdJQQUMBIGByiBjF0FAQIG" +
                "ByiBtTQEAQIwQwYDVR0fBDwwOjA4oDagNIYyaHR0cHM6Ly9wcmVwcm9kLnBraS5ldWRpdy5kZXYvY3JsL3BpZF9DQV9MVV8wMi5j" +
                "cmwwHQYDVR0OBBYEFLoPAUp/N1j54IHVy0T9SpX+8Wk5MA4GA1UdDwEB/wQEAwIHgDAjBggrBgEFBQcBAwQXMBUwEwYGBACORgEG" +
                "MAkGBwQAi+xOAQEwCgYIKoZIzj0EAwIDSAAwRQIhAIg5MqvG9q06gf782ys0IKPbPQNawEkIzV+0Z8JmwIl/AiAGCdqzEgH2pFxx" +
                "sYJ+vEilJ3QV72xOsSKnPdfWrMsqAaBZAbClAnhwaHR0cHM6Ly9kZXYucmV2b2NhdGlvbi5ldWRpdy5kZXYvdG9rZW5fc3RhdHVz" +
                "X2xpc3QvRkMvb3JnLmlzby4xODAxMy41LjEubURMLzVmYTM4OWY0LTVkODAtNGI0Ni04YzI2LTU5YjY3ZTE5NTM3ZAQaauNGygYa" +
                "auH1Shn//hkOEBn//aJkYml0cwFjbHN0WQEZeNqNU0GOBCEIBGI2HDnu0Uz2AfMED3OYZ3Hch+3DRrFVdOyepRPFFigoEAhAgSFL" +
                "LEs+5rNq3tD+2kUAeFY92HorSzJ7AifyaB7NlNmCBu+9CpdYUca5oMNfPaRqsBHtGh2Ip5KAVsgAk1OHsBSlaug8RurYMzX/akSy" +
                "BZZlX3Aq3xPOXB8uPLk8OH/oKNDek/jO78yZbvHw3Txa6kfsUURnEw2RItxDaWG7xZGYte/I+duxNgldd+9sbgZC6izPpZXp415T" +
                "QwkTqz++SdzK/C26xoksWYg6GUwGuSqEPtQ6GfB24vHiLewZbvM8hqSwTiOcbGgOm2hhoKfLKXKpq6+MycVi/g8P7ZlZHPk6fWRR" +
                "ZcPHC3OYFRhYQH7yBmD6FZxd4AQulNQiOemIg3Ov7Onnj7I/ta3KBRNHGRI3zz12gM9mxeH5ZLh1BpLthMAIe2skglSeZo+TPCc="
        ).decodeToByteArray(Base64())

private fun CoseSign1<TestCoseHeader, *>.verify(publicKey: PublicKey): Boolean =
    (header.algorithm as CoseAlgorithm.Signature).algorithm.getJCASignatureInstance().run {
        initVerify(publicKey)
        update(signatureInput())
        verify(signature.jcaSignatureBytes)
    }

private fun cbor(hex: String) = hex.decodeToByteArray(Base16())

private fun base64Url(value: String): ByteArray = java.util.Base64.getUrlDecoder().decode(value)

/** The P-256 key `11` of the cose-wg examples. */
private val coseWgKey11: PublicKey = KeyFactory.getInstance("EC").generatePublic(
    ECPublicKeySpec(
        ECPoint(
            BigInteger(1, base64Url(CoseWgEmptyMapExample.KEY_11_X)),
            BigInteger(1, base64Url(CoseWgEmptyMapExample.KEY_11_Y)),
        ),
        AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
            .getParameterSpec(ECParameterSpec::class.java),
    )
)

/** Verifies [example] with its cose-wg key, through the authentication structure Signum builds. */
private fun CoseWgEmptyMapExample.verifies(): Boolean {
    val bytes = cbor(wire)
    return when (this) {
        CoseWgEmptyMapExample.SIGN1 -> CoseSign1<TestCoseHeader, ByteArray>(bytes).verify(coseWgKey11)
        CoseWgEmptyMapExample.MAC0 -> CoseMac0<TestCoseHeader, ByteArray>(bytes).let { cose ->
            Mac.getInstance("HmacSHA256")
                .apply { init(SecretKeySpec(base64Url(CoseWgEmptyMapExample.KEY_OUR_SECRET), "HmacSHA256")) }
                .doFinal(cose.macInput()).contentEquals(cose.tag)
        }
        CoseWgEmptyMapExample.SIGN -> CoseSign.Raw(bytes).typed<TestCoseHeader, TestCoseHeader, ByteArray>().let { cose ->
            (cose.signerHeaders[0].algorithm as CoseAlgorithm.Signature).algorithm.getJCASignatureInstance().run {
                initVerify(coseWgKey11)
                update(cose.signatureInput(0))
                verify(cose.signatures[0].jcaSignatureBytes)
            }
        }
    }
}

/** CBOR byte string header for lengths < 256 */
private fun ByteArray.bstr(): ByteArray = when {
    size < 24 -> byteArrayOf((0x40 + size).toByte())
    else -> byteArrayOf(0x58, size.toByte())
} + this

val CoseProtectedHeaderVerificationTest by matrixSuite {

    // {16: "application/test", 1: -7 (ES256)}, i.e. not in the order Signum would encode it
    val protectedEs256 = cbor("A21070") + "application/test".encodeToByteArray() + cbor("0126")
    // {16: "application/test", 1: 5 (HS256)}
    val protectedHs256 = cbor("A21070") + "application/test".encodeToByteArray() + cbor("0105")

    "COSE_Sign1 with protected header in non-Signum key order verifies and round-trips" {
        val keyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
            .generateKeyPair()
        val payload = Random.nextBytes(32)
        val sigStructure = cbor("846A") + "Signature1".encodeToByteArray() +
                protectedEs256.bstr() + byteArrayOf().bstr() + payload.bstr()
        val signature = CoseAlgorithm.Signature.ES256.algorithm.getJCASignatureInstance().run {
            initSign(keyPair.private)
            update(sigStructure)
            (CoseAlgorithm.Signature.ES256.algorithm.parseJCASignature(sign()) as EcdsaSignature.IndefiniteLength)
                .withCurve(ECCurve.SECP_256_R_1)
        }
        val input = cbor("84") + protectedEs256.bstr() + cbor("A0") + payload.bstr() + signature.coseBytes.bstr()

        val cose = CoseSign1<TestCoseHeader, ByteArray>(input)

        cose.header.type shouldBe CoseContentType.MediaType("application/test")
        cose.signatureInput() shouldBe sigStructure
        cose.verify(keyPair.public) shouldBe true
        coseCompliantSerializer.encodeToByteArray(cose) shouldBe input
        CoseSign1<TestCoseHeader, ByteArray>(coseCompliantSerializer.encodeToByteArray(cose))
            .verify(keyPair.public) shouldBe true
    }

    "COSE_Mac0 with protected header in non-Signum key order verifies and round-trips" {
        val key = Random.nextBytes(32)
        val payload = Random.nextBytes(32)
        val macStructure = cbor("8464") + "MAC0".encodeToByteArray() +
                protectedHs256.bstr() + byteArrayOf().bstr() + payload.bstr()
        val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }
        val input = cbor("84") + protectedHs256.bstr() + cbor("A0") + payload.bstr() + mac.doFinal(macStructure).bstr()

        val cose = CoseMac0<TestCoseHeader, ByteArray>(input)

        cose.macInput() shouldBe macStructure
        mac.doFinal(cose.macInput()) shouldBe cose.tag
        coseCompliantSerializer.encodeToByteArray(cose) shouldBe input
    }

    // a-sit-plus/signum#570: the empty map is authenticated as the zero-length byte string
    data("cose-wg examples with h'A0'", CoseWgEmptyMapExample.entries, nameFn = { it.title }) test { example ->
        example.verifies() shouldBe true
    }

    "EUDIW status list CWT verifies" {
        val cose = CoseSign1<TestCoseHeader, ByteArray>(eudiwStatusListCwt)
        val leaf = cose.header.certificateChain.shouldNotBeNull().first()
        val publicKey = CertificateFactory.getInstance("X.509").generateCertificate(leaf.inputStream()).publicKey

        cose.header.algorithm shouldBe CoseAlgorithm.Signature.ES256
        cose.header.type shouldBe CoseContentType.MediaType("application/statuslist+cwt")
        cose.verify(publicKey) shouldBe true
        // input is tagged with 18 (COSE_Sign1), as Token Status List Section 5.2 requires; the profile asks for the
        // tag on re-encoding, and the input uses definite lengths, so it comes back unchanged
        cose.encodeToByteArray(tagged = true) shouldBe eudiwStatusListCwt
    }
}

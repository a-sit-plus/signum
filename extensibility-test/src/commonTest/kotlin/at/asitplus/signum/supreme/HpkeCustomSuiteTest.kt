package at.asitplus.signum.supreme

import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.misc.BitLength
import at.asitplus.signum.indispensable.misc.bytes
import at.asitplus.signum.Signum
import at.asitplus.signum.supreme.asymmetric.HPKE
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import kotlin.random.Random

/** Insecure toy KEM: the encapsulated key is a nonce, and the shared secret its hash with the (not so) public key. */
private object ToyKem : HPKE.KEM<ByteArray, ByteArray> {
    override val kemId = 0x7f01
    override val Nsecret = 32.bytes
    override val Nenc = 32.bytes
    override val Npk = 32.bytes
    override suspend fun GenerateKeyPair() = DeriveKeyPair(Random.nextBytes(32))
    override suspend fun DeriveKeyPair(ikm: ByteArray) = Digest.SHA256.digest(ikm).let { HPKE.KeyPair(it, it) }
    override fun SerializePublicKey(pkX: ByteArray) = pkX
    override fun DeserializePublicKey(pkXm: ByteArray) = pkXm
    override suspend fun Encap(pkR: ByteArray, ikm: ByteArray?) =
        (ikm ?: Random.nextBytes(32)).let { HPKE.EncapResult(Decap(it, pkR), it) }
    override suspend fun Decap(enc: ByteArray, skR: ByteArray) = Digest.SHA256.digest(enc + skR)
}

/** The built-in KDF under an identifier of its own. */
private object ToyKdf : HPKE.KDF by HPKE.KDF.HKDF_SHA256 {
    override val kdfId = 0x7f02
}

/** Insecure toy AEAD: XORs the plaintext with the key, and authenticates with a hash. */
private object ToyAead : HPKE.AEAD {
    override val aeadId = 0x7f03
    override val Nk: BitLength = 32.bytes
    override val Nn: BitLength = 12.bytes
    override val Nt: BitLength = 32.bytes
    private fun xor(key: ByteArray, data: ByteArray) =
        ByteArray(data.size) { (data[it].toInt() xor key[it % key.size].toInt()).toByte() }
    private suspend fun tag(key: ByteArray, nonce: ByteArray, aad: ByteArray?, data: ByteArray) =
        Digest.SHA256.digest(sequenceOf(key, nonce, aad ?: byteArrayOf(), data))
    override suspend fun Seal(key: ByteArray, nonce: ByteArray, aad: ByteArray?, pt: ByteArray) =
        xor(key, pt) + tag(key, nonce, aad, pt)
    override suspend fun Open(key: ByteArray, nonce: ByteArray, aad: ByteArray?, ct: ByteArray): ByteArray {
        val plaintext = xor(key, ct.copyOf(ct.size - 32))
        require(tag(key, nonce, aad, plaintext).contentEquals(ct.copyOfRange(ct.size - 32, ct.size)))
        return plaintext
    }
}

/** HPKE asks no providers: a third-party KEM, KDF or AEAD is an object passed to [HPKE]. */
val HpkeCustomSuiteTest by matrixSuite {
    Signum.installSupreme()

    "A suite opens what it sealed" - {
        mapOf(
            "with a third-party KEM" to HPKE(ToyKem, HPKE.KDF.HKDF_SHA256, HPKE.AEAD.AES_128_GCM),
            "with a third-party KDF" to HPKE(ToyKem, ToyKdf, HPKE.AEAD.AES_128_GCM),
            "with a third-party AEAD" to HPKE(ToyKem, HPKE.KDF.HKDF_SHA256, ToyAead),
            "with nothing built in" to HPKE(ToyKem, ToyKdf, ToyAead),
        ).entries.toList().asData(nameFn = { it.key }) test { (_, suite) ->
            val message = Random.nextBytes(77)
            val (info, aad) = Random.nextBytes(5) to Random.nextBytes(6)
            val keys = ToyKem.GenerateKeyPair()
            val sealed = suite.SealBase(keys.pk, info, aad, message)
            suite.OpenBase(sealed.encapsulatedSecret, keys.sk, info, aad, sealed.ciphertext) shouldBe message
        }
    }
}

package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import kotlinx.serialization.json.Json

private class JweRow(
    val constant: JweAlgorithm,
    val identifier: String,
    /** Symmetric rows only */
    val algorithm: SymmetricEncryptionAlgorithm<*, *>? = null,
    /** HPKE rows only: kem_id, kdf_id, aead_id */
    val hpkeIds: Triple<Int, Int, Int>? = null,
)

/** The reviewed source of truth: one row per declared constant. */
private val jweTable = listOf(
    JweRow(JweAlgorithm.ECDH_ES, "ECDH-ES"),
    JweRow(JweAlgorithm.RSA_OAEP_256, "RSA-OAEP-256"),
    JweRow(JweAlgorithm.RSA_OAEP_384, "RSA-OAEP-384"),
    JweRow(JweAlgorithm.RSA_OAEP_512, "RSA-OAEP-512"),
    JweRow(JweAlgorithm.A128KW, "A128KW", SymmetricEncryptionAlgorithm.AES_128.WRAP.RFC3394),
    JweRow(JweAlgorithm.A192KW, "A192KW", SymmetricEncryptionAlgorithm.AES_192.WRAP.RFC3394),
    JweRow(JweAlgorithm.A256KW, "A256KW", SymmetricEncryptionAlgorithm.AES_256.WRAP.RFC3394),
    JweRow(JweAlgorithm.A128GCMKW, "A128GCMKW", SymmetricEncryptionAlgorithm.AES_128.GCM),
    JweRow(JweAlgorithm.A192GCMKW, "A192GCMKW", SymmetricEncryptionAlgorithm.AES_192.GCM),
    JweRow(JweAlgorithm.A256GCMKW, "A256GCMKW", SymmetricEncryptionAlgorithm.AES_256.GCM),
    JweRow(JweAlgorithm.HPKE_0, "HPKE-0", hpkeIds = Triple(0x10, 0x1, 0x1)),
    JweRow(JweAlgorithm.HPKE_1, "HPKE-1", hpkeIds = Triple(0x11, 0x2, 0x2)),
    JweRow(JweAlgorithm.HPKE_2, "HPKE-2", hpkeIds = Triple(0x12, 0x3, 0x2)),
    JweRow(JweAlgorithm.HPKE_3, "HPKE-3", hpkeIds = Triple(0x20, 0x1, 0x1)),
    JweRow(JweAlgorithm.HPKE_4, "HPKE-4", hpkeIds = Triple(0x20, 0x1, 0x3)),
    JweRow(JweAlgorithm.HPKE_5, "HPKE-5", hpkeIds = Triple(0x21, 0x3, 0x2)),
    JweRow(JweAlgorithm.HPKE_6, "HPKE-6", hpkeIds = Triple(0x21, 0x3, 0x3)),
    JweRow(JweAlgorithm.HPKE_7, "HPKE-7", hpkeIds = Triple(0x10, 0x1, 0x2)),
    JweRow(JweAlgorithm.HPKE_0_KE, "HPKE-0-KE", hpkeIds = Triple(0x10, 0x1, 0x1)),
    JweRow(JweAlgorithm.HPKE_1_KE, "HPKE-1-KE", hpkeIds = Triple(0x11, 0x2, 0x2)),
    JweRow(JweAlgorithm.HPKE_2_KE, "HPKE-2-KE", hpkeIds = Triple(0x12, 0x3, 0x2)),
    JweRow(JweAlgorithm.HPKE_3_KE, "HPKE-3-KE", hpkeIds = Triple(0x20, 0x1, 0x1)),
    JweRow(JweAlgorithm.HPKE_4_KE, "HPKE-4-KE", hpkeIds = Triple(0x20, 0x1, 0x3)),
    JweRow(JweAlgorithm.HPKE_5_KE, "HPKE-5-KE", hpkeIds = Triple(0x21, 0x3, 0x2)),
    JweRow(JweAlgorithm.HPKE_6_KE, "HPKE-6-KE", hpkeIds = Triple(0x21, 0x3, 0x3)),
    JweRow(JweAlgorithm.HPKE_7_KE, "HPKE-7-KE", hpkeIds = Triple(0x10, 0x1, 0x2)),
)

private val JweAlgorithm.hpkeIds: Triple<Int, Int, Int>?
    get() = when (this) {
        is JweAlgorithm.HPKE -> Triple(kem_id, kdf_id, aead_id)
        is JweAlgorithm.HPKE_KE -> Triple(kem_id, kdf_id, aead_id)
        else -> null
    }

val JweAlgorithmConversionsTest by matrixSuite {
    "entries are exactly the table" {
        val all = jweTable.map { it.constant }
        JweAlgorithm.entries shouldBe all.toSet()
        JweAlgorithm.HPKE.entries shouldBe all.filterIsInstance<JweAlgorithm.HPKE>().toSet()
        JweAlgorithm.HPKE_KE.entries shouldBe all.filterIsInstance<JweAlgorithm.HPKE_KE>().toSet()
        JweAlgorithm.Symmetric.entries shouldBe all.filterIsInstance<JweAlgorithm.Symmetric>().toSet()
        JsonWebAlgorithm.entries shouldBe JwsAlgorithm.entries + JweAlgorithm.entries
    }

    data(jweTable, nameFn = { it.identifier }) test { row ->
        row.constant.identifier shouldBe row.identifier

        val json = Json.encodeToString(JweAlgorithmSerializer, row.constant)
        json shouldBe "\"${row.identifier}\""
        Json.decodeFromString(JweAlgorithmSerializer, json) shouldBe row.constant

        val constant = row.constant
        if (constant is JweAlgorithm.Symmetric) {
            constant.algorithm shouldBe row.algorithm
            row.algorithm!!.toJweKwAlgorithm() shouldBe constant
        } else {
            row.algorithm shouldBe null
        }
        constant.hpkeIds shouldBe row.hpkeIds
    }
}

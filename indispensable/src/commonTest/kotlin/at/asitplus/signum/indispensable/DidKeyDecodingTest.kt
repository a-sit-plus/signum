package at.asitplus.signum.indispensable

import at.asitplus.io.MultiBase
import at.asitplus.io.UVarInt
import at.asitplus.io.multibaseEncode
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey.Companion.asPublicKey
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain

private fun didKey(codec: UInt, keyBytes: ByteArray) =
    "did:key:" + (UVarInt(codec).encodeToByteArray() + keyBytes).multibaseEncode(MultiBase.Base.BASE58_BTC)

val DidKeyDecodingTest by matrixSuite {

    "did:key strings longer than the limit are rejected before base58 decoding" {
        val tooLong = "did:key:z" + "1".repeat(PublicKey.MAX_DID_KEY_LENGTH)
        shouldThrow<IllegalArgumentException> { PublicKey.fromDid(tooLong) }.message shouldContain "at most"
    }

    "EC keys" - {
        data class Legacy(val codec: UInt, val curve: BuiltInECCurve)
        "round-trip through the official multicodec prefixes" - {
            BuiltInECCurve.entries.asData(nameFn = { it.name }) test { curve ->
                val key = curve.generator.asPublicKey()
                PublicKey.fromDid(key.didEncoded) shouldBe key
            }
        }

        "Signum's legacy multicodec prefixes no longer decode" - {
            listOf(
                Legacy(0x1290u, BuiltInECCurve.SECP_256_R_1),
                Legacy(0x1291u, BuiltInECCurve.SECP_384_R_1),
                Legacy(8u, BuiltInECCurve.SECP_384_R_1),
                Legacy(0x1292u, BuiltInECCurve.SECP_521_R_1),
            ).asData(nameFn = { "0x${it.codec.toString(16)}" }) test { legacy ->
                val point = legacy.curve.generator.asPublicKey().toAnsiX963Encoded(useCompressed = false)
                shouldThrowAny { PublicKey.fromDid(didKey(legacy.codec, point)) }
            }
        }
    }
}

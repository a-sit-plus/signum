package at.asitplus.signum.indispensable.cosef

import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain

/**
 * An empty protected header received as an empty map (`h'A0'`) is authenticated as the zero-length byte string
 * (RFC 9052 Sections 3, 4.4 and 6.3; a-sit-plus/signum#570).
 */
val EmptyProtectedHeaderTest by matrixSuite {

    data("cose-wg examples with h'A0'", CoseWgEmptyMapExample.entries, nameFn = { it.title }) - { example ->
        "authenticate the empty map as the zero-length byte string" {
            example.authenticationInput().hex() shouldBe example.toBeAuthenticated
        }

        "keep the empty map on the wire" {
            example.reencoded().hex() shouldBe example.wire.removePrefix(example.tag)
        }
    }

    val payload = CONTENT
    val structures = listOf<Pair<String, (ByteArray) -> ByteArray>>(
        "Signature1" to { protected -> COSE.sign1StructureInput(protected, EXTERNAL_AAD, payload) },
        "MAC0" to { protected -> COSE.mac0StructureInput(protected, EXTERNAL_AAD, payload) },
        "Signature (body)" to { protected ->
            COSE.signStructureInput(protected, ES256_HEADER_HEX.hexBytes(), EXTERNAL_AAD, payload)
        },
        "Signature (signer)" to { protected ->
            COSE.signStructureInput(ES256_HEADER_HEX.hexBytes(), protected, EXTERNAL_AAD, payload)
        },
    )

    data("authentication structures", structures, nameFn = { it.first }) - { (_, structureInput) ->
        "authenticate h'A0' like a zero-length protected header" {
            structureInput("A0".hexBytes()) shouldBe structureInput(byteArrayOf())
        }

        // B800 is an empty map in a non-preferred encoding: it is not the encoding RFC 9052 Section 3 allows.
        "authenticate other encodings of an empty map verbatim" {
            structureInput("B800".hexBytes()).hex() shouldContain "42B800"
        }
    }
}

/**
 * The [cose-wg examples](https://github.com/cose-wg/Examples) that put an empty map (`h'A0'`) into the protected
 * header of the body (generated with `"failures": {"ChangeProtected": "a0"}`) and still are "pass" examples, i.e.
 * verifiers must accept them. [wire] is the example's `output.cbor`, [toBeAuthenticated] its `ToBeSign_hex` or
 * `ToMac_hex`.
 */
internal enum class CoseWgEmptyMapExample(
    val title: String,
    val tag: String,
    val wire: String,
    val toBeAuthenticated: String,
) {
    /** `sign1-tests/sign-pass-01.json`: ES256 with key `11`. */
    SIGN1(
        "COSE_Sign1 sign-pass-01",
        "D2",
        "D28441A0A201260442313154546869732069732074686520636F6E74656E742E584087DB0D2E5571843B78AC33ECB2830DF7B6E0A4D5B7376DE336B23C591C90C425317E56127FBE04370097CE347087B233BF722B64072BEB4486BDA4031D27244F",
        "846A5369676E617475726531404054546869732069732074686520636F6E74656E742E",
    ),

    /** `mac0-tests/mac-pass-01.json`: HS256 with key `our-secret`. */
    MAC0(
        "COSE_Mac0 mac-pass-01",
        "D1",
        "D18441A0A1010554546869732069732074686520636F6E74656E742E5820176DCE14C1E57430C13658233F41DC89AA4FA0FF9B8783F23B0EF51CA6B026BC",
        "84644D414330404054546869732069732074686520636F6E74656E742E",
    ),

    /** `sign-tests/sign-pass-01.json`: one ES256 signature with key `11`. */
    SIGN(
        "COSE_Sign sign-pass-01",
        "D862",
        "D8628441A0A054546869732069732074686520636F6E74656E742E818343A10126A1044231315840E2AEAFD40D69D19DFE6E52077C5D7FF4E408282CBEFB5D06CBF414AF2E19D982AC45AC98B8544C908B4507DE1E90B717C3D34816FE926A2B98F53AFD2FA0F30A",
        "85695369676E61747572654043A101264054546869732069732074686520636F6E74656E742E",
    );

    /** The `Sig_structure` or `MAC_structure` Signum builds from the received message. */
    fun authenticationInput(): ByteArray = wire.hexBytes().let {
        when (this) {
            SIGN1 -> CoseSign1.Raw(it).signatureInput()
            MAC0 -> CoseMac0.Raw(it).macInput()
            SIGN -> CoseSign.Raw(it).signatureInput(0)
        }
    }

    /** The received message, encoded again (without the outer tag). */
    fun reencoded(): ByteArray = wire.hexBytes().let {
        when (this) {
            SIGN1 -> CoseSign1.Raw(it).encodeToByteArray()
            MAC0 -> CoseMac0.Raw(it).encodeToByteArray()
            SIGN -> CoseSign.Raw(it).encodeToByteArray()
        }
    }

    companion object {
        /** The P-256 public key `11` of the cose-wg examples (`x`, `y`, base64url). */
        const val KEY_11_X = "usWxHK2PmfnHKwXPS54m0kTcGJ90UiglWiGahtagnv8"
        const val KEY_11_Y = "IBOL-C3BttVivg-lSreASjpkttcsz-1rb7btKLv8EX4"

        /** The HMAC key `our-secret` of the cose-wg examples (`k`, base64url). */
        const val KEY_OUR_SECRET = "hJtXIZ2uSN5kbQfbtTNWbpdmhkV8FJG-Onbc6mxCcYg"
    }
}

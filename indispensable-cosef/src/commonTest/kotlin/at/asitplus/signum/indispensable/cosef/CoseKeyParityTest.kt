@file:OptIn(ExperimentalSerializationApi::class, at.asitplus.signum.indispensable.SecretExposure::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.io.multibaseEncode
import at.asitplus.io.multibaseDecode
import at.asitplus.io.MultiBase
import at.asitplus.signum.HazardousMaterials
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.cosef.io.structuredCose
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.symmetric.keyFrom
import at.asitplus.signum.internals.test.cborDataItem
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.property.Arb
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.cbor.Cbor
import kotlinx.serialization.cbor.CborLabel

private fun bytes(hex: String) = hex.replace(" ", "").hexBytes()
private fun key(hex: String): CoseKey = key(bytes(hex))
private fun key(bytes: ByteArray): CoseKey = coseCompliantSerializer.decodeFromByteArray(CoseKey.serializer(), bytes)
private fun CoseKey.encoded(): ByteArray = coseCompliantSerializer.encodeToByteArray(CoseKey.serializer(), this)

private const val X = "5820 E70CCC36827593AC6E8D0A4083C8EF09C0FCDA064B18E2A3D083AA5FB1B3DADB"
private const val Y = "5820 3A1F97A09D54F18BD906405448E6FE7FAB9963866A9DD69286D09C0EC7C3621F"
private const val K = "50 000102030405060708090a0b0c0d0e0f"

/** `{1: 2 (EC2), -1: 1 (P-256), -2: x, -3: y}` */
private const val EC2_KEY = "a4 01 02 20 01 21 $X 22 $Y"

/** `{1: 3 (RSA), -1: h'01', -2: h'01'}` */
private const val RSA_KEY = "a3 01 03 20 41 01 21 41 01"

/** `{1: 4 (Symmetric), -1: k}` */
private const val SYMMETRIC_KEY = "a2 01 04 20 $K"

private val UNKNOWN_99 = CoseAlgorithm.UNKNOWN(CoseIdentifier.Numeric(99))

@Serializable
private class KeyHolder(@CborLabel(1) val key: CoseKey, @CborLabel(2) val after: Int)

/** A known label of a COSE_Key and its CBOR encoding, for the property tests. */
private class Label(val name: String, val label: Int) {
    val hex = (if (label >= 0) label else 0x20 + (-1 - label)).toString(16).padStart(2, '0')
}

/**
 * Pins how [CoseKey] decodes: like _Indispensable Josef_'s `JsonWebKey` where COSE and JOSE share a concept (the
 * ground truth of the cosef parity plan), and the bugs fixed along the way.
 */
val CoseKeyParityTest by matrixSuite {

    "Base IV" - {
        val decoded = key("a3 01 04 20 $K 05 42 0102")
        "is decoded" { decoded.baseIv shouldBe bytes("0102") }
        "is written back" { decoded.encoded() shouldBe bytes("a3 01 04 05 42 0102 20 $K") }
    }

    "kty is read first, wherever it appears" - {
        data(
            "keys with kty last",
            listOf(
                "EC2" to ("a4 20 01 21 $X 22 $Y 01 02" to EC2_KEY),
                "RSA" to ("a3 20 41 01 21 41 01 01 03" to RSA_KEY),
                "symmetric" to ("a2 20 $K 01 04" to SYMMETRIC_KEY),
            ),
            nameFn = { it.first },
        ) test { (_, inputs) ->
            key(inputs.first) shouldBe key(inputs.second)
        }
    }

    "unknown labels are dropped" - {
        data(
            "unknown labels",
            listOf(
                "int label, text value" to "1863 65 68656c6c6f",
                "int label, nested map value" to "1864 a1 01 82 01 02",
                "text label" to "63 666f6f 01",
                "text label kty is not label 1" to "63 6b7479 04",
                "tagged map value" to "1865 d818 41 00",
            ),
            nameFn = { it.first }
        ) test { (_, entry) ->
            key("a5 01 02 20 01 21 $X 22 $Y $entry") shouldBe key(EC2_KEY)
        }

        property(
            "whatever the value of an unknown label",
            Arb.cborDataItem(),
            iterations = 128,
            nameFn = { index, value -> "$index: ${value.toHexString().take(40)}" },
        ) test { value ->
            key(bytes("a5 01 02 20 01 21 $X 22 $Y 1863") + value) shouldBe key(EC2_KEY)
        }
    }

    "an unknown int kty decodes to an UNKNOWN type" - {
        data(
            "kty",
            listOf(
                "unknown int, first" to ("a2 01 1863 20 41 00" to 99),
                "unknown int, last" to ("a2 20 41 00 01 1863" to 99),
                // WalnutDSA-like (kty 6): -1 and -2 are uint, -4 an array
                "unknown, first, non-bstr parameters" to ("a4 01 06 20 05 21 05 23 81 01" to 6),
                "unknown, last, non-bstr parameters" to ("a4 20 05 21 05 23 81 01 01 06" to 6),
            ),
            nameFn = { it.first }
        ) - { (_, case) ->
            val (input, value) = case
            val decoded = key(input)
            "keeping its value" { decoded.type shouldBe CoseKeyType.UNKNOWN(value) }
            "without key parameters" { decoded.keyParams.shouldBeNull() }
        }
    }

    "a text or absent kty decodes to null" - {
        data(
            "kty",
            listOf(
                "text" to "a2 01 63 454332 20 01",
                "text, last, before int crv" to "a2 20 01 01 63 454332",
                "absent" to "a1 20 41 00",
            ),
            nameFn = { it.first }
        ) - { (_, input) ->
            val decoded = key(input)
            "with a null type" { decoded.type.shouldBeNull() }
            "without key parameters" { decoded.keyParams.shouldBeNull() }
        }
    }

    "an unknown int crv decodes to an UNKNOWN curve" - {
        val decoded = key("a4 01 02 20 1863 21 $X 22 $Y")
        "with the key type kept" { decoded.type shouldBe CoseKeyType.EC2 }
        "keeping its value" {
            decoded.keyParams.shouldBeInstanceOf<CoseKeyParams.EcYByteArrayParams>().curve shouldBe
                    CoseEllipticCurve.UNKNOWN(99)
        }
    }

    "a text crv decodes to null" - {
        data(
            "crv",
            listOf(
                "text" to "a4 01 02 20 65 502d323536 21 $X 22 $Y",
                "text, before kty" to "a4 20 65 502d323536 01 02 21 $X 22 $Y",
            ),
            nameFn = { it.first }
        ) - { (_, input) ->
            val decoded = key(input)
            "with the key type kept" { decoded.type shouldBe CoseKeyType.EC2 }
            "with a null curve" {
                decoded.keyParams.shouldBeInstanceOf<CoseKeyParams.EcYByteArrayParams>().curve.shouldBeNull()
            }
        }
    }

    "an unknown key alg keeps its identifier" - {
        data(
            "alg",
            listOf(
                "int" to ("a5 01 02 03 1863 20 01 21 $X 22 $Y" to UNKNOWN_99),
                "text" to ("a5 01 02 03 63 666f6f 20 01 21 $X 22 $Y" to CoseAlgorithm.UNKNOWN(CoseIdentifier.Text("foo"))),
            ),
            nameFn = { it.first }
        ) - { (_, case) ->
            val (input, expected) = case
            "as CoseAlgorithm.UNKNOWN" { key(input).algorithm shouldBe expected }
            "and writes it back" { key(input).encoded() shouldBe bytes(input) }
        }
    }

    "CoseAlgorithm.UNKNOWN" - {
        "equals an UNKNOWN with the same identifier" {
            CoseAlgorithm.UNKNOWN(CoseIdentifier.Numeric(99)) shouldBe UNKNOWN_99
        }
        "differs from the known algorithm with the same identifier" {
            CoseAlgorithm.UNKNOWN(CoseIdentifier.Numeric(-7)) shouldNotBe CoseAlgorithm.Signature.ES256
        }
        "differs between an int and a text identifier" {
            CoseAlgorithm.UNKNOWN(CoseIdentifier.Text("99")) shouldNotBe UNKNOWN_99
        }
        "is not part of the entries" {
            CoseAlgorithm.entries.none { it is CoseAlgorithm.UNKNOWN } shouldBe true
        }
        @Suppress("DEPRECATION")
        "coseValue (deprecated)" - {
            "is the integer identifier" { UNKNOWN_99.coseValue shouldBe 99 }
            "throws for a text identifier" {
                shouldThrow<UnsupportedCryptoException> { CoseAlgorithm.UNKNOWN(CoseIdentifier.Text("foo")).coseValue }
            }
            "of a known algorithm is its identifier" {
                val algorithm: CoseAlgorithm = CoseAlgorithm.Signature.ES256
                algorithm.coseValue shouldBe -7
            }
        }
        "is rejected in the header alg" - {
            data(
                "header alg",
                listOf("unknown int" to "a1 01 1863", "text" to "a1 01 63 666f6f"),
                nameFn = { it.first },
            ) test { (_, input) ->
                shouldThrow<SerializationException> {
                    coseCompliantSerializer.decodeFromByteArray(TestCoseHeader.serializer(), bytes(input))
                }
            }
        }
    }

    "an algorithm of another family" - {
        data(
            "keys",
            listOf(
                "HS256 on EC2" to ("a5 01 02 03 05 20 01 21 $X 22 $Y" to CoseAlgorithm.MAC.HS256),
                "HS256 on RSA" to ("a4 01 03 03 05 20 41 01 21 41 01" to CoseAlgorithm.MAC.HS256),
                "ES256 on symmetric" to ("a3 01 04 03 26 20 $K" to CoseAlgorithm.Signature.ES256),
            ),
            nameFn = { it.first }
        ) - { (_, case) ->
            val (input, expected) = case
            "is kept on decoding" { key(input).algorithm shouldBe expected }
            "is written back" { key(input).encoded() shouldBe bytes(input) }
        }
        "on a symmetric key makes toSymmetricKey throw UnsupportedCryptoException" {
            shouldThrow<UnsupportedCryptoException> { key("a3 01 04 03 26 20 $K").toSymmetricKey() }
        }
    }

    "private key parameters are dropped" - {
        data(
            "keys",
            listOf(
                "EC2 d (-4)" to ("a5 01 02 20 01 21 $X 22 $Y 23 41 01" to EC2_KEY),
                "RSA d (-3, RFC 8230)" to ("a4 01 03 20 41 01 21 41 01 22 41 02" to RSA_KEY),
                "RSA p (-4) to t_i (-12)" to
                        ("ac 01 03 20 41 01 21 41 01 23 41 01 24 41 01 25 41 01 26 41 01 27 41 01 28 80 29 41 01 2a 41 01 2b 41 01" to RSA_KEY),
                "AKP priv (-2)" to ("a4 01 07 03 1863 20 41 01 21 41 02" to "a3 01 07 03 1863 20 41 01"),
            ),
            nameFn = { it.first }
        ) test { (_, case) ->
            key(case.first) shouldBe key(case.second)
        }
    }

    "key_ops" - {
        "keeps an unknown int value" {
            key("a3 01 04 04 82 01 1863 20 $K").operations shouldBe
                    setOf(CoseKeyOperation.SIGN, CoseKeyOperation.UNKNOWN(CoseIdentifier.Numeric(99)))
        }
        "keeps a text value" {
            key("a3 01 04 04 81 63 666f6f 20 $K").operations shouldBe
                    setOf(CoseKeyOperation.UNKNOWN(CoseIdentifier.Text("foo")))
        }
        "writes unknown values back" {
            key("a3 01 04 04 82 1863 63 666f6f 20 $K").encoded() shouldBe bytes("a3 01 04 04 82 1863 63 666f6f 20 $K")
        }
        "merges duplicates" {
            key("a3 01 04 04 82 01 01 20 $K").operations shouldBe setOf(CoseKeyOperation.SIGN)
        }
        "keeps the order of the received values" {
            key("a3 01 04 04 83 0a 1863 09 20 $K").operations.shouldNotBeNull().toList() shouldContainExactly listOf(
                CoseKeyOperation.MAC_VERIFY, CoseKeyOperation.UNKNOWN(CoseIdentifier.Numeric(99)), CoseKeyOperation.MAC_CREATE
            )
        }
    }

    "CoseKeyOperation" - {
        "UNKNOWN is not part of the entries" {
            CoseKeyOperation.entries.none { it is CoseKeyOperation.UNKNOWN } shouldBe true
        }
        "UNKNOWN differs from the known operation with the same identifier" {
            CoseKeyOperation.UNKNOWN(CoseIdentifier.Numeric(1)) shouldNotBe CoseKeyOperation.SIGN
        }
        "known operations have an integer identifier" {
            CoseKeyOperation.SIGN.identifier shouldBe CoseIdentifier.Numeric(1)
        }
        @Suppress("DEPRECATION")
        "value (deprecated)" - {
            "is the integer identifier" { CoseKeyOperation.MAC_VERIFY.value shouldBe 10 }
            "throws for a text identifier" {
                shouldThrow<UnsupportedCryptoException> { CoseKeyOperation.UNKNOWN(CoseIdentifier.Text("foo")).value }
            }
        }
        "decodes an unknown value on its own" {
            coseCompliantSerializer.decodeFromByteArray(CoseKeyOperationSerializer, bytes("1863")) shouldBe
                    CoseKeyOperation.UNKNOWN(CoseIdentifier.Numeric(99))
        }
    }

    "CoseKeyTypeSerializer on its own throws SerializationException" - {
        data(
            "kty",
            listOf("unknown int" to "1863", "text" to "63 454332", "byte string" to "41 02"),
            nameFn = { it.first },
        ) test { (_, input) ->
            shouldThrow<SerializationException> {
                coseCompliantSerializer.decodeFromByteArray(CoseKeyTypeSerializer, bytes(input))
            }
        }
    }

    "malformed input throws SerializationException" - {
        data(
            "inputs",
            listOf(
                "not a map" to "81 01",
                "x is an int" to "a4 01 02 20 01 21 05 22 $Y",
                "y is an int" to "a4 01 02 20 01 21 $X 22 01",
                "crv is a byte string" to "a4 01 02 20 41 01 21 $X 22 $Y",
                "RSA n is an int" to "a3 01 03 20 01 21 41 01",
                "kty is an array" to "a2 01 81 02 20 01",
                "alg is a byte string" to "a3 01 04 03 41 01 20 $K",
                "alg is out of Int range" to "a3 01 04 03 1b 0000000100000000 20 $K",
                "key_ops is no array" to "a3 01 04 04 01 20 $K",
                "key_ops item is a map" to "a3 01 04 04 81 a0 20 $K",
                "key_ops item is out of Int range" to "a3 01 04 04 81 1b 0000000100000000 20 $K",
                "map key is an array" to "a3 01 04 81 01 01 20 $K",
                "map key is tagged" to "a2 c1 01 04 20 $K",
                "kid is an int" to "a3 01 04 02 01 20 $K",
                "Base IV is an int" to "a3 01 04 05 01 20 $K",
                "duplicate label" to "a3 01 04 20 $K 20 $K",
                "duplicate kty" to "a3 01 04 01 04 20 $K",
                "symmetric without k" to "a1 01 04",
                "AKP without alg" to "a2 01 07 20 41 01",
                "AKP without pub" to "a2 01 07 03 26",
            ),
            nameFn = { it.first }
        ) test { (_, input) ->
            shouldThrow<SerializationException> { key(input) }
        }

        property(
            "any CBOR item decodes as a key or throws SerializationException",
            Arb.cborDataItem(),
            iterations = 256,
            nameFn = { index, value -> "$index: ${value.toHexString().take(40)}" },
        ) test { input ->
            val failure = try {
                val _ = key(input)
                null
            } catch (e: Throwable) {
                e
            }
            if (failure != null) failure.shouldBeInstanceOf<SerializationException>()
        }

        data(
            "key types",
            listOf("EC2" to "02", "RSA" to "03", "symmetric" to "04", "AKP" to "07", "unknown" to "1863"),
            nameFn = { it.first },
        ) - { (_, kty) ->
            data(
                "labels",
                listOf(
                    Label("kid", 2), Label("alg", 3), Label("key_ops", 4), Label("Base IV", 5),
                    Label("-1", -1), Label("-2", -2), Label("-3", -3), Label("-4", -4),
                ),
                nameFn = { it.name },
            ) - { label ->
                property(
                    "any value decodes or throws SerializationException",
                    Arb.cborDataItem(),
                    iterations = 16,
                    nameFn = { index, value -> "$index: ${value.toHexString().take(40)}" },
                ) test { value ->
                    val failure = try {
                        val _ = key(bytes("a2 01 $kty ${label.hex}") + value)
                        null
                    } catch (e: Throwable) {
                        e
                    }
                    if (failure != null) failure.shouldBeInstanceOf<SerializationException>()
                }
            }
        }
    }

    "embedded" - {
        "in a class, with an unknown label inside" {
            // {1: {1: 4, 99: [1], -1: k}, 2: 7}
            val holder = coseCompliantSerializer.decodeFromByteArray(
                KeyHolder.serializer(), bytes("a2 01 a3 01 04 1863 81 01 20 $K 02 07")
            )
            holder.key shouldBe key(SYMMETRIC_KEY)
            holder.after shouldBe 7
        }
        "in a list, next to a key of an unknown type" {
            val keys = coseCompliantSerializer.decodeFromByteArray(
                ListSerializer(CoseKey.serializer()),
                bytes("82 a3 01 04 1863 81 01 20 $K a2 01 1863 20 41 00")
            )
            keys.map { it.type } shouldBe listOf(CoseKeyType.SYMMETRIC, CoseKeyType.UNKNOWN(99))
        }
    }

    "plain kotlinx Cbor" - {
        "refuses to decode, naming coseCompliantSerializer" {
            shouldThrow<SerializationException> {
                @OptIn(SignumInternals::class) structuredCose.cbor.decodeFromByteArray(CoseKey.serializer(), bytes(EC2_KEY))
            }.message shouldContain "coseCompliantSerializer"
        }
        data(
            "byte string parameters without alwaysUseByteString",
            listOf("RSA n" to RSA_KEY, "symmetric k" to SYMMETRIC_KEY),
            nameFn = { it.first },
        ) test { (_, input) ->
            val encoded = Cbor.CoseCompliant.encodeToByteArray(CoseKey.serializer(), key(input))
            CborRaw.deserialize(encoded)[-1L].shouldNotBeNull().type shouldBe CborRaw.Type.BYTE_STRING
        }
    }

    "a key of unknown type keeps kty, but not the key type parameters" {
        key("a4 01 1863 02 41 01 03 26 20 41 00").encoded() shouldBe bytes("a3 01 1863 02 41 01 03 26")
    }

    "a key with a text kty encodes without kty" {
        key("a3 01 63 454332 02 41 01 03 26").encoded() shouldBe bytes("a2 02 41 01 03 26")
    }

    "forMacKey" - {
        val macKey = CoseKey.forMacKey(HMAC.SHA256, bytes("0102030405060708"), null, CoseKeyOperation.MAC_CREATE)
        "creates a symmetric key" { macKey.type shouldBe CoseKeyType.SYMMETRIC }
        "creates a key with the MAC algorithm" { macKey.algorithm shouldBe CoseAlgorithm.MAC.HS256 }
        "creates a key whose toSymmetricKey names the MAC algorithm in an UnsupportedCryptoException" {
            shouldThrow<UnsupportedCryptoException> { macKey.toSymmetricKey() }.message shouldContain "MAC"
        }
    }

    "SymmetricKey.toCoseKey" - {
        data(
            "content encryption algorithm",
            listOf(
                SymmetricEncryptionAlgorithm.AES_128.GCM to CoseAlgorithm.SymmetricEncryption.A128GCM,
                SymmetricEncryptionAlgorithm.AES_192.GCM to CoseAlgorithm.SymmetricEncryption.A192GCM,
                SymmetricEncryptionAlgorithm.AES_256.GCM to CoseAlgorithm.SymmetricEncryption.A256GCM,
                SymmetricEncryptionAlgorithm.ChaCha20Poly1305 to CoseAlgorithm.SymmetricEncryption.ChaCha20Poly1305,
            ),
            nameFn = { "${it.second}" },
        ) - { (algorithm, expected) ->
            val key = algorithm.keyFrom(ByteArray(algorithm.keySize.bytes.toInt()) { 7 })
            "names the built-in COSE algorithm by default" { key.toCoseKey().algorithm shouldBe expected }
            "round-trips to the same key" { key.toCoseKey().toSymmetricKey() shouldBe key }
        }
        @OptIn(HazardousMaterials::class)
        val unmapped = SymmetricEncryptionAlgorithm.AES_128.CBC.PLAIN.keyFrom(ByteArray(16) { 7 })
        "rejects a key without a built-in COSE algorithm" {
            shouldThrow<UnsupportedCryptoException> { unmapped.toCoseKey() }
        }
        "uses an explicitly given algorithm" {
            unmapped.toCoseKey(algorithm = CoseAlgorithm.SymmetricEncryption.A128GCM).algorithm shouldBe
                    CoseAlgorithm.SymmetricEncryption.A128GCM
        }
    }

    "fromDid" - {
        val did = key(EC2_KEY).toPublicKey().didEncoded
        "sets the DID as kid" { CoseKey.fromDid(did).keyId shouldBe did.encodeToByteArray() }
        "sets the canonical DID as kid for another multibase spelling" {
            val base64 = "did:key:" + did.removePrefix("did:key:").multibaseDecode()!!.multibaseEncode(MultiBase.Base.BASE64)
            CoseKey.fromDid(base64).keyId shouldBe did.encodeToByteArray()
        }
        "keeps a fragment naming the key in the canonical kid" {
            val id = did.removePrefix("did:key:")
            CoseKey.fromDid("$did#$id").keyId shouldBe "$did#$id".encodeToByteArray()
        }
        "decodes the key of the DID" { CoseKey.fromDid(did).toPublicKey() shouldBe PublicKey.fromDid(did) }
    }

    "the thumbprint URI of a key without a defined thumbprint throws IllegalArgumentException" {
        shouldThrow<IllegalArgumentException> { key("a2 01 1863 20 41 00").coseKeyThumbprintUri }
    }

    "identifiers serialize as int or text" - {
        data(
            "identifiers",
            listOf(
                "int" to (CoseIdentifier.Numeric(-7) to "26"),
                "text" to (CoseIdentifier.Text("foo") to "63 666f6f"),
            ),
            nameFn = { it.first },
        ) - { (_, case) ->
            val (identifier, encoded) = case
            "encode" { coseCompliantSerializer.encodeToByteArray(CoseIdentifierSerializer, identifier) shouldBe bytes(encoded) }
            "decode" { coseCompliantSerializer.decodeFromByteArray(CoseIdentifierSerializer, bytes(encoded)) shouldBe identifier }
        }
        "reject a byte string" {
            shouldThrow<SerializationException> {
                coseCompliantSerializer.decodeFromByteArray(CoseIdentifierSerializer, bytes("41 01"))
            }
        }
    }
}

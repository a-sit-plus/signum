@file:OptIn(at.asitplus.signum.indispensable.SecretExposure::class)

package at.asitplus.signum.indispensable.sign.mldsa

import at.asitplus.awesn1.Asn1BitString
import at.asitplus.awesn1.Asn1Null
import at.asitplus.awesn1.Asn1OctetString
import at.asitplus.awesn1.crypto.Pkcs8PrivateKeyInfo
import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.io.UVarInt.Companion.varint
import at.asitplus.io.multibaseDecode
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.installIndispensableMlDsa
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldStartWith
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.property.Arb
import io.kotest.property.arbitrary.byte
import io.kotest.property.arbitrary.byteArray
import io.kotest.property.arbitrary.constant
import io.kotest.property.arbitrary.filter
import io.kotest.property.arbitrary.int

private val MlDsaParameterSet.publicKeyBytes get() = publicKeyLength.bytes.toInt()
private val MlDsaParameterSet.expandedKeyBytes get() = expandedPrivateKeyLength.bytes.toInt()

/** Arbitrary raw public keys of [set]: Indispensable ML-DSA does not check the key's mathematical validity. */
private fun rawPublicKeys(set: MlDsaParameterSet) = Arb.byteArray(Arb.constant(set.publicKeyBytes), Arb.byte())

/** Minimal DER TLV, for hand-built (and deliberately malformed) encodings. */
private fun tlv(tag: Int, content: ByteArray): ByteArray {
    val length = when {
        content.size < 0x80 -> byteArrayOf(content.size.toByte())
        content.size < 0x100 -> byteArrayOf(0x81.toByte(), content.size.toByte())
        else -> byteArrayOf(0x82.toByte(), (content.size shr 8).toByte(), content.size.toByte())
    }
    return byteArrayOf(tag.toByte()) + length + content
}

private fun pkcs8(set: MlDsaParameterSet, privateKey: ByteArray) =
    Pkcs8PrivateKeyInfo(set.algorithmIdentifier, Asn1OctetString(privateKey))

val MlDsaEncodingTest by matrixSuite {
    Signum.installIndispensableMlDsa()

    data("did:key", MlDsaParameterSet.entries, nameFn = { it.jcaName }) - { set ->
        // The multicodec table: mldsa-65-pub = 0x1211, mldsa-87-pub = 0x1212, as unsigned varints.
        val codecBytes = when (set) {
            MlDsaParameterSet.ML_DSA_65 -> byteArrayOf(0x91.toByte(), 0x24)
            MlDsaParameterSet.ML_DSA_87 -> byteArrayOf(0x92.toByte(), 0x24)
        }

        property("round trips restore the key", rawPublicKeys(set), iterations = 16) test { raw ->
            val key = MlDsaPublicKey(set, raw)
            PublicKey.fromDid(key.didEncoded) shouldBe key
        }

        "encodes the multicodec followed by the raw FIPS 204 public key" {
            val raw = ByteArray(set.publicKeyBytes) { it.toByte() }
            val did = MlDsaPublicKey(set, raw).didEncoded
            did shouldStartWith "did:key:z"
            did.removePrefix("did:key:").multibaseDecode() shouldBe codecBytes + raw
        }

        property(
            "keys of the wrong length are rejected",
            Arb.int(0..2 * set.publicKeyBytes).filter { it != set.publicKeyBytes },
            iterations = 32,
        ) test { length ->
            shouldThrow<IllegalArgumentException> { MlDsaAsn1Provider.decodeFromDidKey(set.didCodec, ByteArray(length)) }
        }
    }

    "did:key codecs of other algorithms are declined" - {
        "ML-DSA-44 (mldsa-44-pub)" {
            MlDsaAsn1Provider.decodeFromDidKey(0x1210u.varint, ByteArray(1312)) shouldBe null
        }
        "P-256" {
            MlDsaAsn1Provider.decodeFromDidKey(EcdsaPublicKey.DID_KEY_CODEC_P256, ByteArray(33)) shouldBe null
        }
    }

    data("SubjectPublicKeyInfo", MlDsaParameterSet.entries, nameFn = { it.jcaName }) - { set ->
        val raw = ByteArray(set.publicKeyBytes) { (it * 3).toByte() }
        fun spki(parameters: at.asitplus.awesn1.Asn1Element?) = SubjectPublicKeyInfo(X509AlgorithmIdentifier(set.oid, parameters), Asn1BitString(raw))
        val absent = Signum.Der.encodeToByteArray(SubjectPublicKeyInfo.serializer(), spki(null))
        val withNull = Signum.Der.encodeToByteArray(SubjectPublicKeyInfo.serializer(), spki(Asn1Null))

        "NULL parameters decode like absent parameters" - {
            "equal" { PublicKey.fromAsn1(withNull) shouldBe PublicKey.fromAsn1(absent) }
            "same hashCode" { PublicKey.fromAsn1(withNull).hashCode() shouldBe PublicKey.fromAsn1(absent).hashCode() }
        }
        "a key decoded with NULL parameters re-encodes with NULL parameters" {
            PublicKey.fromAsn1(withNull).shouldBeInstanceOf<MlDsaPublicKey>().asn1.toDer() shouldBe withNull
        }
        "a key decoded without parameters re-encodes without parameters" {
            PublicKey.fromAsn1(absent).asn1.toDer() shouldBe absent
        }
        "a newly constructed key encodes absent parameters" {
            MlDsaPublicKey(set, raw).asn1.toDer() shouldBe absent
        }
        "other parameters are rejected, not declined" {
            shouldThrow<IllegalArgumentException> { MlDsaAsn1Provider.decodeFromAsn1(spki(Asn1.Sequence { })) }
        }
    }

    data("PKCS#8", MlDsaParameterSet.entries, nameFn = { it.jcaName }) - { set ->
        val seed = ByteArray(MlDsaPrivateKey.SEED_SIZE) { (it + 1).toByte() }
        val expanded = ByteArray(set.expandedKeyBytes) { (it * 7).toByte() }
        val key = MlDsaPrivateKey.WithoutPublicKey(set, seed, null)
        fun info(parameters: at.asitplus.awesn1.Asn1Element?) =
            Pkcs8PrivateKeyInfo(X509AlgorithmIdentifier(set.oid, parameters), Asn1OctetString(tlv(0x80, seed)))
        val absent = Signum.Der.encodeToByteArray(Pkcs8PrivateKeyInfo.serializer(), info(null))
        val withNull = Signum.Der.encodeToByteArray(Pkcs8PrivateKeyInfo.serializer(), info(Asn1Null))

        "NULL parameters decode like absent parameters" - {
            "equal" { PrivateKey.fromAsn1(withNull) shouldBe PrivateKey.fromAsn1(absent) }
            "same hashCode" { PrivateKey.fromAsn1(withNull).hashCode() shouldBe PrivateKey.fromAsn1(absent).hashCode() }
            "equal to the constructed key" { PrivateKey.fromAsn1(withNull) shouldBe key }
        }
        "a key decoded with NULL parameters re-encodes with NULL parameters" {
            PrivateKey.fromAsn1(withNull).shouldBeInstanceOf<MlDsaPrivateKey>().asn1.toDer() shouldBe withNull
        }
        "a newly constructed key encodes absent parameters" {
            key.asn1.toDer() shouldBe absent
        }
        "other parameters are rejected, not declined" {
            shouldThrow<IllegalArgumentException> { MlDsaAsn1Provider.decodeFromAsn1(info(Asn1.Sequence { })) }
        }

        // RFC 9881 Section 6 forms, built by hand as the expected bytes.
        val forms = mapOf(
            "seed is [0] IMPLICIT OCTET STRING" to
                    (MlDsaPrivateKey.WithoutPublicKey(set, seed, null) to tlv(0x80, seed)),
            "expandedKey is an OCTET STRING" to
                    (MlDsaPrivateKey.WithoutPublicKey(set, null, expanded) to tlv(0x04, expanded)),
            "both is a SEQUENCE of two OCTET STRINGs" to
                    (MlDsaPrivateKey.WithoutPublicKey(set, seed, expanded) to tlv(0x30, tlv(0x04, seed) + tlv(0x04, expanded))),
        )
        data("private key forms", forms, nameFn = { it.first }) - { (_, form) ->
            val (formKey, bytes) = form
            "encode to the RFC 9881 bytes" {
                formKey.asn1.toRepresentation().privateKey.content shouldBe bytes
            }
            "decode to the key" {
                MlDsaAsn1Provider.decodeFromAsn1(pkcs8(set, bytes)) shouldBe formKey
            }
            "round trip byte-exactly" {
                val der = formKey.asn1.toDer()
                PrivateKey.fromAsn1(der).asn1.toDer() shouldBe der
            }
        }

        val malformed = mapOf(
            "a seed with a wrong tag" to tlv(0x81, seed),
            "a constructed seed" to tlv(0xA0, tlv(0x04, seed)),
            "a seed that is too short" to tlv(0x80, seed.copyOf(31)),
            "a seed that is too long" to tlv(0x80, seed + 0),
            "an expanded key that is too short" to tlv(0x04, expanded.copyOf(expanded.size - 1)),
            "an expanded key that is too long" to tlv(0x04, expanded + 0),
            "both with a short seed" to tlv(0x30, tlv(0x04, seed.copyOf(31)) + tlv(0x04, expanded)),
            "both with a short expanded key" to tlv(0x30, tlv(0x04, seed) + tlv(0x04, expanded.copyOf(expanded.size - 1))),
            "both with an extra element" to tlv(0x30, tlv(0x04, seed) + tlv(0x04, expanded) + tlv(0x04, seed)),
            "both with a missing element" to tlv(0x30, tlv(0x04, seed)),
            "trailing bytes" to tlv(0x80, seed) + byteArrayOf(0x05, 0x00),
        )
        data("malformed private keys are rejected, not declined", malformed, nameFn = { it.first }) test { (_, bytes) ->
            shouldThrow<IllegalArgumentException> { MlDsaAsn1Provider.decodeFromAsn1(pkcs8(set, bytes)) }
                .message shouldBe "Malformed ${set.jcaName} private key"
        }
    }
}

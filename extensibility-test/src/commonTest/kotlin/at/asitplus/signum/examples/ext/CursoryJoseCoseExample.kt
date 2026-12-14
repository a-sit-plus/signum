@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.examples.ext

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.SignatureFormatProvider
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseHeader
import at.asitplus.signum.indispensable.cosef.CoseKey
import at.asitplus.signum.indispensable.cosef.CoseKeyParams
import at.asitplus.signum.indispensable.cosef.CoseKeyType
import at.asitplus.signum.indispensable.cosef.CosePublicKeyFormatProvider
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.CoseSignatureAlgorithmProvider
import at.asitplus.signum.indispensable.cosef.CoseSignatureValue
import at.asitplus.signum.indispensable.cosef.CoseSigner
import at.asitplus.signum.indispensable.cosef.coseBytes
import at.asitplus.signum.indispensable.cosef.coseKey
import at.asitplus.signum.indispensable.cosef.installCosef
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.cosef.toCoseAlgorithm
import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.JwsHeader
import at.asitplus.signum.indispensable.josef.JwsSignatureAlgorithmProvider
import at.asitplus.signum.indispensable.josef.JwsSignatureValue
import at.asitplus.signum.indispensable.josef.JwkPublicKeyFormatProvider
import at.asitplus.signum.indispensable.josef.JwkType
import at.asitplus.signum.indispensable.josef.JwsSigner
import at.asitplus.signum.indispensable.josef.installJosef
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.josef.jsonWebKey
import at.asitplus.signum.indispensable.josef.joseBytes
import at.asitplus.signum.indispensable.josef.toJwsAlgorithm
import at.asitplus.signum.indispensable.pki.CertificateChainBytes
import at.asitplus.signum.indispensable.sign.Asn1SignatureAlgorithmProvider
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.indispensable.sourceFormat
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.Transient
import kotlinx.serialization.cbor.CborLabel

// --8<-- [start:ext-cursory-jose-cose-formats]
/* (1)! */ object CursoryJoseCoseFormats : JwsSignatureAlgorithmProvider, CoseSignatureAlgorithmProvider,
        Asn1SignatureAlgorithmProvider by CursoryFormats, SignatureFormatProvider by CursoryFormats {

    /* (2)! */ val CURSORY_JWS = JwsAlgorithm.Signature("X-CURSORY", CursorySignatureScheme)
    /* (3)! */ val CURSORY_COSE = CoseAlgorithm.Signature(-65600, CursorySignatureScheme)

    /* (4)! */ override fun decodeFromJws(identifier: String) = CURSORY_JWS.takeIf { it.identifier == identifier }
        override fun decodeFromCose(value: Int) = CURSORY_COSE.takeIf { it.coseValue == value }

    /* (5)! */ override fun encodeToJws(value: SignatureAlgorithm) = CURSORY_JWS.takeIf { value == CursorySignatureScheme }
        override fun encodeToCose(value: SignatureAlgorithm) = CURSORY_COSE.takeIf { value == CursorySignatureScheme }

    /* (6)! */ override fun parseJwsSignature(signatureAlgorithm: SignatureAlgorithm, signature: JwsSignatureValue) =
            parse(signatureAlgorithm, signature.bytes)

        override fun parseCoseSignature(signatureAlgorithm: SignatureAlgorithm, signature: CoseSignatureValue) =
            parse(signatureAlgorithm, signature.bytes)

    /* (7)! */ override fun encodeToJws(value: Signature) = encode(value)?.let(::JwsSignatureValue)
        override fun encodeToCose(value: Signature) = encode(value)?.let(::CoseSignatureValue)

    /* (8)! */ private fun parse(signatureAlgorithm: SignatureAlgorithm, bytes: ByteArray): Signature? =
            bytes.takeIf { signatureAlgorithm == CursorySignatureScheme }?.let {
            /* (9)! */ require(it.size == 1 && it[0] in 0..1) { "A cursory signature is a single byte, 0 or 1" }
                CursorySignature(it[0] == 1.toByte())
            }

        private fun encode(value: Signature): ByteArray? =
            (value as? CursorySignature)?.let { byteArrayOf(if (it.bit) 1 else 0) }
    }
// --8<-- [end:ext-cursory-jose-cose-formats]

// --8<-- [start:ext-cursory-key-formats]
/* (1)! */ object CursoryKeyFormats : JwkPublicKeyFormatProvider, CosePublicKeyFormatProvider {

    /* (2)! */ override fun encodeToJwk(value: PublicKey) = (value as? CursoryPublicKey)?.let {
            JsonWebKey(type = JwkType.AKP, algorithm = CursoryJoseCoseFormats.CURSORY_JWS, pub = it.pub())
        }

        override fun encodeToCose(value: PublicKey) = (value as? CursoryPublicKey)?.let {
            CoseKey(
                type = CoseKeyType.AKP,
                algorithm = CursoryJoseCoseFormats.CURSORY_COSE,
                keyParams = CoseKeyParams.AkpParams(it.pub()),
            )
        }

    /* (3)! */ override fun decodeFromJwk(jwk: JsonWebKey) =
            if (jwk.type !== JwkType.AKP || (jwk.algorithm as? JwsAlgorithm.Signature)?.algorithm != CursorySignatureScheme) null
            else decode(jwk.pub)

        override fun decodeFromCose(key: CoseKey) =
            if (key.type !== CoseKeyType.AKP || (key.algorithm as? CoseAlgorithm.Signature)?.algorithm != CursorySignatureScheme) null
            else decode((key.keyParams as? CoseKeyParams.AkpParams)?.pub)

        private fun CursoryPublicKey.pub() = byteArrayOf(if (bit) 1 else 0)

    /* (4)! */ private fun decode(pub: ByteArray?): CursoryPublicKey {
            require(pub != null && pub.size == 1 && pub[0] in 0..1) { "A cursory public key is a single byte, 0 or 1" }
            return CursoryPublicKey(pub[0] == 1.toByte())
        }
    }
// --8<-- [end:ext-cursory-key-formats]

// --8<-- [start:ext-cursory-jose-cose-register]
    private val cursoryJoseCose by lazy {
    /* (1)! */ Signum.installJosef()
        Signum.installCosef()
    /* (2)! */ ServiceLoader.register<JwsSignatureAlgorithmProvider>(CursoryJoseCoseFormats)
        ServiceLoader.register<CoseSignatureAlgorithmProvider>(CursoryJoseCoseFormats)
        ServiceLoader.register<JwkPublicKeyFormatProvider>(CursoryKeyFormats)
        ServiceLoader.register<CosePublicKeyFormatProvider>(CursoryKeyFormats)
    }

/* (3)! */ fun Signum.installCursoryJoseCose() { cursoryJoseCose }
// --8<-- [end:ext-cursory-jose-cose-register]

/** A minimal JWS header: only `alg`. */
@Serializable
private data class CursoryJwsHeader(@SerialName("alg") override val algorithm: JwsAlgorithm) : JwsHeader {
    @Transient override val keyId: String? = null
    @Transient override val type: String? = null
    @Transient override val contentType: String? = null
    @Transient override val certificateChain: CertificateChainBytes? = null
    @Transient override val jsonWebKey: JsonWebKey? = null
    @Transient override val jsonWebKeySetUrl: String? = null
    @Transient override val certificateUrl: String? = null
    @Transient override val certificateSha1Thumbprint: ByteArray? = null
    @Transient override val certificateSha256Thumbprint: ByteArray? = null
    @Transient override val crit: List<String>? = null
}

/** A minimal COSE header: only `alg`. */
@Serializable
private data class CursoryCoseHeader(@CborLabel(1) override val algorithm: CoseAlgorithm? = null) : CoseHeader

private suspend fun ephemeralCursorySigner(keyBit: Boolean) = Signer.Ephemeral { cursory { bit = keyBit } }

/** The compact JWS of the JWS example, signed by [signer] and decoded again. */
private suspend fun receivedJws(signer: Signer): JwsCompact<CursoryJwsHeader, String> {
    val jws = JwsSigner(listOf(signer)).signCompact(CursoryJwsHeader(signer.signatureAlgorithm.toJwsAlgorithm()), "cursory")
    return JwsCompact<CursoryJwsHeader, String>(jws.toString())
}

/** The COSE_Sign1 of the COSE example, signed by [signer] and decoded again. */
private suspend fun receivedSign1(signer: Signer): CoseSign1<CursoryCoseHeader, ByteArray> {
    val header = CursoryCoseHeader(signer.signatureAlgorithm.toCoseAlgorithm())
    val bytes = CoseSigner(signer).sign1(header, byteArrayOf(0x80.toByte())).encodeToByteArray()
    return CoseSign1<CursoryCoseHeader, ByteArray>(bytes)
}

val CursoryJoseCoseExample by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Signum.installCursory()
    // --8<-- [start:ext-cursory-jose-cose-register-call]
/* (1)! */ Signum.installCursoryJoseCose()
    // --8<-- [end:ext-cursory-jose-cose-register-call]

    "The installed scheme" - {
        "maps to its JWS algorithm" {
            CursorySignatureScheme.toJwsAlgorithm() shouldBeSameInstanceAs CursoryJoseCoseFormats.CURSORY_JWS
        }
        "maps to its COSE algorithm" {
            CursorySignatureScheme.toCoseAlgorithm() shouldBeSameInstanceAs CursoryJoseCoseFormats.CURSORY_COSE
        }
    }

    "A compact JWS signed with the cursory scheme" - {
        "names the cursory algorithm and verifies" {
            // --8<-- [start:ext-cursory-jws]
            val signer = Signer.Ephemeral { cursory { bit = true } }
        /* (1)! */ val algorithm = signer.signatureAlgorithm.toJwsAlgorithm()
        /* (2)! */ val jws = JwsSigner(listOf(signer)).signCompact(CursoryJwsHeader(algorithm), "cursory")

        /* (3)! */ val received = JwsCompact<CursoryJwsHeader, String>(jws.toString())
        /* (4)! */ received.header.algorithm shouldBe CursoryJoseCoseFormats.CURSORY_JWS
        /* (5)! */ CursorySignatureScheme.verifierFor(signer.publicKey).verify(received.signatureInput, received.signature)
            // --8<-- [end:ext-cursory-jws]
            CursorySignatureScheme.verifierFor(signer.publicKey)
                .verify(received.signatureInput, received.signature) shouldBe SignatureVerifier.Success
        }
        "decodes a CursorySignature" {
            receivedJws(ephemeralCursorySigner(true)).signature.shouldBeInstanceOf<CursorySignature>()
        }
        "decodes its signature from a JWS signature value" {
            receivedJws(ephemeralCursorySigner(true)).signature.sourceFormat shouldBe "JwsSignatureValue"
        }
        "re-encodes its signature to the signature bytes on the wire" {
            val received = receivedJws(ephemeralCursorySigner(true))
            received.signature.joseBytes shouldBe received.raw.plainSignature
        }
        "fails verification with a forged signature" {
            val signer = ephemeralCursorySigner(true)
            val received = receivedJws(signer)
            val forged = CursorySignature(!(received.signature as CursorySignature).bit)
            shouldThrow<InvalidSignature> {
                CursorySignatureScheme.verifierFor(signer.publicKey).verify(received.signatureInput, forged)
            }
        }
    }

    "A cursory public key" - {
        "converts to an AKP JWK and an AKP COSE_Key and back" {
            val publicKey = ephemeralCursorySigner(true).publicKey

            // --8<-- [start:ext-cursory-akp]
        /* (1)! */ val jwk: JsonWebKey = publicKey.jsonWebKey
        /* (2)! */ val coseKey: CoseKey = publicKey.coseKey
        /* (3)! */ jwk.toPublicKey() shouldBe publicKey
            coseKey.toPublicKey() shouldBe publicKey
            // --8<-- [end:ext-cursory-akp]
        }
        "serializes as an AKP JWK with a one-byte pub" {
            val jwk = ephemeralCursorySigner(true).publicKey.jsonWebKey
            joseCompliantSerializer.encodeToString(JsonWebKey.serializer(), jwk) shouldBe
                    """{"alg":"X-CURSORY","kty":"AKP","pub":"AQ"}"""
        }
        "decodes again from its JWK JSON" {
            val publicKey = ephemeralCursorySigner(true).publicKey
            val json = joseCompliantSerializer.encodeToString(JsonWebKey.serializer(), publicKey.jsonWebKey)
            joseCompliantSerializer.decodeFromString(JsonWebKey.serializer(), json).toPublicKey() shouldBe publicKey
        }
        "decodes again from its COSE_Key CBOR" {
            val publicKey = ephemeralCursorySigner(true).publicKey
            val cbor = coseCompliantSerializer.encodeToByteArray(CoseKey.serializer(), publicKey.coseKey)
            coseCompliantSerializer.decodeFromByteArray(CoseKey.serializer(), cbor).toPublicKey() shouldBe publicKey
        }
        "has a SHA-256 JWK thumbprint" {
            ephemeralCursorySigner(true).publicKey.jsonWebKey.jwkThumbprint shouldContain ":sha-256:"
        }
        "has a 32-byte COSE_Key thumbprint" {
            ephemeralCursorySigner(true).publicKey.coseKey.coseKeyThumbprint().size shouldBe 32
        }
    }

    "An AKP key" - {
        "of the cursory scheme with a malformed pub is reported, not declined" {
            val jwk = ephemeralCursorySigner(true).publicKey.jsonWebKey
            shouldThrow<UnsupportedCryptoException> { jwk.copy(pub = byteArrayOf(1, 1)).toPublicKey() }
                .message shouldContain "single byte"
        }
        "of another algorithm is not the scheme's to decode" - {
            "as JWK" {
                val jwk = ephemeralCursorySigner(true).publicKey.jsonWebKey
                CursoryKeyFormats.decodeFromJwk(jwk.copy(algorithm = JwsAlgorithm.Signature.ES256)) shouldBe null
            }
            "as COSE_Key" {
                val coseKey = ephemeralCursorySigner(true).publicKey.coseKey
                CursoryKeyFormats.decodeFromCose(coseKey.copy(algorithm = CoseAlgorithm.Signature.ES256)) shouldBe null
            }
        }
    }

    "A COSE_Sign1 signed with the cursory scheme" - {
        "names the cursory algorithm and verifies" {
            // --8<-- [start:ext-cursory-cose]
            val signer = Signer.Ephemeral { cursory { bit = false } }
        /* (1)! */ val header = CursoryCoseHeader(signer.signatureAlgorithm.toCoseAlgorithm())
            val bytes = CoseSigner(signer).sign1(header, byteArrayOf(0x80.toByte())).encodeToByteArray()

        /* (2)! */ val received = CoseSign1<CursoryCoseHeader, ByteArray>(bytes)
            received.header.algorithm shouldBe CursoryJoseCoseFormats.CURSORY_COSE
        /* (3)! */ CursorySignatureScheme.verifierFor(signer.publicKey).verify(received.signatureInput(), received.signature)
            // --8<-- [end:ext-cursory-cose]
            CursorySignatureScheme.verifierFor(signer.publicKey)
                .verify(received.signatureInput(), received.signature) shouldBe SignatureVerifier.Success
        }
        "decodes its signature from a COSE signature value" {
            receivedSign1(ephemeralCursorySigner(false)).signature.sourceFormat shouldBe "CoseSignatureValue"
        }
        "re-encodes its signature to the signature bytes on the wire" {
            val received = receivedSign1(ephemeralCursorySigner(false))
            received.signature.coseBytes shouldBe received.raw.plainSignature
        }
        "fails verification with a forged signature" {
            val signer = ephemeralCursorySigner(false)
            val received = receivedSign1(signer)
            val forged = CursorySignature(!(received.signature as CursorySignature).bit)
            shouldThrow<InvalidSignature> {
                CursorySignatureScheme.verifierFor(signer.publicKey).verify(received.signatureInput(), forged)
            }
        }
    }
}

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
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.sign.Asn1SignatureAlgorithmProvider
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.indispensable.sourceFormat
import de.infix.testBalloon.framework.core.testSuite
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

    /* (4)! */ override val knownJwsAlgorithms: Iterable<JwsAlgorithm.Signature> get() = listOf(CURSORY_JWS)
        override val knownCoseAlgorithms: Iterable<CoseAlgorithm.Signature> get() = listOf(CURSORY_COSE)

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
    @Transient override val certificateChain: CertificateChain? = null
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

val CursoryJoseCoseExample by testSuite {
    Signum.installCursory()
    // --8<-- [start:ext-cursory-jose-cose-register-call]
/* (1)! */ Signum.installCursoryJoseCose()
    // --8<-- [end:ext-cursory-jose-cose-register-call]

    test("ext-cursory-jose-cose-register: the scheme maps to its JWS and COSE identifiers") {
        CursorySignatureScheme.toJwsAlgorithm() shouldBeSameInstanceAs CursoryJoseCoseFormats.CURSORY_JWS
        CursorySignatureScheme.toCoseAlgorithm() shouldBeSameInstanceAs CursoryJoseCoseFormats.CURSORY_COSE
    }

    test("ext-cursory-jws: a compact JWS signed and verified with the cursory scheme") {
        // --8<-- [start:ext-cursory-jws]
        val signer = Signer.Ephemeral { cursory { bit = true } }
    /* (1)! */ val algorithm = signer.signatureAlgorithm.toJwsAlgorithm()
    /* (2)! */ val jws = JwsSigner(listOf(signer)).signCompact(CursoryJwsHeader(algorithm), "cursory")

    /* (3)! */ val received = JwsCompact<CursoryJwsHeader, String>(jws.toString())
    /* (4)! */ received.header.algorithm shouldBe CursoryJoseCoseFormats.CURSORY_JWS
    /* (5)! */ CursorySignatureScheme.verifierFor(signer.publicKey).verify(received.signatureInput, received.signature)
        // --8<-- [end:ext-cursory-jws]
        received.signature.shouldBeInstanceOf<CursorySignature>()
        received.signature.sourceFormat shouldBe "JwsSignatureValue"
        received.signature.joseBytes shouldBe received.raw.plainSignature
        CursorySignatureScheme.verifierFor(signer.publicKey)
            .verify(received.signatureInput, received.signature) shouldBe SignatureVerifier.Success
        val forged = CursorySignature(!(received.signature as CursorySignature).bit)
        shouldThrow<InvalidSignature> {
            CursorySignatureScheme.verifierFor(signer.publicKey).verify(received.signatureInput, forged)
        }
    }

    test("ext-cursory-akp: a cursory public key as AKP JWK and AKP COSE_Key") {
        val publicKey = Signer.Ephemeral { cursory { bit = true } }.publicKey

        // --8<-- [start:ext-cursory-akp]
    /* (1)! */ val jwk: JsonWebKey = publicKey.jsonWebKey
    /* (2)! */ val coseKey: CoseKey = publicKey.coseKey
    /* (3)! */ jwk.toPublicKey() shouldBe publicKey
        coseKey.toPublicKey() shouldBe publicKey
        // --8<-- [end:ext-cursory-akp]
        val json = joseCompliantSerializer.encodeToString(JsonWebKey.serializer(), jwk)
        json shouldBe """{"alg":"X-CURSORY","kty":"AKP","pub":"AQ"}"""
        joseCompliantSerializer.decodeFromString(JsonWebKey.serializer(), json).toPublicKey() shouldBe publicKey
        val cbor = coseCompliantSerializer.encodeToByteArray(CoseKey.serializer(), coseKey)
        coseCompliantSerializer.decodeFromByteArray(CoseKey.serializer(), cbor).toPublicKey() shouldBe publicKey
        jwk.jwkThumbprint shouldContain ":sha-256:"
        coseKey.coseKeyThumbprint().size shouldBe 32
        // A malformed key of the scheme is reported, not declined.
        shouldThrow<UnsupportedCryptoException> { jwk.copy(pub = byteArrayOf(1, 1)).toPublicKey() }
            .message shouldContain "single byte"
        // AKP keys of other algorithms are not the scheme's to decode.
        CursoryKeyFormats.decodeFromJwk(jwk.copy(algorithm = JwsAlgorithm.Signature.ES256)) shouldBe null
        CursoryKeyFormats.decodeFromCose(coseKey.copy(algorithm = CoseAlgorithm.Signature.ES256)) shouldBe null
    }

    test("ext-cursory-cose: a COSE_Sign1 signed and verified with the cursory scheme") {
        // --8<-- [start:ext-cursory-cose]
        val signer = Signer.Ephemeral { cursory { bit = false } }
    /* (1)! */ val header = CursoryCoseHeader(signer.signatureAlgorithm.toCoseAlgorithm())
        val bytes = CoseSigner(signer).sign1(header, byteArrayOf(0x80.toByte())).encodeToByteArray()

    /* (2)! */ val received = CoseSign1<CursoryCoseHeader, ByteArray>(bytes)
        received.header.algorithm shouldBe CursoryJoseCoseFormats.CURSORY_COSE
    /* (3)! */ CursorySignatureScheme.verifierFor(signer.publicKey).verify(received.signatureInput(), received.signature)
        // --8<-- [end:ext-cursory-cose]
        received.signature.sourceFormat shouldBe "CoseSignatureValue"
        received.signature.coseBytes shouldBe received.raw.plainSignature
        CursorySignatureScheme.verifierFor(signer.publicKey)
            .verify(received.signatureInput(), received.signature) shouldBe SignatureVerifier.Success
        val forged = CursorySignature(!(received.signature as CursorySignature).bit)
        shouldThrow<InvalidSignature> {
            CursorySignatureScheme.verifierFor(signer.publicKey).verify(received.signatureInput(), forged)
        }
    }
}

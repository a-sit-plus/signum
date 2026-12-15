@file:OptIn(at.asitplus.signum.indispensable.SecretExposure::class)

package at.asitplus.signum.indispensable

import at.asitplus.signum.indispensable.sign.asn1
import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.Asn1Null
import at.asitplus.awesn1.Asn1OctetString
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.crypto.Pkcs1RsaPrivateKeyInfo
import at.asitplus.awesn1.crypto.Pkcs1RsaPrivateKeyInfo.Companion.invoke
import at.asitplus.awesn1.crypto.Pkcs8PrivateKeyInfo
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.encoding.parse
import at.asitplus.awesn1.toAsn1Integer
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.io.Base64Strict
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.assertions.withClue
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeSameInstanceAs
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import org.bouncycastle.asn1.ASN1InputStream
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.jcajce.provider.asymmetric.ec.BCECPublicKey
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.KeyPairGenerator
import java.security.Security
import kotlinx.serialization.encodeToByteArray
import java.security.interfaces.ECPrivateKey as JcaECPrivateKey
import java.security.interfaces.ECPublicKey as JcaECPublicKey
import java.security.interfaces.RSAPrivateKey as JcaRSAPrivateKey
import java.security.interfaces.RSAPublicKey as JcaRSAPublicKey

@OptIn(ExperimentalStdlibApi::class)
val KeyTest by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Security.addProvider(BouncyCastleProvider())

    "RSA key imports accept absent or NULL parameters and retain their sources" {
        val pair = KeyPairGenerator.getInstance("RSA").apply { initialize(512) }.genKeyPair()
        val publicKey = RsaPublicKey.fromAsn1(pair.public.encoded)
        val privateKey = RsaPrivateKey.fromAsn1(pair.private.encoded)
        val spki = publicKey.asn1.toRepresentation()
        val pkcs8 = privateKey.asn1.toRepresentation()
        spki.algorithmParameters shouldBe Asn1Null
        pkcs8.algorithmParameters shouldBe Asn1Null

        for (parameters in listOf(null, Asn1Null)) {
            val publicSource = spki.copy(algorithmIdentifier = X509AlgorithmIdentifier(spki.algorithmOid, parameters))
            val privateSource = pkcs8.copy(privateKeyAlgorithm = X509AlgorithmIdentifier(pkcs8.algorithmOid, parameters))
            val publicBytes = Signum.Der.encodeToByteArray(publicSource)
            val privateBytes = Signum.Der.encodeToByteArray(privateSource)
            val concretePublic = RsaPublicKey.fromAsn1(publicSource)
            val concretePrivate = RsaPrivateKey.fromAsn1(privateSource)
            val genericPublic = CryptoPublicKey.fromAsn1(publicSource)
            val genericPrivate = CryptoPrivateKey.fromAsn1(privateSource)

            concretePublic shouldBe publicKey
            concretePrivate shouldBe privateKey
            concretePublic.hashCode() shouldBe publicKey.hashCode()
            concretePrivate.hashCode() shouldBe privateKey.hashCode()
            concretePrivate.privateKey shouldBe privateKey.privateKey
            genericPublic shouldBe concretePublic
            genericPrivate shouldBe concretePrivate
            concretePublic.asn1.toRepresentation() shouldBeSameInstanceAs publicSource
            concretePrivate.asn1.toRepresentation() shouldBeSameInstanceAs privateSource
            genericPublic.asn1.toRepresentation() shouldBeSameInstanceAs publicSource
            genericPrivate.asn1.toRepresentation() shouldBeSameInstanceAs privateSource
            RsaPublicKey.fromAsn1(publicBytes).asn1.toDer() shouldBe publicBytes
            RsaPrivateKey.fromAsn1(privateBytes).asn1.toDer() shouldBe privateBytes
            CryptoPublicKey.fromAsn1(publicBytes).asn1.toDer() shouldBe publicBytes
            CryptoPrivateKey.fromAsn1(privateBytes).asn1.toDer() shouldBe privateBytes
        }

        val invalidParameters = Asn1OctetString(byteArrayOf(1))
        shouldThrowAny {
            RsaPublicKey.fromAsn1(spki.copy(algorithmIdentifier = X509AlgorithmIdentifier(spki.algorithmOid, invalidParameters)))
        }
        shouldThrowAny {
            RsaPrivateKey.fromAsn1(pkcs8.copy(privateKeyAlgorithm = X509AlgorithmIdentifier(pkcs8.algorithmOid, invalidParameters)))
        }
    }

    "JCA conversions use Signum.Der" {
        val native = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.genKeyPair().private as JcaECPrivateKey
        val key: PrivateKey = native.toPrivateKey()
        key.toJcaPrivateKey().toPrivateKey() shouldBe key
    }

    @Suppress("DEPRECATION")
    "Deprecated key and signature names still work" {
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
        val publicKey: CryptoPublicKey = pair.public.toCryptoPublicKey()
        val privateKey: CryptoPrivateKey = pair.private.toCryptoPrivateKey()
        publicKey shouldBe pair.public.toPublicKey()
        privateKey shouldBe pair.private.toPrivateKey()
        (pair.public as JcaECPublicKey).toCryptoPublicKey().asCryptoPublicKey() shouldBe publicKey
        (pair.private as JcaECPrivateKey).toCryptoPrivateKey().publicKey shouldBe publicKey

        val specialized: SpecializedCryptoPublicKey = object : SpecializedPublicKey {
            override fun toPublicKey(): PublicKey = publicKey
        }
        specialized.toCryptoPublicKey() shouldBe publicKey
        val signature: CryptoSignature = RsaSignature(byteArrayOf(1))
        signature shouldBe RsaSignature(byteArrayOf(1))
    }

    "RSA CRT validation remains joint and deferred" {
        val encoded = KeyPairGenerator.getInstance("RSA").apply { initialize(512) }.genKeyPair().private.encoded
        val valid = RsaPrivateKey.fromAsn1(encoded).asn1.pkcs1.toRepresentation()
        val invalid = valid.copy(coefficient = valid.prime1)
        val model = Pkcs8PrivateKeyInfo(invalid)
        val decoded = PrivateKey.fromAsn1(model)
        Pkcs1RsaPrivateKeyInfo.of(decoded.asn1.toRepresentation(), Signum.Der) shouldBe invalid
        shouldThrow<UnsupportedCryptoException> { (decoded.toJcaPrivateKey() as JcaRSAPrivateKey).modulus }
        shouldThrow<UnsupportedCryptoException> { (decoded.toJcaPrivateKey() as JcaRSAPrivateKey).privateExponent }
        Pkcs1RsaPrivateKeyInfo.of(decoded.asn1.toRepresentation(), Signum.Der) shouldBe invalid
    }

    compact("EC") - {
        listOf(256, 384, 521).asData() - { bits ->
            val keys = List(25600 / bits) {
                val ecKp = KeyPairGenerator.getInstance("EC", "BC").apply {
                    initialize(bits)
                }.genKeyPair()
                ecKp.private as JcaECPrivateKey to ecKp.public as JcaECPublicKey
            }
            data(keys, nameFn = {
                "(x: ${it.second.w.affineX.toByteArray().encodeToString(Base64Strict)}" +
                        " y: ${it.second.w.affineY.toByteArray().encodeToString(Base64Strict)})"
            }) test { (privKey, pubKey) ->

                val own = pubKey.toPublicKey()

                val ownPrivate = PrivateKey.fromAsn1(privKey.encoded) as PrivateKey.WithPublicKey

                ownPrivate.publicKey shouldBe own
                ownPrivate.asn1.toDer() shouldBe privKey.encoded
                ownPrivate.toJcaPrivateKey().encoded shouldBe privKey.encoded

                withClue("Basic Conversions") {
                    own.asn1.toDer() shouldBe pubKey.encoded
                    own.asn1.toDer() shouldBe pubKey.encoded
                    PublicKey.fromAsn1(own.asn1.toRepresentation()) shouldBe own
                    PublicKey.fromDid(own.didEncoded) shouldBe own
                    own.toJcaPublicKey().encoded shouldBe pubKey.encoded
                    PublicKey.fromAsn1(Asn1Element.parse(own.asn1.toDer()) as Asn1Sequence) shouldBe own
                }

                withClue("Compressed Test") {
                    val compressedPresentation = own.toAnsiX963Encoded(useCompressed = true)
                    val fromCompressed = EcdsaPublicKey.fromAnsiX963Bytes(own.curve, compressedPresentation)

                    // bouncy castle compressed representation is calculated by exposing public coordinate from key and then encode that
                    compressedPresentation shouldBe (pubKey as BCECPublicKey).q.getEncoded(true)
                    fromCompressed shouldBe own
                }
            }
        }

        "Equality tests" {
            val keyPair = KeyPairGenerator.getInstance("EC").also { it.initialize(256) }.genKeyPair()
            val pubKey1 = PublicKey.fromAsn1(keyPair.public.encoded)
            val pubKey2 = PublicKey.fromAsn1(keyPair.public.encoded)

            pubKey1.hashCode() shouldBe pubKey2.hashCode()
            pubKey1 shouldBe pubKey2
        }

        "DID Tests" {
            val listOfDidKeys = javaClass.classLoader.getResourceAsStream("did_keys.txt")?.reader()?.readLines()
                ?: throw Exception("Test vectors missing!")
            for (key in listOfDidKeys) {
                PublicKey.fromDid(key)
            }
        }
    }

    compact("RSA") - {
        listOf(512, 1024, 2048, 3072, 4096).asData() - { bits ->
            val keys = List(13000 / bits) {
                val rsaKP = KeyPairGenerator.getInstance("RSA").apply {
                    initialize(bits)
                }.genKeyPair()
                rsaKP.private as JcaRSAPrivateKey to rsaKP.public as JcaRSAPublicKey
            }
            data(keys, nameFn = {
                "(n: ${
                    it.second.modulus.toByteArray().encodeToString(Base64Strict)
                } e: ${it.second.publicExponent.toInt()})"
            }) test { (privKey, pubKey) ->

                val own = RsaPublicKey(pubKey.modulus.toAsn1Integer(), pubKey.publicExponent.toAsn1Integer())

                val ownPrivate = PrivateKey.fromAsn1(privKey.encoded) as PrivateKey.WithPublicKey
                ownPrivate.publicKey shouldBe own
                ownPrivate.asn1.toDer() shouldBe privKey.encoded
                ownPrivate.toJcaPrivateKey().encoded shouldBe privKey.encoded

                val own1 = RsaPublicKey(
                    Asn1Integer.fromUnsignedByteArray(ByteArray((0..10).random()) { 0 } + pubKey.modulus.toByteArray()),
                    Asn1Integer.fromUnsignedByteArray(pubKey.publicExponent.toByteArray())
                )

                // Correctly drops leading zeros
                own1.n shouldBe own.n
                own1.e shouldBe own.e

                val keyBytes = ((ASN1InputStream(pubKey.encoded).readObject()
                    .toASN1Primitive() as ASN1Sequence).elementAt(1) as DERBitString).bytes
                own.asn1.pkcs1.toDer() shouldBe keyBytes //PKCS#1
                own.asn1.toDer() shouldBe pubKey.encoded //PKCS#8
                own.asn1.toTlv().derEncoded shouldBe pubKey.encoded
                PublicKey.fromAsn1(own.asn1.toRepresentation()) shouldBe own
                PublicKey.fromAsn1(Asn1Element.parse(own.asn1.toDer()) as Asn1Sequence) shouldBe own
                own.toJcaPublicKey().encoded shouldBe pubKey.encoded
            }
        }
        "Equality tests" {
            val keyPair = KeyPairGenerator.getInstance("RSA").also { it.initialize(2048) }.genKeyPair()
            val pubKey1 = PublicKey.fromAsn1(keyPair.public.encoded)
            val pubKey2 = PublicKey.fromAsn1(keyPair.public.encoded)

            pubKey1.hashCode() shouldBe pubKey2.hashCode()
            pubKey1 shouldBe pubKey2
        }
    }

    compact("EC and RSA") - {
        listOf(512, 1024, 2048, 3072, 4096).asData() - { rsaBits ->
            listOf(256, 384, 521).asData() test { ecBits ->
                val keyPairEC1 = KeyPairGenerator.getInstance("EC").also { it.initialize(ecBits) }.genKeyPair()
                val keyPairEC2 = KeyPairGenerator.getInstance("EC").also { it.initialize(ecBits) }.genKeyPair()
                val keyPairRSA1 = KeyPairGenerator.getInstance("RSA").also { it.initialize(rsaBits) }.genKeyPair()
                val keyPairRSA2 = KeyPairGenerator.getInstance("RSA").also { it.initialize(rsaBits) }.genKeyPair()
                val pubKey1 = PublicKey.fromAsn1(keyPairEC1.public.encoded)
                val pubKey2 = PublicKey.fromAsn1(keyPairEC2.public.encoded)
                val pubKey3 = PublicKey.fromAsn1(keyPairRSA1.public.encoded)
                val pubKey4 = PublicKey.fromAsn1(keyPairRSA2.public.encoded)

                pubKey1.hashCode() shouldNotBe pubKey2.hashCode()
                pubKey1.hashCode() shouldNotBe pubKey3.hashCode()
                pubKey1.hashCode() shouldNotBe pubKey4.hashCode()
                pubKey3.hashCode() shouldNotBe pubKey4.hashCode()
                pubKey3.hashCode() shouldNotBe pubKey2.hashCode()
                pubKey4.hashCode() shouldNotBe pubKey2.hashCode()
                pubKey1 shouldNotBe pubKey2
                pubKey1 shouldNotBe pubKey3
                pubKey1 shouldNotBe pubKey4
                pubKey3 shouldNotBe pubKey4
                pubKey3 shouldNotBe pubKey2
                pubKey4 shouldNotBe pubKey2
            }
        }
    }
}

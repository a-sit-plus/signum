package at.asitplus.signum.examples.ext

import at.asitplus.awesn1.Asn1BitString
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.io.UVarInt
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.VerifierConfiguration
import at.asitplus.signum.indispensable.Asn1PublicKeyFormatProvider
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.ShortWeierstrassCurve
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.installPkix
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureInput
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.SignatureVerifierProvider
import at.asitplus.signum.indispensable.sign.verifier
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import com.ionspin.kotlin.bignum.integer.Sign
import com.ionspin.kotlin.bignum.integer.base63.toJavaBigInteger
import com.ionspin.kotlin.bignum.modular.ModularBigInteger
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import org.bouncycastle.asn1.sec.SECNamedCurves
import org.bouncycastle.asn1.teletrust.TeleTrusTNamedCurves
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x9.X9ECParameters
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.math.ec.ECAlgorithms
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.Date

// --8<-- [start:ext-bc-curve]
/* (1)! */ class BouncyCastleCurve(
        override val name: String,
        override val oid: ObjectIdentifier,
    /* (2)! */ val parameters: X9ECParameters,
    ) : ShortWeierstrassCurve {
    /* (3)! */ init {
            require(ECAlgorithms.isFpCurve(parameters.curve)) { "$name is not a curve over a prime field" }
        }

        override val modulus = parameters.curve.field.characteristic.toSignum()
        override val order = parameters.n.toSignum()
        override val cofactor = parameters.h.intValueExact()
        override val coordinateCreator = ModularBigInteger.creatorForModulo(modulus)
        override val scalarCreator = ModularBigInteger.creatorForModulo(order)
        override val a = coordinateCreator.fromBigInteger(parameters.curve.a.toBigInteger().toSignum())
        override val b = coordinateCreator.fromBigInteger(parameters.curve.b.toBigInteger().toSignum())
    /* (4)! */ override fun isInSubgroupAssumingOnCurve(x: ModularBigInteger, y: ModularBigInteger) =
            parameters.curve.createPoint(x.residue.toJavaBigInteger(), y.residue.toJavaBigInteger()).isValid
    /* (5)! */ override val generator by lazy {
            val g = parameters.g.normalize()
            ShortWeierstrassCurve.Point.fromXY(this, g.affineXCoord.toBigInteger().toSignum(), g.affineYCoord.toBigInteger().toSignum())
        }

        override fun toString() = name

        private companion object {
            fun java.math.BigInteger.toSignum() = BigInteger.fromByteArray(toByteArray(), Sign.POSITIVE)
        }
    }
// --8<-- [end:ext-bc-curve]

// --8<-- [start:ext-bc-ecdsa-verifier]
/* (1)! */ class BouncyCastleEcdsaVerifier(
        override val signatureAlgorithm: EcdsaAlgorithm,
        override val publicKey: EcdsaPublicKey,
    ) : SignatureVerifier {
        private val curve = publicKey.curve as BouncyCastleCurve

        override suspend fun verify(data: SignatureInput, sig: Signature): SignatureVerifier.Success {
            require(sig is EcdsaSignature) { "Not an ECDSA signature: ${sig::class.simpleName}" }
        /* (2)! */ val hash = data.convertTo(signatureAlgorithm.digest).collapsed().data.single()
        /* (3)! */ val point = curve.parameters.curve.decodePoint(publicKey.toAnsiX963Encoded(useCompressed = false))
            val verifier = ECDSASigner().apply { init(false, ECPublicKeyParameters(point, ECDomainParameters(curve.parameters))) }
        /* (4)! */ if (!verifier.verifySignature(hash, sig.r.toJavaBigInteger(), sig.s.toJavaBigInteger()))
                throw InvalidSignature("ECDSA signature does not verify")
            return SignatureVerifier.Success
        }
    }

/* (5)! */ object BouncyCastleEcdsaVerifierProvider : SignatureVerifierProvider {
        override suspend fun verifierFor(
            algorithm: SignatureAlgorithm, key: PublicKey, config: VerifierConfiguration
        ): SignatureVerifier? {
            if ((algorithm !is EcdsaAlgorithm) || (key !is EcdsaPublicKey) || (key.curve !is BouncyCastleCurve)) return null
        /* (6)! */ require(algorithm.matchesRequiredCurve(key.curve)) { "$algorithm cannot verify on ${key.curve}" }
            return BouncyCastleEcdsaVerifier(algorithm, key)
        }
    }
// --8<-- [end:ext-bc-ecdsa-verifier]

// --8<-- [start:ext-brainpool-curve]
/* (1)! */ val BrainpoolP512r1 = BouncyCastleCurve(
        name = "brainpoolP512r1",
    /* (2)! */ oid = ObjectIdentifier("1.3.36.3.3.2.8.1.1.13"),
        parameters = TeleTrusTNamedCurves.getByName("brainpoolP512r1"),
    )

/* (3)! */ object BrainpoolKeyFormats : Asn1PublicKeyFormatProvider {
    /* (4)! */ private val ALG = X509AlgorithmIdentifier(EcdsaPublicKey.oid, BrainpoolP512r1.oid.encodeToTlv())

        override fun encodeToAsn1(value: PublicKey) =
            (value as? EcdsaPublicKey)?.takeIf { it.curve === BrainpoolP512r1 }
                ?.let { SubjectPublicKeyInfo(ALG, Asn1BitString(it.toAnsiX963Encoded(useCompressed = false))) }

    /* (5)! */ override fun decodeFromAsn1(publicKeyInfo: SubjectPublicKeyInfo) =
            publicKeyInfo.takeIf { it.algorithmIdentifier == ALG }
                ?.let { EcdsaPublicKey.fromAnsiX963Bytes(BrainpoolP512r1, it.subjectPublicKey.bitCarryingBytes) }

        override fun decodeFromDidKey(codec: UVarInt, keyBytes: ByteArray) = null
    }
// --8<-- [end:ext-brainpool-curve]

// --8<-- [start:ext-brainpool-register]
    private val bouncyCastleEcdsa by lazy {
    /* (1)! */ Signum.installSupreme()
        ServiceLoader.register<SignatureVerifierProvider>(BouncyCastleEcdsaVerifierProvider)
    }

    private val brainpool by lazy {
    /* (2)! */ Signum.installPkix()
        Signum.installBouncyCastleEcdsa()
        ServiceLoader.register<Asn1PublicKeyFormatProvider>(BrainpoolKeyFormats)
    }

/* (3)! */ fun Signum.installBouncyCastleEcdsa() { bouncyCastleEcdsa }
    fun Signum.installBrainpool() { brainpool }
// --8<-- [end:ext-brainpool-register]

private val bc = BouncyCastleProvider()

private fun brainpoolKeyPair(): KeyPair =
    KeyPairGenerator.getInstance("EC", bc).apply { initialize(ECGenParameterSpec("brainpoolP512r1")) }.generateKeyPair()

/** A certificate for [subjectKey], signed by [issuerKey] with ecdsa-with-SHA512, written by Bouncy Castle alone. */
private fun bcCertificate(subject: String, subjectKey: KeyPair, issuer: String, issuerKey: KeyPair, serial: Long): ByteArray {
    val notBefore = Date(1_800_000_000_000)
    val notAfter = Date(1_900_000_000_000)
    val builder = JcaX509v3CertificateBuilder(
        X500Name(issuer), java.math.BigInteger.valueOf(serial), notBefore, notAfter, X500Name(subject), subjectKey.public,
    )
    val contentSigner = JcaContentSignerBuilder("SHA512withECDSA").setProvider(bc).build(issuerKey.private)
    return builder.build(contentSigner).encoded
}

/** A root CA and a leaf it issued, both on brainpoolP512r1, as DER. */
private class BrainpoolPki {
    val rootKey = brainpoolKeyPair()
    val leafKey = brainpoolKeyPair()
    val rootDer = bcCertificate("CN=Partner Root CA,C=DE", rootKey, "CN=Partner Root CA,C=DE", rootKey, 1)
    val leafDer = bcCertificate("CN=gateway.partner.example,C=DE", leafKey, "CN=Partner Root CA,C=DE", rootKey, 2)
}

val BrainpoolCertificateExample by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    // --8<-- [start:ext-brainpool-register-call]
/* (1)! */ Signum.installBrainpool()
    // --8<-- [end:ext-brainpool-register-call]

    "A Bouncy Castle curve over a binary field" - {
        "is refused, because ECDSA keys need a prime field" {
            shouldThrow<IllegalArgumentException> {
                BouncyCastleCurve("sect571r1", ObjectIdentifier("1.3.132.0.39"), SECNamedCurves.getByName("sect571r1"))
            }
        }
    }

    "A Bouncy Castle curve with cofactor 4" - {
        val curve = BouncyCastleCurve("secp112r2", ObjectIdentifier("1.3.132.0.7"), SECNamedCurves.getByName("secp112r2"))
        val bc = curve.parameters.curve
        /* the first point on the curve, by x coordinate, outside the prime-order subgroup */
        val outsider = generateSequence(java.math.BigInteger.ONE) { it + java.math.BigInteger.ONE }.firstNotNullOf { x ->
            val fx = bc.fromBigInteger(x)
            fx.square().add(bc.a).multiply(fx).add(bc.b).sqrt()
                ?.let { y -> bc.createPoint(x, y.toBigInteger()) }
                ?.takeUnless { ECAlgorithms.referenceMultiply(it, curve.parameters.n).isInfinity }
        }

        "accepts its generator" {
            curve.generator.curve shouldBeSameInstanceAs curve
        }
        "rejects points outside the prime-order subgroup" {
            shouldThrow<IllegalArgumentException> {
                ShortWeierstrassCurve.Point.fromUncompressed(curve, outsider.affineXCoord.encoded, outsider.affineYCoord.encoded)
            }
        }
    }

    "A brainpoolP512r1 certificate chain issued by Bouncy Castle" - {
        "verifies leaf and root" {
            val pki = BrainpoolPki()
            val rootDer = pki.rootDer
            val leafDer = pki.leafDer

            // --8<-- [start:ext-brainpool-verify]
        /* (1)! */ val root = Certificate.fromAsn1(rootDer)
            val leaf = Certificate.fromAsn1(leafDer)
        /* (2)! */ require(leaf.tbsCertificate.issuerName == root.tbsCertificate.subjectName) { "Not issued by this root" }

        /* (3)! */ root.verifier().verify(root)
        /* (4)! */ leaf.signatureAlgorithm.verifierFor(root.publicKey).verify(leaf)
            // --8<-- [end:ext-brainpool-verify]
            leaf.signatureAlgorithm.verifierFor(root.publicKey).verify(leaf) shouldBe SignatureVerifier.Success
        }
        "names ecdsa-with-SHA512 as its signature algorithm" {
            Certificate.fromAsn1(BrainpoolPki().leafDer).signatureAlgorithm shouldBe EcdsaAlgorithm(Digest.SHA512)
        }
        "carries keys on the brainpoolP512r1 instance" {
            val key = Certificate.fromAsn1(BrainpoolPki().leafDer).publicKey.shouldBeInstanceOf<EcdsaPublicKey>()
            key.curve shouldBeSameInstanceAs BrainpoolP512r1
        }
        "gets its verifier from the Bouncy Castle provider" {
            val root = Certificate.fromAsn1(BrainpoolPki().rootDer)
            root.verifier().shouldBeInstanceOf<BouncyCastleEcdsaVerifier>()
        }
        "re-encodes its public key to Bouncy Castle's SPKI" {
            val pki = BrainpoolPki()
            Certificate.fromAsn1(pki.leafDer).publicKey.asn1.toDer() shouldBe pki.leafKey.public.encoded
        }
        "fails verification with the key of another root" {
            val leaf = Certificate.fromAsn1(BrainpoolPki().leafDer)
            val otherRoot = Certificate.fromAsn1(BrainpoolPki().rootDer)
            shouldThrow<InvalidSignature> { leaf.signatureAlgorithm.verifierFor(otherRoot.publicKey).verify(leaf) }
        }
    }
}

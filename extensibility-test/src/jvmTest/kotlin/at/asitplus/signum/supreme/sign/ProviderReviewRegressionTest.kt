package at.asitplus.signum.supreme.sign

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.Sec1EcPublicKeyInfo
import at.asitplus.awesn1.crypto.Sec1EcPublicKeyInfo.Companion.from
import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.io.UVarInt
import at.asitplus.signum.ProviderOperationFailed
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.EphemeralSignerConfiguration
import at.asitplus.signum.dsl.InMemorySignerConfiguration
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.rsa
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.agree.KeyAgreementPrivateValue
import at.asitplus.signum.indispensable.agree.KeyAgreementPublicValue
import at.asitplus.signum.indispensable.agree.UsableECDHPrivateValue
import at.asitplus.signum.indispensable.agree.keyAgreement
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm
import at.asitplus.signum.supreme.agree.Ephemeral
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import com.ionspin.kotlin.bignum.integer.toBigInteger
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import io.kotest.matchers.types.shouldNotBeInstanceOf
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.withContext
import java.security.KeyPairGenerator
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

private val reviewExtCurve = object : ShortWeierstrassCurve by ECCurve.SECP_256_R_1 {
    override val oid = ObjectIdentifier("1.3.6.1.4.1.55555.31")
}

/** Encodes [reviewExtCurve] keys as standard `id-ecPublicKey` SPKIs with the external curve OID. */
private object ReviewSpkiProvider : Asn1PublicKeyFormatProvider {
    override fun encodeToAsn1(value: PublicKey): SubjectPublicKeyInfo? =
        if (value is EcdsaPublicKey && value.curve === reviewExtCurve)
            SubjectPublicKeyInfo.from(Sec1EcPublicKeyInfo.Uncompressed(reviewExtCurve.oid, value.xBytes, value.yBytes))
        else null

    override fun decodeFromAsn1(publicKeyInfo: SubjectPublicKeyInfo): PublicKey? {
        val sec1 = runCatching { Sec1EcPublicKeyInfo.of(publicKeyInfo, Signum.Der) }.getOrNull() ?: return null
        if (sec1.curveOid != reviewExtCurve.oid || sec1 !is Sec1EcPublicKeyInfo.Uncompressed) return null
        return EcdsaPublicKey.fromUncompressed(reviewExtCurve, sec1.x, sec1.y)
    }

    override fun decodeFromDidKey(codec: UVarInt, keyBytes: ByteArray): PublicKey? = null
}

/** Arms [ReviewKeysProvider] for one coroutine, so that concurrently running suites never see its signers. */
private class ReviewArm(
    val ephemeral: Signer.WithExportableKey? = null,
    val forKey: Signer.WithExportableKey? = null,
) : AbstractCoroutineContextElement(Key) {
    companion object Key : CoroutineContext.Key<ReviewArm>
}

/** Inert unless armed through [ReviewArm]. */
private object ReviewKeysProvider : InMemoryKeysProvider {
    override suspend fun makeEphemeralSigner(config: EphemeralSignerConfiguration) =
        currentCoroutineContext()[ReviewArm]?.ephemeral
    override suspend fun createSignerForKey(
        algorithm: SignatureAlgorithm, privateKey: PrivateKey.WithPublicKey, config: InMemorySignerConfiguration
    ) = currentCoroutineContext()[ReviewArm]?.forKey
}

/** Has the ECDH marker, but cannot perform key agreement. */
private class SigningOnlyEcdh(real: Signer.WithExportableKey) : Signer.WithExportableKey by real,
    KeyAgreementPrivateValue.ECDH {
    override val publicValue: KeyAgreementPublicValue.ECDH = real.publicKey as EcdsaPublicKey
}

/** Can perform key agreement, but is not an [ECDSASigner]. */
private class AgreementCapableSigner(private val real: ExportableECDSASigner) : Signer.WithExportableKey by real,
    UsableECDHPrivateValue {
    var used = false
    override val publicValue: KeyAgreementPublicValue.ECDH = real.publicKey
    override suspend fun keyAgreement(publicValue: KeyAgreementPublicValue.ECDH): ByteArray {
        used = true
        return real.keyAgreement(publicValue)
    }
}

/** Inert unless [failing] is set. */
private object FlakyCurveProvider : ECCurveProvider {
    @Volatile var failing = false
    override val curves: Iterable<ECCurve>
        get() = if (failing) throw UnsupportedCryptoException("optional provider unavailable") else emptyList()
}

private class StructurallyEqualCurve(override val oid: ObjectIdentifier, override val name: String) : ECCurve {
    override val order: BigInteger = ECCurve.SECP_256_R_1.order
    override val cofactor = 1
    override fun equals(other: Any?) = other is StructurallyEqualCurve && other.oid == oid
    override fun hashCode() = oid.hashCode()
}

/** Contributes [algorithm] only while [active]. */
private class ToggledAlgorithmProvider(val algorithm: SignatureAlgorithm) : Asn1SignatureAlgorithmProvider {
    @Volatile var active = false
    override fun decodeFromAsn1(algorithmIdentifier: X509AlgorithmIdentifier): SignatureAlgorithm? = null
    override val knownAlgorithms get() = if (active) listOf(algorithm) else emptyList()
}

private object DecliningJcaAddon : JcaMappingProvider

/** Runs in a fresh JVM: no Signum module is installed, only a declining add-on is registered. */
object ColdStartJcaConversion {
    @JvmStatic
    fun main(args: Array<String>) {
        val jcaKey = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
            .generateKeyPair().public as ECPublicKey
        check(ServiceLoader.load<JcaMappingProvider>().none()) { "registry is not cold" }
        ServiceLoader.register<JcaMappingProvider>(DecliningJcaAddon)
        println("curve=" + jcaKey.toPublicKey().curve.name)
    }
}

val ProviderReviewRegressionTest by matrixSuite {
    Signum.installSupreme()
    // Registered exactly once per JVM, while the suite is built: the registry is not safe for registration during
    // concurrent lookups. The providers are inert unless a test activates them.
    ServiceLoader.register<Asn1PublicKeyFormatProvider>(ReviewSpkiProvider)
    ServiceLoader.register<InMemoryKeysProvider>(ReviewKeysProvider)
    ServiceLoader.register<ECCurveProvider>(FlakyCurveProvider)
    val toggledCurveA = StructurallyEqualCurve(ObjectIdentifier("1.3.6.1.4.1.55555.77"), "A")
    val toggledCurveB = StructurallyEqualCurve(ObjectIdentifier("1.3.6.1.4.1.55555.77"), "B")
    val toggledA = EcdsaAlgorithm(Digest.SHA256, toggledCurveA)
    val toggledB = EcdsaAlgorithm(Digest.SHA256, toggledCurveB)
    val toggledProviders = listOf(ToggledAlgorithmProvider(toggledA), ToggledAlgorithmProvider(toggledB))
    toggledProviders.forEach { ServiceLoader.register<Asn1SignatureAlgorithmProvider>(it) }

    "typed SPKI conversion of external-curve keys uses the installed codecs" {
        val point = EcdsaPrivateKey.WithPublicKey(7.toBigInteger(), ECCurve.SECP_256_R_1).publicKey
        val key = EcdsaPublicKey.fromUncompressed(reviewExtCurve, point.xBytes, point.yBytes)

        val der = key.asn1.toDer()
        der shouldBe (key as PublicKey).asn1.toDer()
        EcdsaPublicKey.fromAsn1(der).curve shouldBeSameInstanceAs reviewExtCurve
        EcdsaPublicKey.fromAsn1(der) shouldBe key

        // built-in curves keep working through the typed path
        EcdsaPublicKey.fromAsn1(point.asn1.toDer()) shouldBe point
        // a non-EC SPKI is rejected by the typed decoder
        val rsa = (Signer.Ephemeral { rsa { } } as Signer).publicKey
        shouldThrow<Throwable> { EcdsaPublicKey.fromAsn1(rsa.asn1.toDer()) }
    }

    "X5 ephemeral ECDH fails with ProviderOperationFailed when the selected provider returns a key that cannot agree" {
        val real = Signer.Ephemeral { ec { } } as Signer.WithExportableKey
        withContext(ReviewArm(ephemeral = SigningOnlyEcdh(real))) {
            shouldThrow<ProviderOperationFailed> { KeyAgreementPrivateValue.ECDH.Ephemeral() }
        }
    }

    "X5 ephemeral ECDH without a third-party key yields a usable value" {
        val peer = (Signer.Ephemeral { ec { } } as ECDSASigner).publicKey
        val value = KeyAgreementPrivateValue.ECDH.Ephemeral()
        value.shouldBeInstanceOf<UsableECDHPrivateValue>()
        value.keyAgreement(peer).size shouldBe 32
    }

    "private-key ECDH accepts any agreement-capable signer from a provider" {
        val priv = EcdsaPrivateKey.WithPublicKey(11.toBigInteger(), ECCurve.SECP_256_R_1)
        val peerPriv = EcdsaPrivateKey.WithPublicKey(13.toBigInteger(), ECCurve.SECP_256_R_1)
        val expected = (peerPriv as KeyAgreementPrivateValue).keyAgreement(priv.publicKey)
        val capable = AgreementCapableSigner(EcdsaAlgorithm.withSHA256.signerFor(priv) as ExportableECDSASigner)
        withContext(ReviewArm(forKey = capable)) {
            (priv as KeyAgreementPrivateValue).keyAgreement(peerPriv.publicKey) shouldBe expected
        }
        capable.used shouldBe true
    }

    "JCA conversion falls back to the built-in NIST mapping when registered providers decline" {
        val java = System.getProperty("java.home") + "/bin/java"
        val process = ProcessBuilder(java, "-cp", System.getProperty("java.class.path"), ColdStartJcaConversion::class.java.name)
            .redirectErrorStream(true).start()
        val output = process.inputStream.bufferedReader().readText()
        (process.waitFor() to output.trim().lines().last()) shouldBe (0 to "curve=${ECCurve.SECP_256_R_1.name}")
    }

    "each AES definition enumerates its own instances" {
        val fresh = SymmetricEncryptionAlgorithm.Companion.AESDefinition(128.bit)
        val global = SymmetricEncryptionAlgorithm.AES_128
        @OptIn(at.asitplus.signum.HazardousMaterials::class)
        for ((definition, expected) in listOf(fresh, global).map { d ->
            d to listOf(d.GCM, d.ECB, d.ECB_NOPADDING, d.CBC.PLAIN,
                d.CBC.HMAC.SHA_256, d.CBC.HMAC.SHA_384, d.CBC.HMAC.SHA_512, d.CBC.HMAC.SHA_1, d.WRAP.RFC3394)
        }) {
            definition.entries.toList() shouldContainExactly expected
        }
        fresh.CBC.HMAC.entries.size shouldBe 4
        fresh.entries.none { it in global.entries } shouldBe true
        SymmetricEncryptionAlgorithm.entries.containsAll(global.entries) shouldBe true
        SymmetricEncryptionAlgorithm.entries.size shouldBe 1 + 3 * 9
    }

    "a failing curve provider does not hide the built-in curves" {
        FlakyCurveProvider.failing = true
        try {
            ECCurve.withOid(ECCurve.SECP_256_R_1.oid) shouldBeSameInstanceAs ECCurve.SECP_256_R_1
            ECCurve.entries.containsAll(listOf(ECCurve.SECP_256_R_1, ECCurve.SECP_384_R_1, ECCurve.SECP_521_R_1)) shouldBe true
        } finally {
            FlakyCurveProvider.failing = false
        }
    }

    "ECDSA algorithm equality uses the same curve identity as curve matching" {
        val curveA = toggledCurveA
        val curveB = toggledCurveB
        val a = toggledA
        val b = toggledB
        a.matchesRequiredCurve(curveB) shouldBe false
        (a == b) shouldBe false
        (a == EcdsaAlgorithm(Digest.SHA256, curveA)) shouldBe true
        (EcdsaAlgorithm.withSHA256 == EcdsaAlgorithm(Digest.SHA256)) shouldBe true

        val providers = toggledProviders
        providers.forEach { it.active = true }
        try {
            val entries = SignatureAlgorithm.entries
            entries.any { it === a } shouldBe true
            entries.any { it === b } shouldBe true
        } finally {
            providers.forEach { it.active = false }
        }
    }
}

package at.asitplus.signum.supreme.sign

import at.asitplus.awesn1.Asn1BitString
import at.asitplus.awesn1.KnownOIDs
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.ecPublicKey
import at.asitplus.awesn1.prime256v1
import at.asitplus.io.UVarInt
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.Asn1PublicKeyFormatProvider
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.PrimeFieldWeierstrassCurve
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.installIndispensable
import at.asitplus.signum.indispensable.isBuiltIn
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.test.isolatedScenario
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import com.ionspin.kotlin.bignum.integer.Sign
import com.ionspin.kotlin.bignum.modular.ModularBigInteger
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import org.bouncycastle.asn1.teletrust.TeleTrusTNamedCurves
import org.bouncycastle.asn1.teletrust.TeleTrusTObjectIdentifiers
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit.SECONDS
import java.util.concurrent.TimeoutException
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo as BcSubjectPublicKeyInfo

val ExternalCurveInitializationTest by matrixSuite {
    for (scenario in listOf(
        "installFirst", "builtInConstantFirst", "externalSpkiFirst", "builtInSpkiFirst", "externalOrderFirst",
        "registerBeforeInstall", "externalEnumFirst", "storedAliasFirst", "getterAliasFirst",
    )) {
        test(scenario) { runCurveScenario(scenario) }
    }
}

private fun runCurveScenario(scenario: String, vararg arguments: String, attempt: Int = 1) {
    val task = startDaemonTask("$scenario-$attempt") {
        isolatedScenario(ExternalCurveInitializationScenarios::class.java, scenario, *arguments)
    }
    try {
        task.get(30, SECONDS)
    } catch (failure: TimeoutException) {
        throw AssertionError("$scenario ${arguments.toList()} timed out on attempt $attempt (possible class-init deadlock)", failure)
    } catch (failure: ExecutionException) {
        throw failure.cause ?: failure
    } finally {
        val _ = task.cancel(true)
    }
}

internal object ExternalCurveInitializationScenarios {
    @JvmStatic fun installFirst() {
        Signum.installExternalCurves()
        verifyCurveState()
    }

    @JvmStatic fun builtInConstantFirst() {
        (ECCurve.SECP_256_R_1 as Any?) shouldNotBe null
        Signum.installExternalCurves()
        verifyCurveState()
    }

    @JvmStatic fun externalSpkiFirst() {
        Signum.installExternalCurves()
        parseExternalSpki().curve shouldBeSameInstanceAs ExternalCurve.BRAINPOOL_P256R1
        verifyCurveState()
    }

    @JvmStatic fun builtInSpkiFirst() {
        val curve = parseJcaSpki("secp256r1").curve
        Signum.installExternalCurves()
        parseExternalSpki().curve shouldBeSameInstanceAs ExternalCurve.BRAINPOOL_P256R1
        curve shouldBeSameInstanceAs ECCurve.SECP_256_R_1
        verifyCurveState()
    }

    @JvmStatic fun externalOrderFirst() {
        ExternalCurve.BRAINPOOL_P256R1.order shouldNotBe BigInteger.ZERO
        Signum.installExternalCurves()
        verifyCurveState()
    }

    @JvmStatic fun registerBeforeInstall() {
        ServiceLoader.register<Asn1PublicKeyFormatProvider>(ExternalCurveAddon)
        verifyCurveState()
    }

    @JvmStatic fun externalEnumFirst() {
        val external = ExternalCurve.BRAINPOOL_P256R1
        ExternalCurves.BP256 shouldBeSameInstanceAs external
        Signum.installExternalCurves()
        verifyCurveState(external)
    }

    @JvmStatic fun storedAliasFirst() {
        val external = ExternalCurves.BP256
        external shouldBeSameInstanceAs ExternalCurve.BRAINPOOL_P256R1
        Signum.installExternalCurves()
        verifyCurveState(external)
    }

    @JvmStatic fun getterAliasFirst() {
        val external = ExternalCurveGetters.BP256
        external shouldBeSameInstanceAs ExternalCurve.BRAINPOOL_P256R1
        Signum.installExternalCurves()
        verifyCurveState(external)
    }

    private fun verifyCurveState(
        external: PrimeFieldWeierstrassCurve = ExternalCurve.BRAINPOOL_P256R1,
    ) {
        val p256 = ECCurve.SECP_256_R_1
        val p384 = ECCurve.SECP_384_R_1
        val p521 = ECCurve.SECP_521_R_1
        for ((jcaName, curve) in listOf("secp256r1" to p256, "secp384r1" to p384, "secp521r1" to p521)) {
            (curve as Any?) shouldNotBe null
            curve.isBuiltIn shouldBe true
            parseJcaSpki(jcaName).curve shouldBeSameInstanceAs curve
        }
        external.isBuiltIn shouldBe false
        parseExternalSpki().curve shouldBeSameInstanceAs external
        val key: PublicKey = EcdsaPublicKey(external.generator, preferCompressedRepresentation = false)
        key.asn1.toDer() shouldBe externalSpki()
        EcdsaAlgorithm(Digest.SHA256, external).matchesRequiredCurve(external) shouldBe true

        for ((algorithm, curve) in listOf(
            JwsAlgorithm.Signature.EC.ES256 to p256,
            JwsAlgorithm.Signature.EC.ES384 to p384,
            JwsAlgorithm.Signature.EC.ES512 to p521,
        )) {
            (algorithm as Any?) shouldNotBe null
            algorithm.algorithm.requiredCurve shouldBeSameInstanceAs curve
        }
        for ((algorithm, curve) in listOf(
            CoseAlgorithm.Signature.ESP256 to p256,
            CoseAlgorithm.Signature.ESP384 to p384,
            CoseAlgorithm.Signature.ESP512 to p521,
        )) {
            (algorithm as Any?) shouldNotBe null
            algorithm.algorithm.shouldBeInstanceOf<EcdsaAlgorithm>().requiredCurve shouldBeSameInstanceAs curve
        }
    }
}

private fun <T> startDaemonTask(name: String, block: () -> T): FutureTask<T> =
    FutureTask<T> { block() }.also { task ->
        // The JVM cannot interrupt a thread waiting on a class-initialization lock.
        Thread(task, name).apply { isDaemon = true }.start()
    }

private fun jcaSpki(curveName: String): ByteArray = KeyPairGenerator.getInstance("EC").apply {
    initialize(ECGenParameterSpec(curveName))
}.generateKeyPair().public.encoded

private fun parseJcaSpki(curveName: String): EcdsaPublicKey =
    PublicKey.fromAsn1(jcaSpki(curveName)).shouldBeInstanceOf<EcdsaPublicKey>()

// Bouncy Castle builds this fixture without initializing any Signum curve class.
private fun externalSpki(): ByteArray = BcSubjectPublicKeyInfo(
    AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, TeleTrusTObjectIdentifiers.brainpoolP256r1),
    TeleTrusTNamedCurves.getByOID(TeleTrusTObjectIdentifiers.brainpoolP256r1).g.getEncoded(false),
).encoded

private fun parseExternalSpki(): EcdsaPublicKey =
    PublicKey.fromAsn1(externalSpki()).shouldBeInstanceOf<EcdsaPublicKey>()

private val brainpoolOid get() = ObjectIdentifier(TeleTrusTObjectIdentifiers.brainpoolP256r1.id)

private fun java.math.BigInteger.toCurveInteger() = BigInteger.fromByteArray(toByteArray(), Sign.POSITIVE)

private enum class ExternalCurve : PrimeFieldWeierstrassCurve {
    BRAINPOOL_P256R1;

    private val parameters = TeleTrusTNamedCurves.getByOID(TeleTrusTObjectIdentifiers.brainpoolP256r1)
    override val oid = brainpoolOid
    override val modulus = parameters.curve.field.characteristic.toCurveInteger()
    override val order = parameters.n.toCurveInteger()
    override val cofactor = parameters.h.toCurveInteger()
    override val coordinateCreator = ModularBigInteger.creatorForModulo(modulus)
    override val scalarCreator by lazy { ModularBigInteger.creatorForModulo(order) }
    override val a = coordinateCreator.fromBigInteger(parameters.curve.a.toBigInteger().toCurveInteger())
    override val b = coordinateCreator.fromBigInteger(parameters.curve.b.toBigInteger().toCurveInteger())
    override fun isInSubgroupAssumingOnCurve(x: ModularBigInteger, y: ModularBigInteger) = true // cofactor 1
    override val generator by lazy {
        val point = parameters.g.normalize()
        PrimeFieldWeierstrassCurve.Point.fromXY(
            this, point.affineXCoord.toBigInteger().toCurveInteger(), point.affineYCoord.toBigInteger().toCurveInteger(),
        )
    }
}

private object ExternalCurves {
    val BP256: PrimeFieldWeierstrassCurve = ExternalCurve.BRAINPOOL_P256R1
}

private object ExternalCurveGetters {
    val BP256: PrimeFieldWeierstrassCurve get() = ExternalCurve.BRAINPOOL_P256R1
}

private object ExternalCurveAddon : Asn1PublicKeyFormatProvider {
    private val identifier get() = X509AlgorithmIdentifier(KnownOIDs.ecPublicKey, brainpoolOid.encodeToTlv())

    override fun encodeToAsn1(value: PublicKey): SubjectPublicKeyInfo? =
        if (value is EcdsaPublicKey && value.curve === ExternalCurve.BRAINPOOL_P256R1) {
            SubjectPublicKeyInfo(identifier, Asn1BitString(value.toAnsiX963Encoded(useCompressed = false)))
        } else null

    override fun decodeFromAsn1(publicKeyInfo: SubjectPublicKeyInfo): PublicKey? =
        if (publicKeyInfo.algorithmIdentifier == identifier) {
            EcdsaPublicKey.fromAnsiX963Bytes(ExternalCurve.BRAINPOOL_P256R1, publicKeyInfo.subjectPublicKey.bitCarryingBytes)
        } else null

    override fun decodeFromDidKey(codec: UVarInt, keyBytes: ByteArray): PublicKey? = null
}

private fun Signum.installExternalCurves() {
    installIndispensable()
    ServiceLoader.register<Asn1PublicKeyFormatProvider>(ExternalCurveAddon)
}

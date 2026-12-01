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
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.Asn1PublicKeyFormatProvider
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.ECCurveProvider
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.ShortWeierstrassCurve
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseEllipticCurve
import at.asitplus.signum.indispensable.cosef.toCoseCurve
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.installIndispensable
import at.asitplus.signum.indispensable.isBuiltIn
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.io.JwkCurveSerializer
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.test.isolatedScenario
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import com.ionspin.kotlin.bignum.integer.Sign
import com.ionspin.kotlin.bignum.modular.ModularBigInteger
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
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
        "installFirst", "entriesFirst", "builtInConstantFirst", "externalSpkiFirst", "builtInSpkiFirst",
        "externalOrderFirst", "oidLookupFirst", "registerBeforeInstall", "shadowBeforeInstall", "shadowAfterInstall",
        "externalEnumFirst", "storedAliasFirst", "getterAliasFirst",
    )) {
        test(scenario) { runCurveScenario(scenario) }
    }
    for (enumFirst in listOf(false, true)) {
        test("concurrent SPKI parsing and installation (external enum first: $enumFirst)") {
            repeat(50) { runCurveScenario("concurrentInitialization", enumFirst.toString(), attempt = it + 1) }
        }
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
        ECCurve.entries.size shouldBe 4
        verifyCurveState()
    }

    @JvmStatic fun entriesFirst() {
        val initialEntries = ECCurve.entries
        initialEntries.size shouldBe 3
        initialEntries.all { it.isBuiltIn } shouldBe true
        Signum.installExternalCurves()
        ECCurve.entries shouldBe initialEntries + ExternalCurve.BRAINPOOL_P256R1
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

    @JvmStatic fun oidLookupFirst() {
        Signum.installExternalCurves()
        ECCurve.withOid(brainpoolOid) shouldBeSameInstanceAs ExternalCurve.BRAINPOOL_P256R1
        verifyCurveState()
    }

    @JvmStatic fun registerBeforeInstall() {
        ServiceLoader.register<ECCurveProvider>(ExternalCurveAddon)
        // registering installs the built-ins first: three built-in curves plus the external one
        ECCurve.entries.size shouldBe 4
        ServiceLoader.register<Asn1PublicKeyFormatProvider>(ExternalCurveAddon)
        verifyCurveState()
    }

    @JvmStatic fun shadowBeforeInstall() {
        ServiceLoader.register<ECCurveProvider>(ExternalCurveAddon)
        ServiceLoader.register<ECCurveProvider>(ShadowCurveProvider)
        val entries = ECCurve.entries
        entries.size shouldBe 5
        entries.any { it === ShadowP256 } shouldBe true
        // built-ins rank behind overrides even when they are installed later
        ECCurve.valueOf("SECP_256_R_1") shouldBeSameInstanceAs ShadowP256
        ServiceLoader.register<Asn1PublicKeyFormatProvider>(ExternalCurveAddon)
        verifyCurveState(expectedP256Lookup = ShadowP256)
    }

    @JvmStatic fun shadowAfterInstall() {
        Signum.installExternalCurves()
        ServiceLoader.register<ECCurveProvider>(ShadowCurveProvider)
        ECCurve.valueOf("SECP_256_R_1") shouldBeSameInstanceAs ShadowP256
        val builtIn: ECCurve = ECCurve.SECP_256_R_1
        (builtIn !== ShadowP256) shouldBe true
        ShadowP256.isBuiltIn shouldBe false

        val _ = shouldThrow<SerializationException> { Json.encodeToString(JwkCurveSerializer, ShadowP256) }
        Json.encodeToString(JwkCurveSerializer, builtIn) shouldBe "\"P-256\""
        val _ = shouldThrow<UnsupportedCryptoException> { ShadowP256.toCoseCurve() }
        builtIn.toCoseCurve() shouldBe CoseEllipticCurve.P256
        verifyCurveState(expectedP256Lookup = ShadowP256)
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

    @JvmStatic fun concurrentInitialization(enumFirst: String) {
        val start = CountDownLatch(2)
        val spki = jcaSpki("secp256r1")
        val parsing = startDaemonTask("parse P-256") {
            start.countDown()
            start.await()
            // Exercise BuiltInECCurve initialization without racing public-key provider iteration against registration.
            EcdsaPublicKey.fromAsn1(spki).curve
        }
        val installing = startDaemonTask("install external curves") {
            start.countDown()
            start.await()
            if (enumFirst.toBooleanStrict()) ExternalCurve.BRAINPOOL_P256R1.order shouldNotBe BigInteger.ZERO
            Signum.installExternalCurves()
            ECCurve.SECP_256_R_1
        }
        parsing.get() shouldBeSameInstanceAs installing.get()
        verifyCurveState()
    }

    private fun verifyCurveState(
        external: ShortWeierstrassCurve = ExternalCurve.BRAINPOOL_P256R1,
        expectedP256Lookup: ECCurve? = null,
    ) {
        val p256 = ECCurve.SECP_256_R_1
        val p384 = ECCurve.SECP_384_R_1
        val p521 = ECCurve.SECP_521_R_1
        for ((jcaName, curve) in listOf("secp256r1" to p256, "secp384r1" to p384, "secp521r1" to p521)) {
            (curve as Any?) shouldNotBe null
            curve.isBuiltIn shouldBe true
            parseJcaSpki(jcaName).curve shouldBeSameInstanceAs curve
        }
        val entries: Set<ECCurve?> = ECCurve.entries
        entries.all { it != null } shouldBe true
        entries.containsAll(listOf(p256, p384, p521, external)) shouldBe true
        ECCurve.withOid(external.oid) shouldBeSameInstanceAs external
        ECCurve.valueOf(external.name) shouldBeSameInstanceAs external
        ECCurve.withOid(KnownOIDs.prime256v1) shouldBeSameInstanceAs (expectedP256Lookup ?: p256)
        external.isBuiltIn shouldBe false
        parseExternalSpki().curve shouldBeSameInstanceAs external
        val key: PublicKey = EcdsaPublicKey(external.generator, preferCompressedRepresentation = false)
        key.asn1.toDer() shouldBe externalSpki()
        EcdsaAlgorithm(Digest.SHA256, external).matchesRequiredCurve(external) shouldBe true

        val jwsEntries: Set<JwsAlgorithm?> = JwsAlgorithm.entries
        val coseEntries: Set<CoseAlgorithm?> = CoseAlgorithm.entries
        jwsEntries.all { it != null } shouldBe true
        coseEntries.all { it != null } shouldBe true
        for ((algorithm, curve) in listOf(
            JwsAlgorithm.Signature.EC.ES256 to p256,
            JwsAlgorithm.Signature.EC.ES384 to p384,
            JwsAlgorithm.Signature.EC.ES512 to p521,
        )) {
            jwsEntries.contains(algorithm) shouldBe true
            algorithm.algorithm.requiredCurve shouldBeSameInstanceAs curve
        }
        for ((algorithm, curve) in listOf(
            CoseAlgorithm.Signature.ESP256 to p256,
            CoseAlgorithm.Signature.ESP384 to p384,
            CoseAlgorithm.Signature.ESP512 to p521,
        )) {
            coseEntries.contains(algorithm) shouldBe true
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

private enum class ExternalCurve : ShortWeierstrassCurve {
    BRAINPOOL_P256R1;

    private val parameters = TeleTrusTNamedCurves.getByOID(TeleTrusTObjectIdentifiers.brainpoolP256r1)
    override val oid = brainpoolOid
    override val modulus = parameters.curve.field.characteristic.toCurveInteger()
    override val order = parameters.n.toCurveInteger()
    override val cofactor = parameters.h.intValueExact()
    override val coordinateCreator = ModularBigInteger.creatorForModulo(modulus)
    override val scalarCreator by lazy { ModularBigInteger.creatorForModulo(order) }
    override val a = coordinateCreator.fromBigInteger(parameters.curve.a.toBigInteger().toCurveInteger())
    override val b = coordinateCreator.fromBigInteger(parameters.curve.b.toBigInteger().toCurveInteger())
    override val generator by lazy {
        val point = parameters.g.normalize()
        ShortWeierstrassCurve.Point.fromXY(
            this, point.affineXCoord.toBigInteger().toCurveInteger(), point.affineYCoord.toBigInteger().toCurveInteger(),
        )
    }
}

private object ExternalCurves {
    val BP256: ShortWeierstrassCurve = ExternalCurve.BRAINPOOL_P256R1
}

private object ExternalCurveGetters {
    val BP256: ShortWeierstrassCurve get() = ExternalCurve.BRAINPOOL_P256R1
}

private object ShadowP256 : ECCurve {
    override val name = "SECP_256_R_1"
    override val oid get() = KnownOIDs.prime256v1
    override val order get() = ECCurve.SECP_256_R_1.order
    override val cofactor get() = ECCurve.SECP_256_R_1.cofactor
}

private object ShadowCurveProvider : ECCurveProvider {
    override val curves get() = listOf(ShadowP256)
}

private object ExternalCurveAddon : ECCurveProvider, Asn1PublicKeyFormatProvider {
    override val curves get() = ExternalCurve.entries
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
    ServiceLoader.register<ECCurveProvider>(ExternalCurveAddon)
    ServiceLoader.register<Asn1PublicKeyFormatProvider>(ExternalCurveAddon)
}

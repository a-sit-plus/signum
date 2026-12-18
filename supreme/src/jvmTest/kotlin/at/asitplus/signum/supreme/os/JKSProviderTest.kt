package at.asitplus.signum.supreme.os

import at.asitplus.signum.dsl.JCAProviderRef
import at.asitplus.signum.dsl.Of
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.supreme.azString
import at.asitplus.signum.supreme.sign.MlDsaTestSuite
import at.asitplus.signum.supreme.sign.SignatureTestSuite
import at.asitplus.signum.supreme.sign.SignerTarget
import at.asitplus.signum.supreme.sign.TestSuites
import at.asitplus.signum.supreme.sign.checkKeyRoundTrip
import at.asitplus.signum.supreme.sign.signatureSuites
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldNotThrowAny
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldBe
import io.kotest.property.Arb
import io.kotest.property.RandomSource
import io.kotest.property.arbitrary.Codepoint
import io.kotest.property.arbitrary.az
import io.kotest.property.arbitrary.string
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.nio.file.Files
import java.nio.file.Path
import kotlin.random.Random

@OptIn(ExperimentalStdlibApi::class)
val JKSProviderTest  by matrixSuite {
    "Ephemeral" {
        val ks = JKSProvider.Ephemeral()
        val alias = "Elfenbeinschloss"
        shouldThrow<NoSuchElementException> { ks.getSignerForKey(alias) }
        val signer = ks.createSigningKey(alias)
        val otherSigner = ks.getSignerForKey(alias)

        val data = Random.Default.nextBytes(64)
        val signature = signer.sign(data).signature
        otherSigner.makeVerifier().verify(data, signature) shouldBe SignatureVerifier.Success
    }
    "Key With Password" {
        val ks = JKSProvider {
            file {
                file = Path.of("src/jvmTest/resources/DoorsOfDurin.p12")
                password = "password".toCharArray()

                /* test auto-detection */
                storeType shouldBe "pkcs12"
            }
        }
        val alias = "Moria"
        val correctKeyPassword = "Mellon".toCharArray()
        val wrongKeyPassword = "Edro".toCharArray()
        shouldThrowAny { ks.getSignerForKey(alias) }
        shouldThrowAny { ks.getSignerForKey(alias) { privateKeyPassword = wrongKeyPassword }}
        val signer = ks.getSignerForKey(alias) { privateKeyPassword = correctKeyPassword }
        signer.publicKey.asn1.toDer().toHexString(HexFormat.UpperCase) shouldBe
                "3059301306072A8648CE3D020106082A8648CE3D030107034200046EEDD7DCE99AA264797906CE55BC158E4" +
                "22EA9722E7EB0F0A6C7C9AB53F4B0D09176D8D169F52872BE2ED31D33C9ABD5785BB1DF96F53213BA659636" +
                "96527B09"
    }
    "File-based persistence" {
        val tempfile = Files.createTempFile(Random.azString(16), null).also { Files.delete(it) }
        try {
            val alias = "Elfenbeinturm"
            val correctPassword = "Schwertfischfilet".toCharArray()
            val wrongPassword = "Bartfischfilet".toCharArray()

            val ks1 = JKSProvider {
                file {
                    file = tempfile
                    password = correctPassword
                }
            }.also {
                shouldThrow<NoSuchElementException> { it.getSignerForKey(alias) }
                shouldNotThrowAny { it.createSigningKey(alias) }
                shouldThrow<NoSuchElementException> { it.createSigningKey(alias) }
                shouldNotThrowAny { it.getSignerForKey(alias) }
                shouldNotThrowAny { it.deleteSigningKey(alias) }
                shouldThrow<NoSuchElementException> { it.getSignerForKey(alias) }
                shouldNotThrowAny { val _ = it.createSigningKey(alias) }
            }

            JKSProvider {
                file {
                    file = tempfile
                    password = wrongPassword
                }
            }.let {
                // wrong password should fail
                shouldThrowAny { it.getSignerForKey(alias) }
            }

            JKSProvider {
                file {
                    file = tempfile
                    password = correctPassword
                }
            }.let {
                shouldNotThrowAny { it.getSignerForKey(alias) }
                it.deleteSigningKey(alias)
            }

            // check that ks1 "sees" the deletion that was made by ks3
            shouldThrow<NoSuchElementException> { ks1.getSignerForKey(alias) }
        } finally {
            Files.deleteIfExists(tempfile)
        }
    }
    "A read-only key store file" - {
        val alias = "Elfenbeinturm"
        val storePassword = "Schwertfischfilet".toCharArray()

        /** Runs [block] with a read-only provider on a file that holds a key under [alias], and checks that the file is unchanged. */
        suspend fun withReadOnlyFile(block: suspend (JKSProvider) -> Unit) {
            val tempfile = Files.createTempFile(Random.azString(16), null).also { Files.delete(it) }
            try {
                val _ = JKSProvider { file { file = tempfile; password = storePassword } }.createSigningKey(alias)
                val before = Files.readAllBytes(tempfile)
                block(JKSProvider { file { file = tempfile; password = storePassword; readOnly = true } })
                Files.readAllBytes(tempfile) shouldBe before
            } finally {
                Files.deleteIfExists(tempfile)
            }
        }

        "loads keys and signs with them" {
            withReadOnlyFile {
                val signer = it.getSignerForKey(alias)
                val data = Random.nextBytes(64)
                signer.makeVerifier().verify(data, signer.sign(data).signature) shouldBe SignatureVerifier.Success
            }
        }
        "refuses to create a key" {
            withReadOnlyFile {
                shouldThrow<UnsupportedOperationException> { it.createSigningKey("another") }
                shouldThrow<NoSuchElementException> { it.getSignerForKey("another") }
            }
        }
        "refuses to delete a key" {
            withReadOnlyFile {
                shouldThrow<UnsupportedOperationException> { it.deleteSigningKey(alias) }
                val _ = shouldNotThrowAny { it.getSignerForKey(alias) }
            }
        }
    }
    signatureSuites("Create, sign, reload", TestSuites.REPRESENTATIVE, SignerTarget.JKS) { suite ->
        "keys sign verifiably before and after reloading" {
            ephemeralKeyStoreFor(suite).checkKeyRoundTrip(suite)
        }
    }
    // Bouncy Castle as the key store's JCA provider: the JDK's PKCS12 cannot store every algorithm (ML-DSA before JDK 24).
    signatureSuites("PKCS12 reload with Bouncy Castle", TestSuites.REPRESENTATIVE, SignerTarget.JKS) { suite ->
        "keys sign verifiably after reopening the key store file" {
            val backingFile = Files.createTempDirectory("signum-jks").resolve("keys.p12")
            val provider = BouncyCastleProvider()
            val password = "test keystore password".toCharArray()
            fun openStore(create: Boolean) = JKSProvider {
                file {
                    file = backingFile
                    this.password = password
                    this.provider = JCAProviderRef.Of(provider)
                    createIfMissing = create
                }
            }
            try {
                val signer = openStore(create = true).createSigningKey("key") { suite.configure(this) }
                val reloaded = openStore(create = false).getSignerForKey("key") { suite.configure(this) }
                reloaded.publicKey shouldBe signer.publicKey
                val message = byteArrayOf(1, 2, 3)
                val signature = reloaded.sign(message).signature
                signer.makeVerifier().verify(message, signature) shouldBe SignatureVerifier.Success
            } finally {
                val _ = Files.deleteIfExists(backingFile)
                val _ = Files.deleteIfExists(backingFile.parent)
            }
        }
    }
    "Certificate encoding" - {
        data(TestSuites.ALL) test { test ->
            val alias = Arb.string(minSize = 16, maxSize = 16, Codepoint.az()).sample(RandomSource.default()).value
            val ks = JKSProvider()
            val signer = ks.createSigningKey(alias) {
                test.configure(this)
            }

            val data = SignatureInput(Random.nextBytes(1200)).let {
                if (test.isPreHashed) it.convertTo(signer.signatureAlgorithm.preHashedSignatureFormat)
                else it
            }
            val signature = try {
                signer.sign(data).signature
            } catch (_: UnsupportedOperationException) {
                return@test
            }
            signer.signatureAlgorithm.parseJCASignature(signature.jcaSignatureBytes) shouldBe signature
            test.fromRawSignatureValue(signature.jcaSignatureBytes) shouldBe signature

            signer.signatureAlgorithm.let {
                if (test.isPreHashed) it.getJCASignatureInstancePreHashed()
                else it.getJCASignatureInstance()
            }.let { sig ->
                sig.initVerify(signer.publicKey.toJcaPublicKey())
                data.data.forEach(sig::update)
                sig.verify(signature.jcaSignatureBytes) shouldBe true
            }
        }
    }
}

/**
 * An in-memory key store that can hold the keys of [suite]. The JDK's own PKCS12 recovers ML-DSA keys only from
 * JDK 24 on (JEP 497); before that, ML-DSA keys need a key store provider that knows them, such as Bouncy Castle, as the
 * ML-DSA page tells users. Supreme never registers Bouncy Castle globally, so this must not rely on another test
 * having done so.
 */
private fun ephemeralKeyStoreFor(suite: SignatureTestSuite) =
    if (suite is MlDsaTestSuite && Runtime.version().feature() < 24) JKSProvider.Ephemeral(provider = BouncyCastleProvider())
    else JKSProvider.Ephemeral()

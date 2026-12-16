@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class, kotlinx.cinterop.BetaInteropApi::class, at.asitplus.signum.indispensable.SecretExposure::class)

package at.asitplus.signum.supreme.sign.mldsa

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.DISCOURAGED
import at.asitplus.signum.dsl.PREFERRED
import at.asitplus.signum.dsl.REQUIRED
import at.asitplus.signum.dsl.hardware
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.dsl.protection
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.makeVerifier
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPrivateKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.signerFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupremeMlDsa
import at.asitplus.signum.supreme.os.IosKeychainProvider
import at.asitplus.signum.supreme.os.IosSigner
import at.asitplus.signum.supreme.sign.mldsa.internal.ios.SignumMlDsa
import at.asitplus.testballoon.matrix.MatrixSuiteScope
import at.asitplus.testballoon.matrix.matrixSuite
import de.infix.testBalloon.framework.core.TestConfig
import de.infix.testBalloon.framework.core.disable
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.usePinned
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import platform.Foundation.NSData
import platform.Foundation.create
import kotlin.random.Random

private fun ByteArray.nsData(): NSData = usePinned { NSData.create(bytes = it.addressOf(0), length = size.toULong()) }

/** Verifies with CryptoKit directly, bypassing Signum's verifier. */
private fun cryptoKitVerify(publicKey: MlDsaPublicKey, message: ByteArray, signature: MlDsaSignature) =
    SignumMlDsa.verify(publicKey.parameterSet.jcaName.takeLast(2).toLong(), publicKey.rawBytes.nsData(), message.nsData(), signature.rawBytes.nsData())

private suspend fun withAlias(block: suspend (String) -> Unit) {
    val alias = "signum-mldsa-" + Random.nextLong().toULong().toString(16)
    try {
        block(alias)
    } finally {
        catchingUnwrapped { IosKeychainProvider.deleteSigningKey(alias) }.getOrDefault(Unit)
    }
}

/** Creates a software Keychain key of [set] under a fresh alias, runs [block] with it, and deletes it. */
private suspend fun withSoftwareKey(set: MlDsaParameterSet, block: suspend (String, IosSigner) -> Unit) = withAlias { alias ->
    block(alias, IosKeychainProvider.createSigningKey(alias) {
        mlDsa { parameterSet = set }
        hardware { backing = DISCOURAGED }
    })
}

/** Registers [name] as a disabled test whose name gives the [reason], so that reports list it as skipped. */
private fun MatrixSuiteScope.skipped(name: String, reason: String) =
    test("$name (skipped: $reason)", testConfig = TestConfig.disable()) {}

private val iosSets = MlDsaParameterSet.entries

@OptIn(SecretExposure::class)
val MlDsaIosTest by matrixSuite {
    Signum.installSupremeMlDsa()
    val message = "signum ml-dsa on ios".encodeToByteArray()

    data("CryptoKit supports in software on the simulator", iosSets, nameFn = { it.jcaName }) test { set ->
        set.isSupportedByCryptoKit(secureEnclave = false) shouldBe true
    }

    "key metadata" - {
        val metadata = buildJsonObject {
            put("kind", "ml-dsa")
            put("parameterSet", "ML-DSA-65")
        }
        "restores with the ML-DSA kind" {
            MlDsaIosKeyMetadata.from(metadata) shouldBe
                    MlDsaIosKeyMetadata(parameterSet = MlDsaParameterSet.ML_DSA_65)
        }
        "of another kind is ignored" {
            MlDsaIosKeyMetadata.from(JsonObject(metadata + ("kind" to JsonPrimitive("rsa")))) shouldBe null
        }
    }

    data("software Keychain keys", iosSets, nameFn = { it.jcaName }) - { set ->
        "have the parameter set and algorithm" {
            withSoftwareKey(set) { _, signer ->
                signer.publicKey.shouldBeInstanceOf<MlDsaPublicKey>().parameterSet shouldBe set
                signer.signatureAlgorithm shouldBe MlDsaSignatureAlgorithm[set]
            }
        }
        "have a public key that round trips through SPKI" {
            withSoftwareKey(set) { _, signer ->
                PublicKey.fromAsn1(signer.publicKey.asn1.toDer()) shouldBe signer.publicKey
            }
        }
        "sign with signatures of the parameter set's length" {
            withSoftwareKey(set) { _, signer ->
                signer.sign(message).signature.shouldBeInstanceOf<MlDsaSignature>().rawBytes.size shouldBe
                        set.signatureLength.bytes.toInt()
            }
        }
        "sign so that CryptoKit verifies, for this message only" {
            withSoftwareKey(set) { _, signer ->
                val publicKey = signer.publicKey as MlDsaPublicKey
                val signature = signer.sign(message).signature as MlDsaSignature
                cryptoKitVerify(publicKey, message, signature) shouldBe true
                cryptoKitVerify(publicKey, "other".encodeToByteArray(), signature) shouldBe false
            }
        }
        "reload with the same public key and sign verifiably" {
            withSoftwareKey(set) { alias, signer ->
                val reloaded = IosKeychainProvider.getSignerForKey(alias).shouldBeInstanceOf<IosSigner>()
                reloaded.publicKey shouldBe signer.publicKey
                cryptoKitVerify(signer.publicKey as MlDsaPublicKey, message, reloaded.sign(message).signature as MlDsaSignature) shouldBe true
            }
        }
        "are not recognized as Secure Enclave keys" {
            withSoftwareKey(set) { _, signer ->
                signer.shouldBeInstanceOf<IosMlDsaSigner>().isSecureEnclaveBacked() shouldBe false
            }
        }
        "are gone after deletion" {
            withSoftwareKey(set) { alias, _ ->
                IosKeychainProvider.deleteSigningKey(alias)
                shouldThrow<Throwable> { IosKeychainProvider.getSignerForKey(alias) }
            }
        }
    }

    // The simulator emulates a Secure Enclave, so these run there as well. They ask CryptoKit about the stored key.
    data("Secure Enclave keys", iosSets, nameFn = { it.jcaName }) - { set ->
        suspend fun withEnclaveKey(block: suspend (String, IosMlDsaSigner) -> Unit) = withAlias { alias ->
            block(alias, IosKeychainProvider.createSigningKey(alias) {
                mlDsa { parameterSet = set }
                hardware { backing = REQUIRED }
            }.shouldBeInstanceOf<IosMlDsaSigner>())
        }
        if (!set.isSupportedByCryptoKit(secureEnclave = true)) {
            "are refused with REQUIRED" {
                shouldThrow<UnsupportedCryptoException> { withEnclaveKey { _, _ -> } }
            }
            skipped("are recognized by CryptoKit", "no Secure Enclave")
            skipped("are still recognized after reloading", "no Secure Enclave")
            skipped("sign so that CryptoKit verifies", "no Secure Enclave")
            skipped("are created with PREFERRED", "no Secure Enclave")
        } else {
            "are recognized by CryptoKit" {
                withEnclaveKey { _, signer -> signer.isSecureEnclaveBacked() shouldBe true }
            }
            "are still recognized after reloading" {
                withEnclaveKey { alias, _ ->
                    IosKeychainProvider.getSignerForKey(alias).shouldBeInstanceOf<IosMlDsaSigner>().isSecureEnclaveBacked() shouldBe true
                }
            }
            "sign so that CryptoKit verifies" {
                withEnclaveKey { _, signer ->
                    cryptoKitVerify(signer.publicKey, message, signer.sign(message).signature as MlDsaSignature) shouldBe true
                }
            }
            "are created with PREFERRED" {
                withAlias { alias ->
                    IosKeychainProvider.createSigningKey(alias) {
                        mlDsa { parameterSet = set }
                        hardware { backing = PREFERRED }
                    }.shouldBeInstanceOf<IosMlDsaSigner>().isSecureEnclaveBacked() shouldBe true
                }
            }
        }
    }

    "PREFERRED creates a key" - {
        suspend fun withPreferredKey(block: suspend (IosSigner) -> Unit) = withAlias { alias ->
            block(IosKeychainProvider.createSigningKey(alias) { mlDsa { }; hardware { backing = PREFERRED } })
        }
        "with the default parameter set" {
            withPreferredKey { it.publicKey.shouldBeInstanceOf<MlDsaPublicKey>().parameterSet shouldBe MlDsaParameterSet.ML_DSA_65 }
        }
        "that signs" {
            withPreferredKey { it.sign(message).signature.shouldBeInstanceOf<MlDsaSignature>() }
        }
    }

    "protected software keys are rejected" {
        withAlias { alias ->
            shouldThrow<UnsupportedCryptoException> {
                IosKeychainProvider.createSigningKey(alias) {
                    mlDsa { }
                    hardware { backing = DISCOURAGED; protection { } }
                }
            }
        }
    }

    data("ephemeral keys", iosSets, nameFn = { it.jcaName }) - { set ->
        suspend fun signer() = Signer.Ephemeral { mlDsa { parameterSet = set } }
        suspend fun Signer.exported() = (this as Signer.WithExportableKey).exportPrivateKey()
            .shouldBeInstanceOf<MlDsaPrivateKey.WithPublicKey>()

        "export their seed, without an expanded key (CryptoKit has none)" {
            val exported = signer().exported()
            exported.seed.shouldNotBeNull().size shouldBe MlDsaPrivateKey.SEED_SIZE
            exported.expandedKey.shouldBeNull()
        }
        "export the signer's public key" {
            val signer = signer()
            signer.exported().publicKey shouldBe signer.publicKey
        }
        "export a key that derives the same public key after a PKCS#8 round trip" {
            val signer = signer()
            PrivateKey.fromAsn1(signer.exported().asn1.toDer()).shouldBeInstanceOf<MlDsaPrivateKey.WithoutPublicKey>()
                .withPublicKey().publicKey shouldBe signer.publicKey
        }
        "export a key that re-imports and signs verifiably" {
            val signer = signer()
            val restored = MlDsaSignatureAlgorithm[set].signerFor(signer.exported())
            restored.publicKey shouldBe signer.publicKey
            signer.makeVerifier().verify(message, restored.sign(message).signature) shouldBe SignatureVerifier.Success
        }
    }

    data("keys without a seed (expanded key only)", mlDsaFixtures, nameFn = { it.parameterSet.jcaName }) - { fixture ->
        val both by lazy { PrivateKey.fromAsn1(fixture.pkcs8).shouldBeInstanceOf<MlDsaPrivateKey.WithoutPublicKey>() }
        val expandedOnly by lazy { MlDsaPrivateKey.WithoutPublicKey(fixture.parameterSet, null, both.expandedKey) }
        "cannot derive their public key" {
            shouldThrow<UnsupportedCryptoException> { expandedOnly.withPublicKey() }
        }
        "cannot be imported into a signer" {
            val publicKey = PublicKey.fromAsn1(fixture.spki) as MlDsaPublicKey
            shouldThrow<UnsupportedCryptoException> {
                MlDsaSignatureAlgorithm[fixture.parameterSet].signerFor(expandedOnly.withPublicKey(publicKey))
            }
        }
    }
}

package at.asitplus.signum.examples.ext

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.DigestOperationProvider
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import com.ionspin.kotlin.bignum.integer.Sign
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import org.bouncycastle.crypto.digests.KeccakDigest
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import org.bouncycastle.math.ec.ECAlgorithms
import java.security.SecureRandom

// --8<-- [start:ext-keccak-digest]
/* (1)! */ object Keccak256 : Digest {
        override val name = "Keccak-256"
    /* (2)! */ override val inputBlockSize = 1088.bit
        override val outputLength = 256.bit
        override val sourceRepresentation get() = SourceRepresentationStorage()
    }

/* (3)! */ object BouncyCastleKeccak : DigestOperationProvider {
        override suspend fun doDigest(digest: Digest, data: Sequence<ByteArray>): ByteArray? {
            if (digest !== Keccak256) return null
            val keccak = KeccakDigest(256)
        /* (4)! */ data.forEach { keccak.update(it, 0, it.size) }
            return ByteArray(32).also { keccak.doFinal(it, 0) }
        }
    }
// --8<-- [end:ext-keccak-digest]

// --8<-- [start:ext-eth-curve]
/* (1)! */ val Secp256k1 = BouncyCastleCurve(
        name = "secp256k1",
    /* (2)! */ oid = ObjectIdentifier("1.3.132.0.10"),
        parameters = CustomNamedCurves.getByName("secp256k1"),
    )

/* (3)! */ val EthereumPersonalSign = EcdsaAlgorithm(digest = Keccak256, requiredCurve = Secp256k1)
// --8<-- [end:ext-eth-curve]

// --8<-- [start:ext-eth-register]
    private val ethereum by lazy {
    /* (1)! */ Signum.installBouncyCastleEcdsa()
        ServiceLoader.register<DigestOperationProvider>(BouncyCastleKeccak)
    }

/* (2)! */ fun Signum.installEthereum() { ethereum }
// --8<-- [end:ext-eth-register]

// --8<-- [start:ext-eth-address]
/* (1)! */ suspend fun EcdsaPublicKey.ethereumAddress(): String {
    /* (2)! */ val xy = toAnsiX963Encoded(useCompressed = false).copyOfRange(1, 65)
    /* (3)! */ return "0x" + Keccak256.digest(xy).takeLast(20).joinToString("") { "%02x".format(it) }
    }
// --8<-- [end:ext-eth-address]

// --8<-- [start:ext-eth-login]
/* (1)! */ suspend fun verifyEthereumLogin(message: String, signature: ByteArray, publicKey: ByteArray, address: String) {
    /* (2)! */ val key = EcdsaPublicKey.fromAnsiX963Bytes(Secp256k1, publicKey)
    /* (3)! */ require(key.ethereumAddress().equals(address, ignoreCase = true)) { "The key does not belong to $address" }

    /* (4)! */ require(signature.size == 65) { "Not an r || s || v signature" }
        val sig = EcdsaSignature.fromRS(
            r = BigInteger.fromByteArray(signature.copyOfRange(0, 32), Sign.POSITIVE),
            s = BigInteger.fromByteArray(signature.copyOfRange(32, 64), Sign.POSITIVE),
        )
    /* (5)! */ require(sig.s <= Secp256k1.order / 2) { "High-s signatures are not valid on Ethereum" }

        val text = message.encodeToByteArray()
    /* (6)! */ val prefix = "\u0019Ethereum Signed Message:\n${text.size}".encodeToByteArray()
    /* (7)! */ EthereumPersonalSign.verifierFor(key).verify(prefix + text, sig)
    }
// --8<-- [end:ext-eth-login]

/** A wallet that signs like `personal_sign` (EIP-191), written with Bouncy Castle alone. */
private class Wallet(private val privateKey: java.math.BigInteger = randomScalar()) {
    private val parameters = CustomNamedCurves.getByName("secp256k1")
    private val domain = ECDomainParameters(parameters)
    private val n = parameters.n

    val publicKey: ByteArray = parameters.g.multiply(privateKey).normalize().getEncoded(false)
    val address = "0x" + keccak(publicKey.copyOfRange(1, 65)).takeLast(20).joinToString("") { "%02x".format(it) }

    fun personalSign(message: String): ByteArray {
        val text = message.encodeToByteArray()
        val hash = keccak("\u0019Ethereum Signed Message:\n${text.size}".encodeToByteArray() + text)
        val signer = ECDSASigner(HMacDSAKCalculator(SHA256Digest())).apply { init(true, ECPrivateKeyParameters(privateKey, domain)) }
        val (r, rawS) = signer.generateSignature(hash)
        val s = if (rawS > n.shiftRight(1)) n - rawS else rawS
        return r.to32() + s.to32() + byteArrayOf((27 + recoveryId(hash, r, s)).toByte())
    }

    /** The `v` a wallet sends along: which of the two candidate points `R` recovers this wallet's key. */
    private fun recoveryId(hash: ByteArray, r: java.math.BigInteger, s: java.math.BigInteger): Int = (0..1).first { id ->
        val point = parameters.curve.decodePoint(byteArrayOf((2 + id).toByte()) + r.to32())
        val rInverse = r.modInverse(n)
        val e = java.math.BigInteger(1, hash)
        val recovered = ECAlgorithms.sumOfTwoMultiplies(
            point, s.multiply(rInverse).mod(n), parameters.g, e.negate().multiply(rInverse).mod(n),
        ).normalize()
        recovered.getEncoded(false).contentEquals(publicKey)
    }

    companion object {
        fun keccak(input: ByteArray) =
            ByteArray(32).also { KeccakDigest(256).run { update(input, 0, input.size); doFinal(it, 0) } }

        private fun randomScalar(): java.math.BigInteger {
            val n = CustomNamedCurves.getByName("secp256k1").n
            return java.math.BigInteger(256, SecureRandom()).mod(n.subtract(java.math.BigInteger.ONE)).add(java.math.BigInteger.ONE)
        }

        private fun java.math.BigInteger.to32(): ByteArray = toByteArray().let {
            if (it.size >= 32) it.copyOfRange(it.size - 32, it.size) else ByteArray(32 - it.size) + it
        }
    }
}

private operator fun Array<java.math.BigInteger>.component1() = this[0]
private operator fun Array<java.math.BigInteger>.component2() = this[1]

private fun hex(text: String) = text.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

val EthereumSignatureExample by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    // --8<-- [start:ext-eth-register-call]
/* (1)! */ Signum.installEthereum()
    // --8<-- [end:ext-eth-register-call]

    "Keccak-256" - {
        // https://keccak.team: Keccak-256 of the empty input, which differs from SHA3-256 in its padding
        "hashes the empty input to the Keccak team's test vector" {
            Keccak256.digest(ByteArray(0)) shouldBe hex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        }
        "agrees with Bouncy Castle's KeccakDigest" {
            val input = "Hello, Ethereum".encodeToByteArray()
            Keccak256.digest(input) shouldBe Wallet.keccak(input)
        }
    }

    "An Ethereum address" - {
        // web3.js documentation, eth.accounts.privateKeyToAccount
        "matches a published key and address pair" {
            val wallet = Wallet(java.math.BigInteger("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318", 16))
            EcdsaPublicKey.fromAnsiX963Bytes(Secp256k1, wallet.publicKey).ethereumAddress() shouldBe
                "0x2c7536e3605d9c16a7a3d7b1898e529396a65c23"
        }
        "matches the wallet's own derivation" {
            val wallet = Wallet()
            EcdsaPublicKey.fromAnsiX963Bytes(Secp256k1, wallet.publicKey).ethereumAddress() shouldBe wallet.address
        }
    }

    "A personal_sign login" - {
        val challenge = "Sign in to app.example\nNonce: 8f3a91c2"

        "verifies with the wallet's key and address" {
            val wallet = Wallet()
            verifyEthereumLogin(challenge, wallet.personalSign(challenge), wallet.publicKey, wallet.address)
        }
        "accepts the address in EIP-55 mixed case" {
            val wallet = Wallet()
            verifyEthereumLogin(challenge, wallet.personalSign(challenge), wallet.publicKey, wallet.address.uppercase().replace("0X", "0x"))
        }
        "gets its verifier from the Bouncy Castle ECDSA provider" {
            val key = EcdsaPublicKey.fromAnsiX963Bytes(Secp256k1, Wallet().publicKey)
            EthereumPersonalSign.verifierFor(key).shouldBeInstanceOf<BouncyCastleEcdsaVerifier>()
        }
        "rejects a signature over another message" {
            val wallet = Wallet()
            shouldThrow<InvalidSignature> {
                verifyEthereumLogin(challenge, wallet.personalSign("Sign in to evil.example"), wallet.publicKey, wallet.address)
            }
        }
        "rejects a key that does not belong to the address" {
            val wallet = Wallet()
            val other = Wallet()
            shouldThrow<IllegalArgumentException> {
                verifyEthereumLogin(challenge, other.personalSign(challenge), other.publicKey, wallet.address)
            }
        }
        "rejects the high-s twin of a valid signature" {
            val wallet = Wallet()
            val signature = wallet.personalSign(challenge)
            val n = CustomNamedCurves.getByName("secp256k1").n
            val highS = n - java.math.BigInteger(1, signature.copyOfRange(32, 64))
            val twin = signature.copyOfRange(0, 32) + highS.toByteArray().takeLast(32).toByteArray() + signature[64]
            shouldThrow<IllegalArgumentException> { verifyEthereumLogin(challenge, twin, wallet.publicKey, wallet.address) }
        }
    }
}

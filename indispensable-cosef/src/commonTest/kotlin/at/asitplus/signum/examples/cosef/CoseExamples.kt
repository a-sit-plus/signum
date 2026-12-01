package at.asitplus.signum.examples.cosef

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseCertificateHash
import at.asitplus.signum.indispensable.cosef.CoseHeader
import at.asitplus.signum.indispensable.cosef.CoseHeaderLabel
import at.asitplus.signum.indispensable.cosef.CoseKey
import at.asitplus.signum.indispensable.cosef.CoseKeyOperation
import at.asitplus.signum.indispensable.cosef.CoseSigned
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.cosef.toCoseAlgorithm
import at.asitplus.signum.indispensable.cosef.toCoseKey
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.signum.supreme.installSupreme
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray

/** General-documentation snippets of `indispensable-cosef.md`. */
val CoseExamples by testSuite {
    Signum.installSupreme()

    test("COSE_Key from a public key and back") {
        val publicKey = Signer.Ephemeral { ec {} }.publicKey

        // --8<-- [start:cose-key-from-key]
        /* (1)! */ val coseKey: CoseKey = publicKey.toCoseKey()
        /* (2)! */ val encoded: ByteArray = coseCompliantSerializer.encodeToByteArray(coseKey)
        // --8<-- [end:cose-key-from-key]
        coseKey.keyParams.shouldNotBeNull()

        // --8<-- [start:cose-key-to-key]
        val received: CoseKey = coseCompliantSerializer.decodeFromByteArray(encoded)
        /* (1)! */ val restored = received.toPublicKey()
        // --8<-- [end:cose-key-to-key]
        received shouldBe coseKey
        restored shouldBe publicKey
    }

    test("COSE_Key for a symmetric key") {
        val rawKey = ByteArray(32) { it.toByte() }

        // --8<-- [start:cose-key-symmetric]
        val macKey: CoseKey = CoseKey.forMacKey(
            algorithm = HMAC.SHA256,
            keyBytes = rawKey,
            keyId = "mac-key-1".encodeToByteArray(),
            /* (1)! */ CoseKeyOperation.MAC_CREATE, CoseKeyOperation.MAC_VERIFY,
        )
        val encoded = coseCompliantSerializer.encodeToByteArray(macKey)
        // --8<-- [end:cose-key-symmetric]
        macKey.algorithm shouldBe CoseAlgorithm.MAC.HS256
        coseCompliantSerializer.decodeFromByteArray<CoseKey>(encoded) shouldBe macKey
    }

    test("Algorithm mapping") {
        // --8<-- [start:cose-alg-mapping]
        /* (1)! */ val fromSignum: CoseAlgorithm.Signature = EcdsaAlgorithm.withSHA384.toCoseAlgorithm()
        val mac: CoseAlgorithm.MAC = HMAC.SHA512.toCoseAlgorithm()
        val hash: CoseAlgorithm.Hash = Digest.SHA256.toCoseAlgorithm()
        /* (2)! */ val backToSignum: SignatureAlgorithm = fromSignum.algorithm
        // --8<-- [end:cose-alg-mapping]
        fromSignum.coseValue shouldBe -35
        mac shouldBe CoseAlgorithm.MAC.HS512
        hash shouldBe CoseAlgorithm.Hash.SHA256
        backToSignum.toCoseAlgorithm() shouldBe fromSignum
    }

    test("COSE_Sign1: prepare, create, verify") {
        val signer = Signer.Ephemeral { ec {} }
        val publicKey = signer.publicKey
        val payload = "hello COSE".encodeToByteArray()

        // --8<-- [start:cose-sign1-prepare]
        val protectedHeader = CoseHeader(algorithm = signer.signatureAlgorithm.toCoseAlgorithm())
        /* (1)! */ val toBeSigned = CoseSigned.prepare(
            protectedHeader = protectedHeader,
            payload = payload,
            payloadSerializer = ByteArraySerializer(),
        )
        // --8<-- [end:cose-sign1-prepare]
        toBeSigned.contextString shouldBe "Signature1"

        // --8<-- [start:cose-sign1-create]
        /* (1)! */ val signature = signer.sign(coseCompliantSerializer.encodeToByteArray(toBeSigned)).signature
        /* (2)! */ val signed: CoseSigned<ByteArray> = CoseSigned.create(
            protectedHeader = protectedHeader,
            payload = payload,
            signature = signature,
            payloadSerializer = ByteArraySerializer(),
        )
        /* (3)! */ val bytes: ByteArray = signed.serialize(ByteArraySerializer())
        // --8<-- [end:cose-sign1-create]
        signed.payload shouldBe payload

        // --8<-- [start:cose-sign1-verify]
        val received = CoseSigned.deserialize(ByteArraySerializer(), bytes)
        val algorithm = received.protectedHeader.algorithm
        /* (1)! */ require(algorithm is CoseAlgorithm.Signature) { "Not a COSE signature algorithm" }
        val verifier = algorithm.algorithm.verifierFor(publicKey)
        /* (2)! */ verifier.verify(received.prepareCoseSignatureInput(), received.signature)
        // --8<-- [end:cose-sign1-verify]
        received.payload shouldBe payload
        verifier.verify(received.prepareCoseSignatureInput(), received.signature) shouldBe SignatureVerifier.Success

        // A different payload under the same signature is rejected.
        val forged = CoseSigned.create(
            protectedHeader = protectedHeader,
            payload = "hello CO5E".encodeToByteArray(),
            signature = signature,
            payloadSerializer = ByteArraySerializer(),
        )
        shouldThrow<InvalidSignature> { verifier.verify(forged.prepareCoseSignatureInput(), forged.signature) }
    }

    test("COSE_Sign1 with a payload of unknown structure") {
        val signer = Signer.Ephemeral { ec {} }
        val protectedHeader = CoseHeader(algorithm = signer.signatureAlgorithm.toCoseAlgorithm())
        val claimsSerializer = MapSerializer(String.serializer(), String.serializer())
        val sentClaims = mapOf("iss" to "https://issuer.example", "ver" to "1.0")
        val toBeSigned = CoseSigned.prepare(
            protectedHeader = protectedHeader,
            payload = sentClaims,
            payloadSerializer = claimsSerializer,
        )
        val bytes = CoseSigned.create(
            protectedHeader = protectedHeader,
            payload = sentClaims,
            signature = signer.sign(coseCompliantSerializer.encodeToByteArray(toBeSigned)).signature,
            payloadSerializer = claimsSerializer,
        ).serialize(claimsSerializer)

        // --8<-- [start:cose-payload-cborraw]
        /* (1)! */ val received = CoseSigned.deserialize(CborRaw.ByteStringSerializer, bytes)
        /* (2)! */ val payload: CborRaw = requireNotNull(received.payload) { "Detached payload" }
        /* (3)! */ val claims = if (payload.tags == listOf(24uL)) payload.unwrapEmbedded() else payload
        /* (4)! */ val issuer: String? = claims["iss"]?.text()
        // --8<-- [end:cose-payload-cborraw]
        issuer shouldBe "https://issuer.example"
        claims.entries().map { (key, value) -> key.text() to value.text() } shouldContainExactly sentClaims.toList()
        // The raw payload is written back verbatim, so the signature still verifies after forwarding.
        received.serialize(CborRaw.ByteStringSerializer) shouldBe bytes
        (protectedHeader.algorithm as CoseAlgorithm.Signature).algorithm.verifierFor(signer.publicKey)
            .verify(received.prepareCoseSignatureInput(), received.signature) shouldBe SignatureVerifier.Success
    }

    test("x5chain and x5t headers") {
        val signer = Signer.Ephemeral { ec {} }
        val certificate: ByteArray = selfSignedCertificateDer(signer)

        // --8<-- [start:cose-header-x5chain]
        val header = CoseHeader(
            algorithm = signer.signatureAlgorithm.toCoseAlgorithm(),
            /* (1)! */ certificateChain = listOf(certificate),
        )
        // --8<-- [end:cose-header-x5chain]
        val roundTrip = coseCompliantSerializer.decodeFromByteArray<CoseHeader>(
            coseCompliantSerializer.encodeToByteArray(header)
        )
        roundTrip.certificateChain.shouldNotBeNull().single() shouldBe certificate

        // --8<-- [start:cose-header-x5t]
        val thumbprint = CoseCertificateHash(
            /* (1)! */ algorithm = CoseAlgorithm.Hash.SHA256,
            hashValue = Digest.SHA256.digest(certificate),
        )
        val headerWithThumbprint = CoseHeader(certificateHash = thumbprint)
        // --8<-- [end:cose-header-x5t]
        val decoded = coseCompliantSerializer.decodeFromByteArray<CoseHeader>(
            coseCompliantSerializer.encodeToByteArray(headerWithThumbprint)
        )
        decoded.certificateHash shouldBe thumbprint
        decoded.certificateHash.shouldNotBeNull().hashValue.size shouldBe 32
    }

    test("crit header") {
        val typeLabel = CoseHeaderLabel.Numeric(16)

        // --8<-- [start:cose-header-crit]
        val header = CoseHeader(
            type = "application/example+cose",
            /* (1)! */ criticalHeaders = listOf(typeLabel),
        )
        val received = coseCompliantSerializer.decodeFromByteArray<CoseHeader>(
            coseCompliantSerializer.encodeToByteArray(header)
        )
        /* (2)! */ val understood = setOf<CoseHeaderLabel>(CoseHeaderLabel.Numeric(16))
        val unsupported = received.criticalHeaders.orEmpty().filter { it !in understood }
        require(unsupported.isEmpty()) { "Unsupported critical headers: $unsupported" }
        // --8<-- [end:cose-header-crit]
        received.criticalHeaders.shouldNotBeNull() shouldContainExactly listOf(typeLabel)
        unsupported shouldBe emptyList()

        // an empty crit list is not allowed (RFC 9052, Section 3.1)
        shouldThrow<IllegalArgumentException> {
            coseCompliantSerializer.encodeToByteArray(CoseHeader(criticalHeaders = emptyList()))
        }
    }

    test("Received protected header bytes are retained") {
        val signer = Signer.Ephemeral { ec {} }
        val publicKey = signer.publicKey
        val payload = "hello COSE".encodeToByteArray()
        // A sender that does not encode its protected header the way Signum does (entries in a different order).
        val foreignBytes = foreignOrderedSign1(signer, "application/example+cose", payload)

        // --8<-- [start:cose-raw-protected-header]
        /* (1)! */ val received = CoseSigned.deserialize(ByteArraySerializer(), foreignBytes)
        /* (2)! */ val authenticatedBytes: ByteArray = received.wireFormat.rawProtectedHeader
        /* (3)! */ val verifier = (received.protectedHeader.algorithm as CoseAlgorithm.Signature)
            .algorithm.verifierFor(publicKey)
        /* (4)! */ verifier.verify(received.prepareCoseSignatureInput(), received.signature)
        /* (5)! */ val forwarded: ByteArray = received.serialize(ByteArraySerializer())
        /* (6)! */ forwarded shouldBe foreignBytes
        // --8<-- [end:cose-raw-protected-header]
        // Re-encoding the parsed header gives different bytes than the ones that were authenticated ...
        val reEncoded = coseCompliantSerializer.encodeToByteArray(received.protectedHeader)
        reEncoded.contentEquals(authenticatedBytes) shouldBe false
        // ... yet the signature verifies over the received ones, and they survive a round trip.
        forwarded.contentEquals(foreignBytes) shouldBe true
        received.protectedHeader.type shouldBe "application/example+cose"
        // The same header written the Signum way verifies with a different signature input.
        val signumWay = CoseSigned.prepare(
            protectedHeader = received.protectedHeader,
            payload = payload,
            payloadSerializer = ByteArraySerializer(),
        )
        coseCompliantSerializer.encodeToByteArray(signumWay).contentEquals(received.prepareCoseSignatureInput()) shouldBe false
        shouldThrow<InvalidSignature> { verifier.verify(coseCompliantSerializer.encodeToByteArray(signumWay), received.signature) }
    }
}

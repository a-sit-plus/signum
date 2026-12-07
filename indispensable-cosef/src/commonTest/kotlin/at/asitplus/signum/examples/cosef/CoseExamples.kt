package at.asitplus.signum.examples.cosef

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.rsa
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.cosef.COSE
import at.asitplus.signum.indispensable.cosef.typed
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseCertificateHash
import at.asitplus.signum.indispensable.cosef.CoseIdentifier
import at.asitplus.signum.indispensable.cosef.CoseKey
import at.asitplus.signum.indispensable.cosef.CoseKeyOperation
import at.asitplus.signum.indispensable.cosef.CoseKeySet
import at.asitplus.signum.indispensable.cosef.CoseSign
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.CoseSign1Serializer
import at.asitplus.signum.indispensable.cosef.CoseHeaderWrapped
import at.asitplus.signum.indispensable.cosef.CoseSigner
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.cosef.io.structuredCose
import at.asitplus.signum.indispensable.cosef.io.unwrapEmbeddedOrNull
import at.asitplus.signum.indispensable.cosef.coseKey
import at.asitplus.signum.indispensable.cosef.toCoseAlgorithm
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.signum.supreme.installSupreme
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldStartWith
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray

/** General-documentation snippets of `indispensable-cosef.md`. */
val CoseExamples by testSuite {
    Signum.installSupreme()

    test("COSE_Key from a public key and back") {
        val publicKey = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }.publicKey

        // --8<-- [start:cose-key-from-key]
    /* (1)! */ val coseKey: CoseKey = publicKey.coseKey.copy(keyId = "signing-key-1".encodeToByteArray())
    /* (2)! */ val encoded: ByteArray = coseCompliantSerializer.encodeToByteArray(coseKey)
        // --8<-- [end:cose-key-from-key]
        coseKey.keyParams.shouldNotBeNull()
        publicKey.coseKey.keyId.shouldBeNull()

        // --8<-- [start:cose-key-to-key]
        val received: CoseKey = coseCompliantSerializer.decodeFromByteArray(encoded)
    /* (1)! */ val restored = received.toPublicKey()
        // --8<-- [end:cose-key-to-key]
        received shouldBe coseKey
        restored shouldBe publicKey

        // --8<-- [start:cose-key-retained]
    /* (1)! */ val forwarded: CoseKey = restored.coseKey
        // --8<-- [end:cose-key-retained]
        forwarded shouldBeSameInstanceAs received
        forwarded.keyId shouldBe "signing-key-1".encodeToByteArray()
    }

    test("COSE Key Thumbprint") {
        val publicKey = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }.publicKey

        // --8<-- [start:cose-key-thumbprint]
        val coseKey: CoseKey = publicKey.coseKey
    /* (1)! */ val thumbprint: ByteArray = coseKey.coseKeyThumbprint()
    /* (2)! */ val uri: String = coseKey.coseKeyThumbprintUri
    /* (3)! */ val published: CoseKey = coseKey.copy(keyId = thumbprint)
        // --8<-- [end:cose-key-thumbprint]
        thumbprint.size shouldBe 32
        uri shouldStartWith "urn:ietf:params:oauth:ckt:sha-256:"
        // the thumbprint covers the required parameters only: key ID and other metadata are irrelevant
        published.coseKeyThumbprint() shouldBe thumbprint
        coseKey.toMinimalCoseKey().coseKeyThumbprint() shouldBe thumbprint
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

    test("COSE_KeySet") {
        val previousKey = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }.publicKey
        val currentKey = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }.publicKey
        val wanted = "issuer-key-2".encodeToByteArray()

        // --8<-- [start:cose-key-set]
    /* (1)! */ val published = CoseKeySet(
            listOf(
                previousKey.coseKey.copy(keyId = "issuer-key-1".encodeToByteArray()),
                currentKey.coseKey.copy(keyId = "issuer-key-2".encodeToByteArray()),
            )
        )
        val encoded: ByteArray = coseCompliantSerializer.encodeToByteArray(published)

    /* (2)! */ val received: CoseKeySet = coseCompliantSerializer.decodeFromByteArray(encoded)
    /* (3)! */ val key: CoseKey? = received.keys.firstOrNull { it.type != null && it.keyId contentEquals wanted }
        // --8<-- [end:cose-key-set]
        received shouldBe published
        key.shouldNotBeNull().toPublicKey() shouldBe currentKey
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

    test("COSE_Sign1: sign and verify") {
        val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
        val publicKey = signer.publicKey
        val payload = "hello COSE".encodeToByteArray()

        // --8<-- [start:cose-sign1-create]
        val header = SigningHeader(algorithm = signer.signatureAlgorithm.toCoseAlgorithm())
    /* (1)! */ val signed: CoseSign1<SigningHeader, ByteArray> = CoseSigner(signer).sign1(
            header = header,
            payload = payload,
        )
    /* (2)! */ val bytes: ByteArray = signed.encodeToByteArray()
        // --8<-- [end:cose-sign1-create]
        signed.payload shouldBe payload
        signed.unprotectedLabels shouldBe emptySet()
        coseCompliantSerializer.encodeToByteArray(signed) shouldBe bytes

        // --8<-- [start:cose-sign1-verify]
    /* (1)! */ val received = CoseSign1<SigningHeader, ByteArray>(bytes)
        val algorithm = received.header.algorithm
    /* (2)! */ require(algorithm is CoseAlgorithm.Signature) { "Not a COSE signature algorithm" }
        val verifier = algorithm.algorithm.verifierFor(publicKey)
    /* (3)! */ verifier.verify(received.signatureInput(), received.signature)
        // --8<-- [end:cose-sign1-verify]
        received.payload shouldBe payload
        received shouldBe signed
        verifier.verify(received.signatureInput(), received.signature) shouldBe SignatureVerifier.Success

        // A different payload under the same signature is rejected.
        val forgedInput = COSE.sign1StructureInput(
            received.raw.plainProtectedHeader,
            payload = "hello CO5E".encodeToByteArray(),
        )
        shouldThrow<InvalidSignature> { verifier.verify(forgedInput, received.signature) }
    }

    test("COSE_Sign1: raw and typed views") {
        val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
        val payload = "hello COSE".encodeToByteArray()
        val bytes = coseCompliantSerializer.encodeToByteArray(
            CoseSigner(signer).sign1(
                header = SigningHeader(signer.signatureAlgorithm.toCoseAlgorithm(), type = "application/example+cose"),
                payload = payload,
            )
        )

        // --8<-- [start:cose-sign1-raw-typed]
    /* (1)! */ val raw = CoseSign1.Raw(bytes)
    /* (2)! */ val typed = raw.typed<SigningHeader, ByteArray>()
        // --8<-- [end:cose-sign1-raw-typed]
        raw.plainPayload shouldBe payload
        typed.header.type shouldBe "application/example+cose"
        typed.payload shouldBe payload
        typed.raw shouldBe raw
        (typed.header.algorithm as CoseAlgorithm.Signature).algorithm.verifierFor(signer.publicKey)
            .verify(raw.signatureInput(), typed.signature) shouldBe SignatureVerifier.Success
    }

    test("COSE_Sign1 embedded in your own class keeps its unprotected header byte-exact") {
        val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
        val signed = CoseSigner(signer).sign1(
            header = SigningHeader(signer.signatureAlgorithm.toCoseAlgorithm()),
            payload = "hello COSE".encodeToByteArray(),
        ).encodeToByteArray()
        // A foreign sender adds an unprotected parameter no model here declares: {-65537: 1(1700000000)}, a tagged
        // epoch date (RFC 8949, Section 3.4.2).
        val taggedParameter = byteArrayOf(0xA1.toByte(), 0x3A, 0x00, 0x01, 0x00, 0x00) +
            byteArrayOf(0xC1.toByte(), 0x1A, 0x65, 0x53, 0xF1.toByte(), 0x00)
        val message = signed.withUnprotectedHeader(taggedParameter)
        // {"sender": "alice", "message": <message>}, built by hand
        val received = byteArrayOf(0xA2.toByte()) +
            "sender".cborText() + "alice".cborText() + "message".cborText() + message

        // --8<-- [start:cose-structured-embedded]
        @Serializable
    /* (1)! */ data class Delivery(val sender: String, val message: CoseSign1.Raw)

        val delivery = coseCompliantSerializer.decodeFromByteArray<Delivery>(received)
    /* (2)! */ coseCompliantSerializer.encodeToByteArray(delivery) shouldBe received
        // --8<-- [end:cose-structured-embedded]
        delivery.sender shouldBe "alice"
        delivery.message.unprotectedHeader.encoded shouldBe taggedParameter
        delivery.message.unprotectedHeader.entries().single().second.tags shouldBe listOf(1uL)
        delivery.message.encodeToByteArray() shouldBe message
        val typed = delivery.message.typed<SigningHeader, ByteArray>()
        (typed.header.algorithm as CoseAlgorithm.Signature).algorithm.verifierFor(signer.publicKey)
            .verify(delivery.message.signatureInput(), typed.signature) shouldBe SignatureVerifier.Success
        // A plain Cbor cannot keep the message byte-exact, so it refuses it.
        shouldThrow<SerializationException> {
            structuredCose.cbor.encodeToByteArray(Delivery.serializer(), delivery)
        }.message shouldContain "coseCompliantSerializer"
        shouldThrow<SerializationException> {
            structuredCose.cbor.decodeFromByteArray(Delivery.serializer(), received)
        }.message shouldContain "coseCompliantSerializer"
    }

    test("COSE_Sign1: protected and unprotected header models") {
        val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
        val payload = "hello COSE".encodeToByteArray()

        // --8<-- [start:cose-sign1-buckets]
        val signed = CoseSigner(signer).sign1(
            header = AppHeader(
                algorithm = signer.signatureAlgorithm.toCoseAlgorithm(),
                walletVersion = 2,
                profile = "basic",
                keyId = "wallet-key-1".encodeToByteArray(),
            ),
            payload = payload,
        /* (1)! */ unprotectedLabels = setOf(CoseIdentifier.Numeric(4)),
        )
        val bytes = signed.encodeToByteArray()
    /* (2)! */ val received = CoseSign1<AppHeader, ByteArray>(bytes)
        // --8<-- [end:cose-sign1-buckets]
        received.header.walletVersion shouldBe 2
        received.header.profile shouldBe "basic"
        received.header.keyId.shouldNotBeNull().decodeToString() shouldBe "wallet-key-1"
        received.unprotectedLabels shouldBe setOf(CoseIdentifier.Numeric(4))
        received.payload shouldBe payload
        (received.header.algorithm as CoseAlgorithm.Signature).algorithm.verifierFor(signer.publicKey)
            .verify(received.signatureInput(), received.signature) shouldBe SignatureVerifier.Success
        // The key ID is unprotected, so it is not part of the signature input.
        received.raw.plainProtectedHeader.decodeToString().contains("wallet-key-1") shouldBe false
    }

    test("COSE_Sign1 with a payload of unknown structure") {
        val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
        val header = SigningHeader(algorithm = signer.signatureAlgorithm.toCoseAlgorithm())
        val sentClaims = mapOf("iss" to "https://issuer.example", "ver" to "1.0")
        val bytes = coseCompliantSerializer.encodeToByteArray(
            CoseSigner(signer).sign1(header = header, payload = sentClaims)
        )

        // --8<-- [start:cose-payload-cborraw]
    /* (1)! */ val received = CoseSign1.Raw(bytes)
            .typed(payloadSerializer = CborRaw.ByteStringSerializer, headerSerializer = SigningHeader.serializer())
    /* (2)! */ val payload: CborRaw = requireNotNull(received.payload) { "Detached payload" }
    /* (3)! */ val claims = payload.unwrapEmbeddedOrNull() ?: payload
    /* (4)! */ val issuer: String? = claims["iss"]?.text()
        // --8<-- [end:cose-payload-cborraw]
        issuer shouldBe "https://issuer.example"
        claims.entries().map { (key, value) -> key.text() to value.text() } shouldContainExactly sentClaims.toList()
        // Serialization writes the received payload bytes, so the signature still verifies after forwarding.
        received.encodeToByteArray() shouldBe bytes
        val serializer = CoseSign1Serializer(SigningHeader.serializer(), CborRaw.ByteStringSerializer)
        coseCompliantSerializer.encodeToByteArray(serializer, received) shouldBe bytes
        (header.algorithm as CoseAlgorithm.Signature).algorithm.verifierFor(signer.publicKey)
            .verify(received.signatureInput(), received.signature) shouldBe SignatureVerifier.Success
    }

    test("COSE_Sign: multiple signatures") {
        val ecSigner = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
        val rsaSigner = Signer.Ephemeral { rsa { bits = 2048 } }
        val trustedKeys = listOf(ecSigner.publicKey, rsaSigner.publicKey)
        val payload = "hello COSE".encodeToByteArray()

        // --8<-- [start:cose-sign-multi]
    /* (1)! */ val signed = CoseSigner(listOf(ecSigner, rsaSigner)).sign(
            header = CoseHeaderWrapped(TypeHeader(type = "application/example+cose")),
            payload = payload,
        /* (2)! */ signatures = listOf(
                CoseHeaderWrapped(SigningHeader(ecSigner.signatureAlgorithm.toCoseAlgorithm())),
                CoseHeaderWrapped(SigningHeader(rsaSigner.signatureAlgorithm.toCoseAlgorithm())),
            ),
        )
        val bytes = signed.encodeToByteArray()

    /* (3)! */ val received = CoseSign<TypeHeader, SigningHeader, ByteArray>(bytes)
        received.signerHeaders.forEachIndexed { index, signerHeader ->
            val algorithm = signerHeader.algorithm as CoseAlgorithm.Signature
        /* (4)! */ algorithm.algorithm.verifierFor(trustedKeys[index])
                .verify(received.signatureInput(index), received.signatures[index])
        }
        // --8<-- [end:cose-sign-multi]
        received.signatures.size shouldBe 2
        received.payload shouldBe payload
        received.header.type shouldBe "application/example+cose"
        // Each signature covers its own protected bucket: swapping keys does not verify.
        val ecAlgorithm = received.signerHeaders[0].algorithm as CoseAlgorithm.Signature
        shouldThrow<InvalidSignature> {
            ecAlgorithm.algorithm.verifierFor(ecSigner.publicKey).verify(received.signatureInput(1), received.signatures[0])
        }
        received.encodeToByteArray() shouldBe bytes
    }

    test("x5chain and x5t headers") {
        val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
        val certificate: ByteArray = selfSignedCertificateDer(signer)

        // --8<-- [start:cose-header-x5chain]
        val header = CertificateHeader(
            algorithm = signer.signatureAlgorithm.toCoseAlgorithm(),
        /* (1)! */ certificateChain = listOf(certificate),
        )
        // --8<-- [end:cose-header-x5chain]
        val roundTrip = coseCompliantSerializer.decodeFromByteArray<CertificateHeader>(
            coseCompliantSerializer.encodeToByteArray(header)
        )
        roundTrip.certificateChain.shouldNotBeNull().single() shouldBe certificate

        // --8<-- [start:cose-header-x5t]
        val thumbprint = CoseCertificateHash(
        /* (1)! */ algorithm = CoseAlgorithm.Hash.SHA256,
            hashValue = Digest.SHA256.digest(certificate),
        )
        val headerWithThumbprint = CertificateHeader(
            algorithm = signer.signatureAlgorithm.toCoseAlgorithm(),
            certificateHash = thumbprint,
        )
        // --8<-- [end:cose-header-x5t]
        val decoded = coseCompliantSerializer.decodeFromByteArray<CertificateHeader>(
            coseCompliantSerializer.encodeToByteArray(headerWithThumbprint)
        )
        decoded.certificateHash shouldBe thumbprint
        decoded.certificateHash.shouldNotBeNull().hashValue.size shouldBe 32
        decoded.certificateChain.shouldBeNull()
    }

    test("crit header") {
        val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
        val payload = "hello COSE".encodeToByteArray()

        // --8<-- [start:cose-header-crit]
    /* (1)! */ val understood = setOf<CoseIdentifier>(CoseIdentifier.Numeric(16))
        val header = CriticalHeader(
            algorithm = signer.signatureAlgorithm.toCoseAlgorithm(),
            type = "application/example+cose",
        /* (2)! */ crit = listOf(CoseIdentifier.Numeric(16)),
        )
        val signed = CoseSigner(signer).sign1(
            header = header,
            payload = payload,
        /* (3)! */ processCritical = { it in understood },
        )
        val received = CoseSign1<CriticalHeader, ByteArray>(signed.encodeToByteArray())
    /* (4)! */ val unsupported = received.header.crit.filter { it !in understood }
        require(unsupported.isEmpty()) { "Unsupported critical headers: $unsupported" }
        // --8<-- [end:cose-header-crit]
        received.header.crit shouldContainExactly listOf(CoseIdentifier.Numeric(16))
        unsupported shouldBe emptyList()

        // Signing fails unless every critical parameter is processed.
        shouldThrow<IllegalArgumentException> { CoseSigner(signer).sign1(header = header, payload = payload) }
        // An empty crit list is not allowed (RFC 9052, Section 3.1).
        shouldThrow<IllegalArgumentException> {
            coseCompliantSerializer.encodeToByteArray(header.copy(crit = emptyList()))
        }
    }

    test("Received protected header bytes are retained") {
        val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
        val publicKey = signer.publicKey
        val payload = "hello COSE".encodeToByteArray()
        // A sender that does not encode its protected header the way Signum does (entries in a different order).
        val foreignBytes = foreignOrderedSign1(signer, "application/example+cose", payload)

        // --8<-- [start:cose-raw-protected-header]
    /* (1)! */ val received = CoseSign1<SigningHeader, ByteArray>(foreignBytes)
    /* (2)! */ val authenticatedBytes: ByteArray = received.raw.plainProtectedHeader
    /* (3)! */ val verifier = (received.header.algorithm as CoseAlgorithm.Signature)
            .algorithm.verifierFor(publicKey)
    /* (4)! */ verifier.verify(received.signatureInput(), received.signature)
    /* (5)! */ val forwarded: ByteArray = received.encodeToByteArray()
    /* (6)! */ forwarded shouldBe foreignBytes
        // --8<-- [end:cose-raw-protected-header]
        // Re-encoding the parsed header gives different bytes than the ones that were authenticated ...
        val reEncoded = coseCompliantSerializer.encodeToByteArray(received.header)
        reEncoded.contentEquals(authenticatedBytes) shouldBe false
        // ... yet the signature verifies over the received ones, and they survive a round trip.
        forwarded.contentEquals(foreignBytes) shouldBe true
        received.header.type shouldBe "application/example+cose"
        // The same header written the Signum way yields a different signature input.
        val signumWay = COSE.sign1StructureInput(reEncoded, payload = payload)
        signumWay.contentEquals(received.signatureInput()) shouldBe false
        shouldThrow<InvalidSignature> { verifier.verify(signumWay, received.signature) }
    }
}

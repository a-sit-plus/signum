package at.asitplus.signum.examples.cosef

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.rsa
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.cosef.COSE
import at.asitplus.signum.indispensable.cosef.CoseContentType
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
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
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

private val hello = "hello COSE".encodeToByteArray()

private suspend fun p384Signer() = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }

/** The verifier for [algorithm]. The tests take it from the received header; the examples fix it in code. */
private suspend fun coseVerifier(algorithm: CoseAlgorithm?, publicKey: PublicKey) =
    (algorithm as CoseAlgorithm.Signature).algorithm.verifierFor(publicKey)

/** The signed message of the sign-and-verify example. */
private suspend fun signedHello(signer: Signer): CoseSign1<SigningHeader, ByteArray> =
    CoseSigner(signer).sign1(header = SigningHeader(algorithm = signer.signatureAlgorithm.toCoseAlgorithm()), payload = hello)

/** The encoded message of the raw-and-typed example. */
private suspend fun typedHelloBytes(signer: Signer): ByteArray = coseCompliantSerializer.encodeToByteArray(
    CoseSigner(signer).sign1(
        header = SigningHeader(signer.signatureAlgorithm.toCoseAlgorithm(), type = CoseContentType.MediaType("application/example+cose")),
        payload = hello,
    )
)

/** The application class of the embedding example, outside the snippet. */
@Serializable
private data class ReceivedDelivery(val sender: String, val message: CoseSign1.Raw)

/** The input of the embedding example: a message with a tagged unprotected parameter, embedded in a delivery. */
private class EmbeddedFixture(val signer: Signer, val taggedParameter: ByteArray, val message: ByteArray, val received: ByteArray) {
    val delivery: ReceivedDelivery get() = coseCompliantSerializer.decodeFromByteArray<ReceivedDelivery>(received)
}

private suspend fun embeddedFixture(): EmbeddedFixture {
    val signer = p384Signer()
    val signed = signedHello(signer).encodeToByteArray()
    // A foreign sender adds an unprotected parameter no model here declares: {-65537: 1(1700000000)}, a tagged
    // epoch date (RFC 8949, Section 3.4.2).
    val taggedParameter = byteArrayOf(0xA1.toByte(), 0x3A, 0x00, 0x01, 0x00, 0x00) +
        byteArrayOf(0xC1.toByte(), 0x1A, 0x65, 0x53, 0xF1.toByte(), 0x00)
    val message = signed.withUnprotectedHeader(taggedParameter)
    // {"sender": "alice", "message": <message>}, built by hand
    val received = byteArrayOf(0xA2.toByte()) +
        "sender".cborText() + "alice".cborText() + "message".cborText() + message
    return EmbeddedFixture(signer, taggedParameter, message, received)
}

/** The message of the header-buckets example, encoded and decoded again. */
private suspend fun bucketsMessage(signer: Signer): CoseSign1<AppHeader, ByteArray> = CoseSign1<AppHeader, ByteArray>(
    CoseSigner(signer).sign1(
        header = AppHeader(
            algorithm = signer.signatureAlgorithm.toCoseAlgorithm(),
            walletVersion = 2,
            profile = "basic",
            keyId = "wallet-key-1".encodeToByteArray(),
        ),
        payload = hello,
        unprotectedLabels = setOf(CoseIdentifier.Numeric(4)),
    ).encodeToByteArray()
)

private val sentClaims = mapOf("iss" to "https://issuer.example", "ver" to "1.0")

/** The encoded message of the unknown-payload example. */
private suspend fun claimsMessageBytes(signer: Signer): ByteArray = coseCompliantSerializer.encodeToByteArray(
    CoseSigner(signer).sign1(header = SigningHeader(algorithm = signer.signatureAlgorithm.toCoseAlgorithm()), payload = sentClaims)
)

private fun receivedClaimsMessage(bytes: ByteArray) = CoseSign1.Raw(bytes)
    .typed(payloadSerializer = CborRaw.ByteStringSerializer, headerSerializer = SigningHeader.serializer())

/** The two signers of the multi-signature example and their message, encoded. */
private class MultiSigned(val ecSigner: Signer, val bytes: ByteArray) {
    val received: CoseSign<TypeHeader, SigningHeader, ByteArray> get() = CoseSign<TypeHeader, SigningHeader, ByteArray>(bytes)
}

private suspend fun multiSigned(): MultiSigned {
    val ecSigner = p384Signer()
    val rsaSigner = Signer.Ephemeral { rsa { bits = 2048 } }
    val bytes = CoseSigner(listOf(ecSigner, rsaSigner)).sign(
        header = CoseHeaderWrapped(TypeHeader(type = CoseContentType.MediaType("application/example+cose"))),
        payload = hello,
        signatures = listOf(
            CoseHeaderWrapped(SigningHeader(ecSigner.signatureAlgorithm.toCoseAlgorithm())),
            CoseHeaderWrapped(SigningHeader(rsaSigner.signatureAlgorithm.toCoseAlgorithm())),
        ),
    ).encodeToByteArray()
    return MultiSigned(ecSigner, bytes)
}

/** The x5t header of the certificate-header example, encoded and decoded again. */
private suspend fun decodedThumbprintHeader(): CertificateHeader {
    val signer = p384Signer()
    val certificate = selfSignedCertificateDer(signer)
    val header = CertificateHeader(
        algorithm = signer.signatureAlgorithm.toCoseAlgorithm(),
        certificateHash = CoseCertificateHash(algorithm = CoseAlgorithm.Hash.SHA256, hashValue = Digest.SHA256.digest(certificate)),
    )
    return coseCompliantSerializer.decodeFromByteArray<CertificateHeader>(coseCompliantSerializer.encodeToByteArray(header))
}

private fun criticalHeader(signer: Signer) = CriticalHeader(
    algorithm = signer.signatureAlgorithm.toCoseAlgorithm(),
    type = CoseContentType.MediaType("application/example+cose"),
    crit = listOf(CoseIdentifier.Numeric(16)),
)

/** A message whose protected header is not ordered the Signum way, decoded, with its signer and its bytes. */
private class ForeignMessage(val signer: Signer, val foreignBytes: ByteArray) {
    val received: CoseSign1<SigningHeader, ByteArray> get() = CoseSign1<SigningHeader, ByteArray>(foreignBytes)
}

private suspend fun foreignMessage(): ForeignMessage {
    val signer = p384Signer()
    return ForeignMessage(signer, foreignOrderedSign1(signer, "application/example+cose", hello))
}

/** General-documentation snippets of `indispensable-cosef.md`. */
val CoseExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Signum.installSupreme()

    "A COSE_Key made from a public key" - {
        "is forwarded as the instance it was decoded to" {
            val publicKey = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }.publicKey

            // --8<-- [start:cose-key-from-key]
        /* (1)! */ val coseKey: CoseKey = publicKey.coseKey.copy(keyId = "signing-key-1".encodeToByteArray())
        /* (2)! */ val encoded: ByteArray = coseCompliantSerializer.encodeToByteArray(coseKey)
            // --8<-- [end:cose-key-from-key]

            // --8<-- [start:cose-key-to-key]
            val received: CoseKey = coseCompliantSerializer.decodeFromByteArray(encoded)
        /* (1)! */ val restored = received.toPublicKey()
            // --8<-- [end:cose-key-to-key]

            // --8<-- [start:cose-key-retained]
        /* (1)! */ val forwarded: CoseKey = restored.coseKey
            // --8<-- [end:cose-key-retained]
            forwarded shouldBeSameInstanceAs received
        }
        "has key parameters" {
            p384Signer().publicKey.coseKey.keyParams.shouldNotBeNull()
        }
        "has no key ID until one is set" {
            p384Signer().publicKey.coseKey.keyId.shouldBeNull()
        }
        "decodes to an equal key" {
            val coseKey = p384Signer().publicKey.coseKey.copy(keyId = "signing-key-1".encodeToByteArray())
            coseCompliantSerializer.decodeFromByteArray<CoseKey>(coseCompliantSerializer.encodeToByteArray(coseKey)) shouldBe coseKey
        }
        "converts back to the public key" {
            val publicKey = p384Signer().publicKey
            val coseKey = publicKey.coseKey.copy(keyId = "signing-key-1".encodeToByteArray())
            coseCompliantSerializer.decodeFromByteArray<CoseKey>(coseCompliantSerializer.encodeToByteArray(coseKey))
                .toPublicKey() shouldBe publicKey
        }
        "keeps its key ID when forwarded" {
            val coseKey = p384Signer().publicKey.coseKey.copy(keyId = "signing-key-1".encodeToByteArray())
            coseCompliantSerializer.decodeFromByteArray<CoseKey>(coseCompliantSerializer.encodeToByteArray(coseKey))
                .toPublicKey().coseKey.keyId shouldBe "signing-key-1".encodeToByteArray()
        }
    }

    "A COSE Key Thumbprint" - {
        "has a thumbprint URI and ignores the key ID" {
            val publicKey = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }.publicKey

            // --8<-- [start:cose-key-thumbprint]
            val coseKey: CoseKey = publicKey.coseKey
        /* (1)! */ val thumbprint: ByteArray = coseKey.coseKeyThumbprint()
        /* (2)! */ val uri: String = coseKey.coseKeyThumbprintUri
        /* (3)! */ val published: CoseKey = coseKey.copy(keyId = thumbprint)
            // --8<-- [end:cose-key-thumbprint]
            uri shouldStartWith "urn:ietf:params:oauth:ckt:sha-256:"
            // the thumbprint covers the required parameters only: key ID and other metadata are irrelevant
            published.coseKeyThumbprint() shouldBe thumbprint
        }
        "is a 32-byte SHA-256 hash" {
            p384Signer().publicKey.coseKey.coseKeyThumbprint().size shouldBe 32
        }
        "covers only the required parameters" {
            val coseKey = p384Signer().publicKey.coseKey
            coseKey.toMinimalCoseKey().coseKeyThumbprint() shouldBe coseKey.coseKeyThumbprint()
        }
    }

    "A COSE_Key for a symmetric key" - {
        "decodes to an equal key" {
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
            coseCompliantSerializer.decodeFromByteArray<CoseKey>(encoded) shouldBe macKey
        }
        "names the COSE algorithm of its HMAC" {
            CoseKey.forMacKey(
                algorithm = HMAC.SHA256,
                keyBytes = ByteArray(32) { it.toByte() },
                keyId = "mac-key-1".encodeToByteArray(),
                CoseKeyOperation.MAC_CREATE, CoseKeyOperation.MAC_VERIFY,
            ).algorithm shouldBe CoseAlgorithm.MAC.HS256
        }
    }

    "A COSE_KeySet" - {
        "yields the key with the wanted key ID" {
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
        /* (3)! */ val key: CoseKey? = received.keys.firstOrNull { it.keyId contentEquals wanted }
            // --8<-- [end:cose-key-set]
            key.shouldNotBeNull().toPublicKey() shouldBe currentKey
        }
        "decodes to an equal set" {
            val published = CoseKeySet(
                listOf(
                    p384Signer().publicKey.coseKey.copy(keyId = "issuer-key-1".encodeToByteArray()),
                    p384Signer().publicKey.coseKey.copy(keyId = "issuer-key-2".encodeToByteArray()),
                )
            )
            coseCompliantSerializer.decodeFromByteArray<CoseKeySet>(coseCompliantSerializer.encodeToByteArray(published)) shouldBe published
        }
    }

    "Signum algorithms map to COSE algorithms and back" {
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

    "A COSE_Sign1" - {
        "verifies after serialization" {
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

            // --8<-- [start:cose-sign1-verify]
        /* (1)! */ val received = CoseSign1<SigningHeader, ByteArray>(bytes)
        /* (2)! */ require(received.header.algorithm == CoseAlgorithm.Signature.ESP384) { "Unexpected algorithm" }
            val verifier = CoseAlgorithm.Signature.ESP384.algorithm.verifierFor(publicKey)
        /* (3)! */ verifier.verify(received.signatureInput(), received.signature)
            // --8<-- [end:cose-sign1-verify]
            verifier.verify(received.signatureInput(), received.signature) shouldBe SignatureVerifier.Success
        }
        "carries its payload" {
            signedHello(p384Signer()).payload shouldBe hello
        }
        "has no unprotected labels by default" {
            signedHello(p384Signer()).unprotectedLabels shouldBe emptySet()
        }
        "encodes the same through the serializer" {
            val signed = signedHello(p384Signer())
            coseCompliantSerializer.encodeToByteArray(signed) shouldBe signed.encodeToByteArray()
        }
        "decodes its payload" {
            CoseSign1<SigningHeader, ByteArray>(signedHello(p384Signer()).encodeToByteArray()).payload shouldBe hello
        }
        "decodes to the message that was signed" {
            val signed = signedHello(p384Signer())
            CoseSign1<SigningHeader, ByteArray>(signed.encodeToByteArray()) shouldBe signed
        }
        "rejects a different payload under the same signature" {
            val signer = p384Signer()
            val received = CoseSign1<SigningHeader, ByteArray>(signedHello(signer).encodeToByteArray())
            val forgedInput = COSE.sign1StructureInput(
                received.raw.plainProtectedHeader,
                payload = "hello CO5E".encodeToByteArray(),
            )
            shouldThrow<InvalidSignature> {
                coseVerifier(received.header.algorithm, signer.publicKey).verify(forgedInput, received.signature)
            }
        }
    }

    "A received COSE_Sign1" - {
        "keeps its raw message in its typed view" {
            val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
            val payload = "hello COSE".encodeToByteArray()
            val bytes = coseCompliantSerializer.encodeToByteArray(
                CoseSigner(signer).sign1(
                    header = SigningHeader(signer.signatureAlgorithm.toCoseAlgorithm(), type = CoseContentType.MediaType("application/example+cose")),
                    payload = payload,
                )
            )

            // --8<-- [start:cose-sign1-raw-typed]
        /* (1)! */ val raw = CoseSign1.Raw(bytes)
        /* (2)! */ val typed = raw.typed<SigningHeader, ByteArray>()
            // --8<-- [end:cose-sign1-raw-typed]
            typed.raw shouldBe raw
        }
        "exposes its payload in the raw view" {
            CoseSign1.Raw(typedHelloBytes(p384Signer())).plainPayload shouldBe hello
        }
        "decodes its header in the typed view" {
            CoseSign1.Raw(typedHelloBytes(p384Signer())).typed<SigningHeader, ByteArray>()
                .header.type shouldBe CoseContentType.MediaType("application/example+cose")
        }
        "decodes its payload in the typed view" {
            CoseSign1.Raw(typedHelloBytes(p384Signer())).typed<SigningHeader, ByteArray>().payload shouldBe hello
        }
        "verifies through its typed view" {
            val signer = p384Signer()
            val raw = CoseSign1.Raw(typedHelloBytes(signer))
            val typed = raw.typed<SigningHeader, ByteArray>()
            coseVerifier(typed.header.algorithm, signer.publicKey)
                .verify(raw.signatureInput(), typed.signature) shouldBe SignatureVerifier.Success
        }
    }

    "A COSE_Sign1 embedded in your own class" - {
        "keeps its unprotected header byte-exact" {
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
            delivery.message.unprotectedHeader.encoded shouldBe taggedParameter
        }
        "decodes the fields around it" {
            embeddedFixture().delivery.sender shouldBe "alice"
        }
        "keeps the tag of an unknown unprotected parameter" {
            embeddedFixture().delivery.message.unprotectedHeader.entries().single().second.tags shouldBe listOf(1uL)
        }
        "encodes on its own to the bytes it came from" {
            val fixture = embeddedFixture()
            fixture.delivery.message.encodeToByteArray() shouldBe fixture.message
        }
        "still verifies" {
            val fixture = embeddedFixture()
            val message = fixture.delivery.message
            val typed = message.typed<SigningHeader, ByteArray>()
            coseVerifier(typed.header.algorithm, fixture.signer.publicKey)
                .verify(message.signatureInput(), typed.signature) shouldBe SignatureVerifier.Success
        }
        "is refused by a plain Cbor, which cannot keep it byte-exact" - {
            "when encoding" {
                val delivery = embeddedFixture().delivery
                shouldThrow<SerializationException> {
                    structuredCose.cbor.encodeToByteArray(ReceivedDelivery.serializer(), delivery)
                }.message shouldContain "coseCompliantSerializer"
            }
            "when decoding" {
                val received = embeddedFixture().received
                shouldThrow<SerializationException> {
                    structuredCose.cbor.decodeFromByteArray(ReceivedDelivery.serializer(), received)
                }.message shouldContain "coseCompliantSerializer"
            }
        }
    }

    "A COSE_Sign1 with protected and unprotected header models" - {
        "keeps the labels it was told to leave unprotected" {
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
            received.unprotectedLabels shouldBe setOf(CoseIdentifier.Numeric(4))
        }
        "decodes its protected walletVersion" {
            bucketsMessage(p384Signer()).header.walletVersion shouldBe 2
        }
        "decodes its protected profile" {
            bucketsMessage(p384Signer()).header.profile shouldBe "basic"
        }
        "decodes the unprotected key ID" {
            bucketsMessage(p384Signer()).header.keyId.shouldNotBeNull().decodeToString() shouldBe "wallet-key-1"
        }
        "decodes its payload" {
            bucketsMessage(p384Signer()).payload shouldBe hello
        }
        "verifies" {
            val signer = p384Signer()
            val received = bucketsMessage(signer)
            coseVerifier(received.header.algorithm, signer.publicKey)
                .verify(received.signatureInput(), received.signature) shouldBe SignatureVerifier.Success
        }
        "leaves the unprotected key ID out of the signature input" {
            bucketsMessage(p384Signer()).raw.plainProtectedHeader.decodeToString().contains("wallet-key-1") shouldBe false
        }
    }

    "A COSE_Sign1 with a payload of unknown structure" - {
        "yields its claims as CBOR" {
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
        }
        "encodes the received payload bytes" - {
            "on its own" {
                val bytes = claimsMessageBytes(p384Signer())
                receivedClaimsMessage(bytes).encodeToByteArray() shouldBe bytes
            }
            "through its serializer" {
                val bytes = claimsMessageBytes(p384Signer())
                val serializer = CoseSign1Serializer(SigningHeader.serializer(), CborRaw.ByteStringSerializer)
                coseCompliantSerializer.encodeToByteArray(serializer, receivedClaimsMessage(bytes)) shouldBe bytes
            }
        }
        "verifies" {
            val signer = p384Signer()
            val received = receivedClaimsMessage(claimsMessageBytes(signer))
            coseVerifier(received.header.algorithm, signer.publicKey)
                .verify(received.signatureInput(), received.signature) shouldBe SignatureVerifier.Success
        }
    }

    "A COSE_Sign with multiple signatures" - {
        "verifies each signature with its key" {
            val ecSigner = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
            val rsaSigner = Signer.Ephemeral { rsa { bits = 2048 } }
            // The algorithm and key the verifier expects for each signature, known before any message arrives.
            val trusted = listOf(
                ecSigner.signatureAlgorithm.toCoseAlgorithm() to ecSigner.publicKey,
                rsaSigner.signatureAlgorithm.toCoseAlgorithm() to rsaSigner.publicKey,
            )
            val payload = "hello COSE".encodeToByteArray()

            // --8<-- [start:cose-sign-multi]
        /* (1)! */ val signed = CoseSigner(listOf(ecSigner, rsaSigner)).sign(
                header = CoseHeaderWrapped(TypeHeader(type = CoseContentType.MediaType("application/example+cose"))),
                payload = payload,
            /* (2)! */ signatures = listOf(
                    CoseHeaderWrapped(SigningHeader(ecSigner.signatureAlgorithm.toCoseAlgorithm())),
                    CoseHeaderWrapped(SigningHeader(rsaSigner.signatureAlgorithm.toCoseAlgorithm())),
                ),
            )
            val bytes = signed.encodeToByteArray()

        /* (3)! */ val received = CoseSign<TypeHeader, SigningHeader, ByteArray>(bytes)
            received.signerHeaders.forEachIndexed { index, signerHeader ->
            /* (4)! */ val (algorithm, publicKey) = trusted[index]
                require(signerHeader.algorithm == algorithm) { "Unexpected algorithm" }
            /* (5)! */ algorithm.algorithm.verifierFor(publicKey)
                    .verify(received.signatureInput(index), received.signatures[index])
            }
            // --8<-- [end:cose-sign-multi]
            received.signatures.size shouldBe 2
        }
        "decodes its payload" {
            multiSigned().received.payload shouldBe hello
        }
        "decodes its header" {
            multiSigned().received.header.type shouldBe CoseContentType.MediaType("application/example+cose")
        }
        "covers its own protected bucket with each signature" {
            val fixture = multiSigned()
            val received = fixture.received
            // Swapping the signature inputs does not verify.
            shouldThrow<InvalidSignature> {
                coseVerifier(received.signerHeaders[0].algorithm, fixture.ecSigner.publicKey)
                    .verify(received.signatureInput(1), received.signatures[0])
            }
        }
        "re-encodes to the received bytes" {
            val fixture = multiSigned()
            fixture.received.encodeToByteArray() shouldBe fixture.bytes
        }
    }

    "An x5chain header keeps its certificate through encoding" {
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
    }

    "An x5t header" - {
        "keeps its thumbprint through encoding" {
            val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
            val certificate: ByteArray = selfSignedCertificateDer(signer)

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
        }
        "holds a SHA-256 hash" {
            decodedThumbprintHeader().certificateHash.shouldNotBeNull().hashValue.size shouldBe 32
        }
        "carries no certificate chain" {
            decodedThumbprintHeader().certificateChain.shouldBeNull()
        }
    }

    "A crit header" - {
        "lists the critical parameters it was signed with" {
            val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
            val payload = "hello COSE".encodeToByteArray()

            // --8<-- [start:cose-header-crit]
        /* (1)! */ val understood = setOf<CoseIdentifier>(CoseIdentifier.Numeric(16))
            val header = CriticalHeader(
                algorithm = signer.signatureAlgorithm.toCoseAlgorithm(),
                type = CoseContentType.MediaType("application/example+cose"),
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
        }
        "fails signing unless every critical parameter is processed" {
            val signer = p384Signer()
            shouldThrow<IllegalArgumentException> { CoseSigner(signer).sign1(header = criticalHeader(signer), payload = hello) }
        }
        "must not be empty (RFC 9052, Section 3.1)" {
            shouldThrow<IllegalArgumentException> {
                coseCompliantSerializer.encodeToByteArray(criticalHeader(p384Signer()).copy(crit = emptyList()))
            }
        }
    }

    "Received protected header bytes" - {
        "are authenticated and forwarded as received, not as re-encoded" {
            val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
            val publicKey = signer.publicKey
            // A sender that does not encode its protected header the way Signum does (entries in a different order).
            val foreignBytes = foreignOrderedSign1(signer, "application/example+cose", "hello COSE".encodeToByteArray())

            // --8<-- [start:cose-raw-protected-header]
        /* (1)! */ val received = CoseSign1<SigningHeader, ByteArray>(foreignBytes)
        /* (2)! */ val authenticatedBytes: ByteArray = received.raw.plainProtectedHeader
            require(received.header.algorithm == CoseAlgorithm.Signature.ESP384) { "Unexpected algorithm" }
        /* (3)! */ val verifier = CoseAlgorithm.Signature.ESP384.algorithm.verifierFor(publicKey)
        /* (4)! */ verifier.verify(received.signatureInput(), received.signature)
        /* (5)! */ val forwarded: ByteArray = received.encodeToByteArray()
        /* (6)! */ forwarded shouldBe foreignBytes
            // --8<-- [end:cose-raw-protected-header]
            // Re-encoding the parsed header gives different bytes than the ones that were authenticated ...
            val reEncoded = coseCompliantSerializer.encodeToByteArray(received.header)
            reEncoded.contentEquals(authenticatedBytes) shouldBe false
            // ... yet the signature verifies over the received ones, and they survive a round trip.
            forwarded.contentEquals(foreignBytes) shouldBe true
        }
        "decode to the header that was sent" {
            foreignMessage().received.header.type shouldBe CoseContentType.MediaType("application/example+cose")
        }
        "differ from the signature input the Signum encoding would give" {
            val received = foreignMessage().received
            val signumWay = COSE.sign1StructureInput(coseCompliantSerializer.encodeToByteArray(received.header), payload = hello)
            signumWay.contentEquals(received.signatureInput()) shouldBe false
        }
        "do not verify when written the Signum way" {
            val fixture = foreignMessage()
            val received = fixture.received
            val signumWay = COSE.sign1StructureInput(coseCompliantSerializer.encodeToByteArray(received.header), payload = hello)
            shouldThrow<InvalidSignature> {
                coseVerifier(received.header.algorithm, fixture.signer.publicKey).verify(signumWay, received.signature)
            }
        }
    }
}

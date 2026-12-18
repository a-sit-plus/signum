package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.rsa
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.Signum
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.serialization.KSerializer
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject

private suspend fun newEcSigner(): Signer.WithExportableKey = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }

private suspend fun newRsaSigner(): Signer.WithExportableKey = Signer.Ephemeral {
    rsa {
        bits = 2048
        digest = Digest.SHA256
        padding = RsaAlgorithm.Padding.PSS
    }
}

private class CountingSigner(private val delegate: Signer) : Signer by delegate {
    var calls = 0
        private set

    override suspend fun sign(data: SignatureInput): SignatureResult<*> {
        calls++
        return delegate.sign(data)
    }
}

val JwsSignerTest by matrixSuite {
    Signum.installSupreme()

    "compact signing happy path" {
        val signer = newEcSigner()
        val header = SigningHeader(JwsAlgorithm.Signature.ES256, "key", "custom")
        val jwsSigner = JwsSigner(listOf(signer))
        val typed = jwsSigner.signCompact(header, SigningPayload("alice"))

        val wireJson = typed.toString()
        val roundtrip = JwsCompact<SigningHeader, SigningPayload>(wireJson)
        roundtrip shouldBe typed

        val verifier = signer.signatureAlgorithm.verifierFor(signer.publicKey)
        verifier.verify(roundtrip.signatureInput, roundtrip.signature) shouldBe SignatureVerifier.Success
    }

    "compact signing happy path" {
        val signer = newEcSigner()
        val header = SigningHeader(JwsAlgorithm.Signature.ES256, "key", "custom")
        val jwsSigner = JwsSigner(listOf(signer))
        val typed = jwsSigner.signCompact(header, SigningPayload("alice"))
        typed.shouldBeInstanceOf<JwsCompact<SigningHeader, SigningPayload>>()

        val wireJson = typed.toString()
        val roundtrip = JwsCompact<SigningHeader, SigningPayload>(wireJson)
        roundtrip shouldBe typed

        val verifier = signer.signatureAlgorithm.verifierFor(signer.publicKey)
        verifier.verify(typed.raw.signatureInput, typed.signature) shouldBe SignatureVerifier.Success
        verifier.verify(roundtrip.raw.signatureInput, roundtrip.signature) shouldBe SignatureVerifier.Success
    }

    "flattened signing omits empty header fragments" {
        val signer = newEcSigner()
        val header = SigningHeader(JwsAlgorithm.Signature.ES256, "key", "custom")
        val jwsSigner = JwsSigner(listOf(signer))
        for (placement in listOf(emptySet(), setOf("alg", "kid", "extension"))) {
            val typed = jwsSigner.signFlattened(header, SigningPayload("alice"), placement)
            typed.raw.unprotectedHeader?.keys.orEmpty() shouldBe placement

            val wireJson =
                joseCompliantSerializer.encodeToJsonElement(JwsFlattened.Raw.serializer(), typed.raw).jsonObject
            (JwsRaw.SerialNames.HEADER in wireJson) shouldBe placement.isNotEmpty()
            (JwsRaw.SerialNames.PROTECTED in wireJson) shouldBe placement.isEmpty()
            signer.makeVerifier().verify(typed.signatureInput, typed.signature) shouldBe SignatureVerifier.Success
        }
    }

    "general signing serializes one shared payload and preserves signature order" {
        val signers = listOf(newEcSigner(), newRsaSigner())
        // Registration order differs from signature order so positional signer selection fails.
        val jwsSigner = JwsSigner(
            listOf(
                signers[1], signers[0]
            )
        )
        val parameters = signers.mapIndexed { index, signer ->
            JwsHeaderWrapped(
                SigningHeader(signer.signatureAlgorithm.toJwsAlgorithm(), "key-$index"),
                if (index == 0) setOf("kid") else emptySet(),
            )
        }
        var encodings = 0
        val serializer = object : KSerializer<SigningPayload> by SigningPayload.serializer() {
            override fun serialize(encoder: Encoder, value: SigningPayload) {
                encodings++
                SigningPayload.serializer().serialize(encoder, value)
            }
        }
        val typed = jwsSigner.signGeneral(SigningPayload("alice"), parameters, serializer)
        encodings shouldBe 1
        typed.raw.signatureElements.size shouldBe 2
        typed.raw.plainPayload shouldBe """{"sub":"alice"}""".encodeToByteArray()
        typed.raw.signatureElements.forEachIndexed { index, element ->
            JwsHeaderWrapped.fromParts<SigningHeader>(
                element.plainProtectedHeader, element.unprotectedHeader,
            ).header.keyId shouldBe "key-$index"
            signers[index].makeVerifier().verify(typed.signatureInputs[index], typed.signatures[index]) shouldBe
                    SignatureVerifier.Success
        }
    }

    "signing preserves typed values while signing their custom serialized representation" {
        val signer = newEcSigner()
        val jwsSigner = JwsSigner(listOf(signer))
        var payloadEncodings = 0
        val payloadSerializer = object : KSerializer<SigningPayload> by SigningPayload.serializer() {
            override fun serialize(encoder: Encoder, value: SigningPayload) {
                payloadEncodings++
                SigningPayload.serializer().serialize(encoder, value.copy(sub = value.sub?.uppercase()))
            }

            override fun deserialize(decoder: Decoder): SigningPayload =
                error("Signing must not deserialize the payload")
        }
        var headerEncodings = 0
        val headerSerializer = object : KSerializer<SigningHeader> by SigningHeader.serializer() {
            override fun serialize(encoder: Encoder, value: SigningHeader) {
                headerEncodings++
                SigningHeader.serializer().serialize(encoder, value.copy(extension = value.extension?.uppercase()))
            }

            override fun deserialize(decoder: Decoder): SigningHeader = error("Signing must not deserialize the header")
        }
        val header = SigningHeader(JwsAlgorithm.Signature.ES256, "key", "custom")
        val payload = SigningPayload("alice")
        val compact = jwsSigner.signCompact(header, payload, payloadSerializer, headerSerializer)
        val flattened = jwsSigner.signFlattened(header, payload, payloadSerializer, headerSerializer, setOf("kid"))
        val general = jwsSigner.signGeneral(
            payload, listOf(JwsHeaderWrapped(header, headerSerializer, emptySet())), payloadSerializer,
        )
        payloadEncodings shouldBe 3
        headerEncodings shouldBe 3
        val views = listOf(compact.toFlattened(), flattened) + general.toFlattened()
        views.forEach { typed ->
            typed.payload shouldBe payload
            typed.header shouldBe header
            typed.raw.getPayload(SigningPayload.serializer()).sub shouldBe "ALICE"
            JwsHeaderWrapped.fromParts<SigningHeader>(
                typed.raw.plainProtectedHeader, typed.raw.unprotectedHeader,
            ).header.extension shouldBe "CUSTOM"
            signer.makeVerifier().verify(typed.signatureInput, typed.signature) shouldBe SignatureVerifier.Success
        }
    }

    "matching key metadata is preserved on the wire and omitted metadata is not filled in" {
        val signer = newEcSigner()
        signer.publicKey.jwkId = "actual-key"
        val algorithm = JwsAlgorithm.Signature.ES256
        val jwsSigner = JwsSigner(listOf(signer))
        val embeddedKey = signer.publicKey.toJsonWebKey().copy(
            algorithm = algorithm,
            publicKeyUse = "sig",
            keyOperations = setOf("verify"),
        )
        val matching = jwsSigner.signCompact(
            SigningHeader(algorithm, "actual-key", jsonWebKey = embeddedKey), SigningPayload("alice"),
        ).raw.plainProtectedHeader.toProtectedHeaderJsonObject()
        matching.keys shouldBe setOf("alg", "kid", "jwk")
        matching["kid"] shouldBe JsonPrimitive("actual-key")
        matching["jwk"] shouldBe joseCompliantSerializer.encodeToJsonElement(JsonWebKey.serializer(), embeddedKey)

        val omitted = jwsSigner.signCompact(SigningHeader(algorithm), SigningPayload("alice"))
        omitted.raw.plainProtectedHeader.toProtectedHeaderJsonObject().keys shouldBe setOf("alg")
    }

    "general signing rejects invalid later headers before invoking any signer" {
        val signer = CountingSigner(newEcSigner())
        signer.publicKey.jwkId = "actual-key"
        val jwsSigner = JwsSigner(listOf(signer))
        val matching =
            SigningHeader(JwsAlgorithm.Signature.ES256, "actual-key", jsonWebKey = signer.publicKey.toJsonWebKey())
        val otherKey = newEcSigner().publicKey.toJsonWebKey(keyId = "actual-key")
        for (header in listOf(
            matching.copy(keyId = "old-key"),
            matching.copy(jsonWebKey = otherKey),
            matching.copy(jsonWebKey = JsonWebKey()),
            matching.copy(algorithm = JwsAlgorithm.Signature.PS256),
        )) {
            shouldThrow<IllegalArgumentException> {
                jwsSigner.signGeneral(
                    SigningPayload("alice"), listOf(
                        JwsHeaderWrapped(matching),
                        JwsHeaderWrapped(header, setOf("alg", "kid", "jwk")),
                    )
                )
            }
            signer.calls shouldBe 0
        }
    }

    "empty signer registration is rejected" {
        shouldThrow<IllegalArgumentException> { JwsSigner(emptyList()) }
            .message.shouldContain("At least one signer is required")
    }

    "signing rejects a mismatched curve before invoking the signer" {
        val delegate = newEcSigner()
        val otherKey = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }.publicKey
        val signer = CountingSigner(object : Signer by delegate {
            override val publicKey = otherKey
        })
        val jwsSigner = JwsSigner(listOf(signer))

        shouldThrow<IllegalArgumentException> {
            jwsSigner.signCompact(SigningHeader(JwsAlgorithm.Signature.ES256), SigningPayload("alice"))
        }.message.shouldContain("Expected one signer")
        signer.calls shouldBe 0
    }

    "registered signers survive later changes to the supplied list" {
        val original = newEcSigner()
        val signers = mutableListOf(original)
        val jwsSigner = JwsSigner(signers)
        signers.clear()
        val typed = jwsSigner.signCompact(SigningHeader(JwsAlgorithm.Signature.ES256), SigningPayload("alice"))
        original.makeVerifier().verify(typed.signatureInput, typed.signature) shouldBe SignatureVerifier.Success
    }

    "signer cancellation propagates unchanged" {
        val delegate = newEcSigner()
        val problem = UserInitiatedCancellation("cancelled", null)
        val signer = object : Signer by delegate {
            override suspend fun sign(data: SignatureInput): SignatureResult<*> = SignatureResult.Failure(problem)
        }
        val jwsSigner = JwsSigner(listOf(signer))
        shouldThrow<UserInitiatedCancellation> {
            jwsSigner.signCompact(SigningHeader(JwsAlgorithm.Signature.ES256), SigningPayload("alice"))
        } shouldBe problem
    }

    "critical parameters require explicit processing in all signing forms" {
        val signer = CountingSigner(newEcSigner())
        val signing = JwsSigner(listOf(signer))
        val header = SigningHeader(JwsAlgorithm.Signature.ES256, extension = "value", crit = listOf("extension"))
        val payload = SigningPayload("alice")
        val wrapped = JwsHeaderWrapped(header)
        shouldThrow<IllegalArgumentException> { signing.signCompact(header, payload) }
        shouldThrow<IllegalArgumentException> { signing.signFlattened(header, payload) }
        shouldThrow<IllegalArgumentException> { signing.signGeneral(payload, listOf(wrapped)) }
        shouldThrow<IllegalArgumentException> {
            signing.signGeneral(payload, listOf(JwsHeaderWrapped(header.copy(crit = null)), wrapped))
        }
        signer.calls shouldBe 0
        val compact = signing.signCompact(header, payload, processCritical = { it == "extension" })
        val flattened = signing.signFlattened(header, payload, processCritical = { it == "extension" })
        val general = signing.signGeneral(payload, listOf(wrapped), processCritical = { it == "extension" })
        signer.calls shouldBe 3
        for (view in listOf(compact.toFlattened(), flattened) + general.toFlattened()) {
            signer.makeVerifier().verify(view.signatureInput, view.signature) shouldBe SignatureVerifier.Success
        }
    }

    "header serializers cannot change authentication parameters before signing" {
        val signer = CountingSigner(newEcSigner())
        val signing = JwsSigner(listOf(signer))
        val header = SigningHeader(JwsAlgorithm.Signature.ES256, "key", extension = "value", jsonWebKey = signer.publicKey.toJsonWebKey())
        val changes: List<(SigningHeader) -> SigningHeader> = listOf(
            { it.copy(algorithm = JwsAlgorithm.Signature.PS256) },
            { it.copy(keyId = "changed") },
            { it.copy(jsonWebKey = null) },
            { it.copy(crit = listOf("extension")) },
        )
        for (change in changes) {
            val serializer = object : KSerializer<SigningHeader> by SigningHeader.serializer() {
                override fun serialize(encoder: Encoder, value: SigningHeader) = SigningHeader.serializer().serialize(encoder, change(value))
                override fun deserialize(decoder: Decoder): SigningHeader = error("Signing must not deserialize the header")
            }
            shouldThrow<IllegalArgumentException> {
                signing.signCompact(header, SigningPayload("alice"), SigningPayload.serializer(), serializer)
            }
            shouldThrow<IllegalArgumentException> {
                signing.signGeneral(SigningPayload("alice"), listOf(JwsHeaderWrapped(header, serializer)))
            }
        }
        signer.calls shouldBe 0
    }
}

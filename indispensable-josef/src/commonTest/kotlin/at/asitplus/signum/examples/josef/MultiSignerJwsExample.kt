package at.asitplus.signum.examples.josef

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.josef.*
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupreme
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import kotlinx.serialization.json.*

val MultiSignerJwsExample by testSuite {
    Signum.installSupreme()

    test("two signers over one payload") {
        val es384Signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
        val es512Signer = Signer.Ephemeral {
            ec {
                curve = ECCurve.SECP_521_R_1
                digest = Digest.SHA512
            }
        }

        // --8<-- [start:josef-multisig-sign]
    /* (1)! */ val jwsSigner = JwsSigner(listOf(es384Signer, es512Signer))
        val general: JwsGeneral<AppHeader, AppClaims> = jwsSigner.signGeneral(
            AppClaims(subject = "alice"),
            listOf(
            /* (2)! */ JwsHeaderWrapped(
                    AppHeader(JwsAlgorithm.Signature.ES384, keyId = "es384-key", tenant = "acme"),
                /* (3)! */ setOf("tenant"),
                ),
                JwsHeaderWrapped(
                    AppHeader(JwsAlgorithm.Signature.ES512, keyId = "es512-key", tenant = "acme"),
                    setOf("tenant"),
                ),
            ),
        )
    /* (4)! */ val json: String = joseCompliantSerializer.encodeToString(general.raw)
        // --8<-- [end:josef-multisig-sign]
        general.signatures.size shouldBe 2
        general.unprotectedHeaderMembers shouldBe listOf(setOf("tenant"), setOf("tenant"))

        val verifiers = mapOf(
            "es384-key" to JwsAlgorithm.Signature.ES384.verifierFor(es384Signer.publicKey),
            "es512-key" to JwsAlgorithm.Signature.ES512.verifierFor(es512Signer.publicKey),
        )

        // --8<-- [start:josef-multisig-verify]
    /* (1)! */ val received = joseCompliantSerializer
            .decodeFromString<JwsGeneral.Raw>(json)
            .typed<AppHeader, AppClaims>()
        received.headers.forEachIndexed { index, header ->
        /* (2)! */ val verifier = requireNotNull(verifiers[header.keyId]) { "Unknown key: ${header.keyId}" }
        /* (3)! */ verifier.verify(received.signatureInputs[index], received.signatures[index])
        }
        // --8<-- [end:josef-multisig-verify]
        received.payload shouldBe AppClaims(subject = "alice")
        received.headers.map { it.keyId } shouldBe listOf("es384-key", "es512-key")
        received.headers.map { it.tenant } shouldBe listOf("acme", "acme")

        suspend fun verifyAll(wire: String): List<SignatureVerifier.Success> =
            joseCompliantSerializer.decodeFromString<JwsGeneral.Raw>(wire)
                .typed<AppHeader, AppClaims>().let { jws ->
                    jws.headers.mapIndexed { index, header ->
                        verifiers.getValue(header.keyId!!).verify(jws.signatureInputs[index], jws.signatures[index])
                    }
                }

        val wire = Json.parseToJsonElement(json).jsonObject
        fun withSignature(index: Int, change: (JsonObject) -> JsonObject): String {
            val signatures = wire.getValue("signatures").jsonArray.mapIndexed { i, element ->
                if (i == index) change(element.jsonObject) else element
            }
            return JsonObject(wire + ("signatures" to JsonArray(signatures))).toString()
        }

        // Changing an unprotected header member keeps the signature valid.
        val unprotectedEdited = withSignature(0) { JsonObject(it + ("header" to buildJsonObject { put("tenant", "evil") })) }
        joseCompliantSerializer.decodeFromString<JwsGeneral.Raw>(unprotectedEdited)
            .typed<AppHeader, AppClaims>().headers[0].tenant shouldBe "evil"
        verifyAll(unprotectedEdited).size shouldBe 2

        // Changing the protected header breaks exactly that signature.
        val protectedEdited = withSignature(0) {
            JsonObject(it + ("protected" to JsonPrimitive(
                """{"alg":"ES384","kid":"es384-key","typ":"JWT"}""".encodeToByteArray().toBase64Url()
            )))
        }
        shouldThrow<InvalidSignature> { verifyAll(protectedEdited) }

        // Changing the payload breaks every signature.
        val payloadEdited = JsonObject(
            wire + ("payload" to JsonPrimitive("""{"sub":"mallory"}""".encodeToByteArray().toBase64Url()))
        ).toString()
        val tampered = joseCompliantSerializer.decodeFromString<JwsGeneral.Raw>(payloadEdited)
            .typed<AppHeader, AppClaims>()
        tampered.payload.subject shouldBe "mallory"
        tampered.headers.indices.forEach { index ->
            val verifier = verifiers.getValue(tampered.headers[index].keyId!!)
            shouldThrow<InvalidSignature> {
                verifier.verify(tampered.signatureInputs[index], tampered.signatures[index])
            }
        }
    }

    test("flattened signatures combined into a general JWS") {
        val es384Signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
        val es512Signer = Signer.Ephemeral {
            ec {
                curve = ECCurve.SECP_521_R_1
                digest = Digest.SHA512
            }
        }
        val claims = AppClaims(subject = "alice")

        // --8<-- [start:josef-multisig-flattened]
    /* (1)! */ val first = JwsSigner(listOf(es384Signer))
            .signFlattened(AppHeader(JwsAlgorithm.Signature.ES384, keyId = "es384-key"), claims)
        val second = JwsSigner(listOf(es512Signer))
            .signFlattened(AppHeader(JwsAlgorithm.Signature.ES512, keyId = "es512-key"), claims)

    /* (2)! */ val firstOnly: String = joseCompliantSerializer.encodeToString(first.raw)
    /* (3)! */ val both: JwsGeneral.Raw = listOf(first.raw, second.raw).toGeneral()
    /* (4)! */ val appended: JwsGeneral.Raw = listOf(first.raw).toGeneral().appendSignature(second.raw)
    /* (5)! */ appended shouldBe both
        // --8<-- [end:josef-multisig-flattened]
        firstOnly.contains("\"signature\"") shouldBe true
        firstOnly.contains("\"signatures\"") shouldBe false
        both shouldBe appended
        both.signatureElements.size shouldBe 2

        val typed = both.typed<AppHeader, AppClaims>()
        JwsAlgorithm.Signature.ES384.verifierFor(es384Signer.publicKey)
            .verify(typed.signatureInputs[0], typed.signatures[0]) shouldBe SignatureVerifier.Success
        JwsAlgorithm.Signature.ES512.verifierFor(es512Signer.publicKey)
            .verify(typed.signatureInputs[1], typed.signatures[1]) shouldBe SignatureVerifier.Success
    }
}

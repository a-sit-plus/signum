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
        val es256Signer = Signer.Ephemeral { ec {} }
        val es384Signer = Signer.Ephemeral {
            ec {
                curve = ECCurve.SECP_384_R_1
                digest = Digest.SHA384
            }
        }

        // --8<-- [start:josef-multisig-sign]
        val jwsSigner = JwsSigner(listOf(es256Signer, es384Signer)) /* (1)! */
        val general: JwsGeneral<AppHeader, AppClaims> = jwsSigner.signGeneral(
            AppClaims(subject = "alice"),
            listOf(
                JwsHeaderWrapped(
                    AppHeader(JwsAlgorithm.Signature.ES256, keyId = "es256-key", tenant = "acme"),
                    setOf("tenant"), /* (2)! */
                ),
                JwsHeaderWrapped(
                    AppHeader(JwsAlgorithm.Signature.ES384, keyId = "es384-key", tenant = "acme"),
                    setOf("tenant"),
                ),
            ),
        )
        val json: String = joseCompliantSerializer.encodeToString(general.raw) /* (3)! */
        // --8<-- [end:josef-multisig-sign]
        general.signatures.size shouldBe 2
        general.unprotectedHeaderMembers shouldBe listOf(setOf("tenant"), setOf("tenant"))

        val verifiers = mapOf(
            "es256-key" to JwsAlgorithm.Signature.ES256.verifierFor(es256Signer.publicKey),
            "es384-key" to JwsAlgorithm.Signature.ES384.verifierFor(es384Signer.publicKey),
        )

        // --8<-- [start:josef-multisig-verify]
        val received = joseCompliantSerializer
            .decodeFromString<JwsGeneral.Raw>(json)
            .typed<AppHeader, AppClaims>()
        received.headers.forEachIndexed { index, header ->
            val verifier = requireNotNull(verifiers[header.keyId]) { "Unknown key: ${header.keyId}" } /* (1)! */
            verifier.verify(received.signatureInputs[index], received.signatures[index]) /* (2)! */
        }
        // --8<-- [end:josef-multisig-verify]
        received.payload shouldBe AppClaims(subject = "alice")
        received.headers.map { it.keyId } shouldBe listOf("es256-key", "es384-key")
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
                """{"alg":"ES256","kid":"es256-key","typ":"JWT"}""".encodeToByteArray().toBase64Url()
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
        val es256Signer = Signer.Ephemeral { ec {} }
        val es384Signer = Signer.Ephemeral {
            ec {
                curve = ECCurve.SECP_384_R_1
                digest = Digest.SHA384
            }
        }
        val claims = AppClaims(subject = "alice")

        // --8<-- [start:josef-multisig-flattened]
        val first = JwsSigner(listOf(es256Signer))
            .signFlattened(AppHeader(JwsAlgorithm.Signature.ES256, keyId = "es256-key"), claims)
        val second = JwsSigner(listOf(es384Signer))
            .signFlattened(AppHeader(JwsAlgorithm.Signature.ES384, keyId = "es384-key"), claims)

        val firstOnly: String = joseCompliantSerializer.encodeToString(first.raw) /* (1)! */
        val both: JwsGeneral.Raw = listOf(first.raw, second.raw).toGeneral() /* (2)! */
        val appended: JwsGeneral.Raw = listOf(first.raw).toGeneral().appendSignature(second.raw) /* (3)! */
        // --8<-- [end:josef-multisig-flattened]
        firstOnly.contains("\"signature\"") shouldBe true
        firstOnly.contains("\"signatures\"") shouldBe false
        both shouldBe appended
        both.signatureElements.size shouldBe 2

        val typed = both.typed<AppHeader, AppClaims>()
        JwsAlgorithm.Signature.ES256.verifierFor(es256Signer.publicKey)
            .verify(typed.signatureInputs[0], typed.signatures[0]) shouldBe SignatureVerifier.Success
        JwsAlgorithm.Signature.ES384.verifierFor(es384Signer.publicKey)
            .verify(typed.signatureInputs[1], typed.signatures[1]) shouldBe SignatureVerifier.Success
    }
}

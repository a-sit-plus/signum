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
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import kotlinx.serialization.json.*

/** An ES384 and an ES512 signer, and the verifiers a recipient holds for them, by key ID. */
private class TwoSigners(val es384Signer: Signer, val es512Signer: Signer, val verifiers: Map<String, SignatureVerifier>) {

    /** Verifies every signature of a general JWS with the verifier its `kid` names. */
    suspend fun verifyAll(wire: String): List<SignatureVerifier.Success> =
        joseCompliantSerializer.decodeFromString<JwsGeneral.Raw>(wire)
            .typed<AppHeader, AppClaims>().let { jws ->
                jws.headers.mapIndexed { index, header ->
                    verifiers.getValue(header.keyId!!).verify(jws.signatureInputs[index], jws.signatures[index])
                }
            }
}

private suspend fun twoSigners(): TwoSigners {
    val es384Signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
    val es512Signer = Signer.Ephemeral {
        ec {
            curve = ECCurve.SECP_521_R_1
            digest = Digest.SHA512
        }
    }
    val verifiers = mapOf(
        "es384-key" to JwsAlgorithm.Signature.ES384.verifierFor(es384Signer.publicKey),
        "es512-key" to JwsAlgorithm.Signature.ES512.verifierFor(es512Signer.publicKey),
    )
    return TwoSigners(es384Signer, es512Signer, verifiers)
}

/** The general JWS of the signing example, with `tenant` in the unprotected headers. */
private suspend fun TwoSigners.signGeneral(): JwsGeneral<AppHeader, AppClaims> =
    JwsSigner(listOf(es384Signer, es512Signer)).signGeneral(
        AppClaims(subject = "alice"),
        listOf(
            JwsHeaderWrapped(AppHeader(JwsAlgorithm.Signature.ES384, keyId = "es384-key", tenant = "acme"), setOf("tenant")),
            JwsHeaderWrapped(AppHeader(JwsAlgorithm.Signature.ES512, keyId = "es512-key", tenant = "acme"), setOf("tenant")),
        ),
    )

private suspend fun TwoSigners.signedJson(): String = joseCompliantSerializer.encodeToString(signGeneral().raw)

private fun decodeGeneral(json: String): JwsGeneral<AppHeader, AppClaims> =
    joseCompliantSerializer.decodeFromString<JwsGeneral.Raw>(json).typed<AppHeader, AppClaims>()

/** Replaces the signature element at [index] of the general JWS [json] with the result of [change]. */
private fun withSignature(json: String, index: Int, change: (JsonObject) -> JsonObject): String {
    val wire = Json.parseToJsonElement(json).jsonObject
    val signatures = wire.getValue("signatures").jsonArray.mapIndexed { i, element ->
        if (i == index) change(element.jsonObject) else element
    }
    return JsonObject(wire + ("signatures" to JsonArray(signatures))).toString()
}

/** Replaces the payload of the general JWS [json] with one for `mallory`. */
private fun withMalloryPayload(json: String): String {
    val wire = Json.parseToJsonElement(json).jsonObject
    return JsonObject(
        wire + ("payload" to JsonPrimitive("""{"sub":"mallory"}""".encodeToByteArray().toBase64Url()))
    ).toString()
}

/** The flattened JWS of each signer over the same claims, as the flattened example creates them. */
private suspend fun TwoSigners.flattenedPair(): Pair<JwsFlattened<AppHeader, AppClaims>, JwsFlattened<AppHeader, AppClaims>> {
    val claims = AppClaims(subject = "alice")
    return JwsSigner(listOf(es384Signer)).signFlattened(AppHeader(JwsAlgorithm.Signature.ES384, keyId = "es384-key"), claims) to
        JwsSigner(listOf(es512Signer)).signFlattened(AppHeader(JwsAlgorithm.Signature.ES512, keyId = "es512-key"), claims)
}

private val signatureKeyIds = listOf("es384-key", "es512-key")

val MultiSignerJwsExample by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Signum.installSupreme()

    "A general JWS signed by two signers" - {
        "carries one verifiable signature per signer, each with its unprotected members" {
            val signers = twoSigners()
            val es384Signer = signers.es384Signer
            val es512Signer = signers.es512Signer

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
            signers.verifyAll(json).size shouldBe 2
        }
        "verifies each signature with the key its kid names" {
            val signers = twoSigners()
            val json = signers.signedJson()
            val verifiers = signers.verifiers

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
        }
        "keeps the kid of each signature in order" {
            decodeGeneral(twoSigners().signedJson()).headers.map { it.keyId } shouldBe listOf("es384-key", "es512-key")
        }
        "keeps the tenant of each signature" {
            decodeGeneral(twoSigners().signedJson()).headers.map { it.tenant } shouldBe listOf("acme", "acme")
        }
    }

    "A general JWS with a changed unprotected header member" - {
        "decodes the changed member" {
            val unprotectedEdited = withSignature(twoSigners().signedJson(), 0) {
                JsonObject(it + ("header" to buildJsonObject { put("tenant", "evil") }))
            }
            decodeGeneral(unprotectedEdited).headers[0].tenant shouldBe "evil"
        }
        "still verifies" {
            val signers = twoSigners()
            val unprotectedEdited = withSignature(signers.signedJson(), 0) {
                JsonObject(it + ("header" to buildJsonObject { put("tenant", "evil") }))
            }
            signers.verifyAll(unprotectedEdited).size shouldBe 2
        }
    }

    "A general JWS with a changed protected header fails verification" {
        val signers = twoSigners()
        val protectedEdited = withSignature(signers.signedJson(), 0) {
            JsonObject(it + ("protected" to JsonPrimitive(
                """{"alg":"ES384","kid":"es384-key","typ":"JWT"}""".encodeToByteArray().toBase64Url()
            )))
        }
        shouldThrow<InvalidSignature> { signers.verifyAll(protectedEdited) }
    }

    "A general JWS with a changed payload" - {
        "decodes the changed payload" {
            decodeGeneral(withMalloryPayload(twoSigners().signedJson())).payload.subject shouldBe "mallory"
        }
        "fails verification of every signature" - {
            data(signatureKeyIds.indices.toList(), nameFn = { "the ${signatureKeyIds[it]} signature" }) test { index ->
                val signers = twoSigners()
                val tampered = decodeGeneral(withMalloryPayload(signers.signedJson()))
                tampered.headers[index].keyId shouldBe signatureKeyIds[index]
                val verifier = signers.verifiers.getValue(tampered.headers[index].keyId!!)
                shouldThrow<InvalidSignature> {
                    verifier.verify(tampered.signatureInputs[index], tampered.signatures[index])
                }
            }
        }
    }

    "Flattened signatures combined into a general JWS" - {
        "equal the general JWS a signature is appended to" {
            val signers = twoSigners()
            val es384Signer = signers.es384Signer
            val es512Signer = signers.es512Signer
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
            both shouldBe appended
            firstOnly.contains("\"signature\"") shouldBe true
            firstOnly.contains("\"signatures\"") shouldBe false
        }
        "hold one signature element per signer" {
            val (first, second) = twoSigners().flattenedPair()
            listOf(first.raw, second.raw).toGeneral().signatureElements.size shouldBe 2
        }
        "verify with their signers' keys" - {
            data(listOf(JwsAlgorithm.Signature.ES384, JwsAlgorithm.Signature.ES512).withIndex().toList(),
                nameFn = { "the ${it.value.identifier} signature" }) test { (index, algorithm) ->
                val signers = twoSigners()
                val (first, second) = signers.flattenedPair()
                val typed = listOf(first.raw, second.raw).toGeneral().typed<AppHeader, AppClaims>()
                val publicKey = listOf(signers.es384Signer, signers.es512Signer)[index].publicKey
                algorithm.verifierFor(publicKey)
                    .verify(typed.signatureInputs[index], typed.signatures[index]) shouldBe SignatureVerifier.Success
            }
        }
    }
}

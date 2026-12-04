package at.asitplus.signum.josef

import at.asitplus.signum.examples.ext.CursoryJoseCoseFormats
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.examples.ext.CursorySignature
import at.asitplus.signum.examples.ext.CursorySignatureScheme
import at.asitplus.signum.examples.ext.cursory
import at.asitplus.signum.examples.ext.installCursory
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.SignatureFormatProvider
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.cosef.CoseSignatureAlgorithmProvider
import at.asitplus.signum.indispensable.cosef.coseBytes
import at.asitplus.signum.indispensable.cosef.toCoseAlgorithm
import at.asitplus.signum.indispensable.josef.*
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.sign.Asn1SignatureAlgorithmProvider
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.makeVerifier
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.indispensable.sourceFormat
import at.asitplus.signum.examples.ext.installCursoryJoseCose
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.Transient

@Serializable
private data class CursoryJwsHeader(@SerialName("alg") override val algorithm: JwsAlgorithm) : JwsHeader {
    @Transient override val keyId: String? = null
    @Transient override val type: String? = null
    @Transient override val contentType: String? = null
    @Transient override val certificateChain: CertificateChain? = null
    @Transient override val jsonWebKey: JsonWebKey? = null
    @Transient override val jsonWebKeySetUrl: String? = null
    @Transient override val certificateUrl: String? = null
    @Transient override val certificateSha1Thumbprint: ByteArray? = null
    @Transient override val certificateSha256Thumbprint: ByteArray? = null
    @Transient override val crit: List<String>? = null
}

/** What a recipient sees after decoding a serialized JWS. */
private class Received(
    val algorithm: JwsAlgorithm,
    val signature: Signature,
    val signatureInput: ByteArray,
    val plainSignature: ByteArray,
)

/** A JWS serialization: signs with the cursory signer into the wire string, and decodes that string. */
private class Serialization(
    val name: String,
    val sign: suspend (JwsSigner, CursoryJwsHeader) -> String,
    val decode: (String) -> Received,
)

private const val PAYLOAD = "cursory"

private val serializations = listOf(
    Serialization(
        "compact",
        { signer, header -> signer.signCompact(header, PAYLOAD).toString() },
        { wire ->
            JwsCompact<CursoryJwsHeader, String>(wire).let {
                Received(it.header.algorithm, it.signature, it.signatureInput, it.raw.plainSignature)
            }
        },
    ),
    Serialization(
        "flattened",
        { signer, header ->
            joseCompliantSerializer.encodeToString(JwsFlattened.Raw.serializer(), signer.signFlattened(header, PAYLOAD).raw)
        },
        { wire ->
            joseCompliantSerializer.decodeFromString(JwsFlattened.Raw.serializer(), wire)
                .typed<CursoryJwsHeader, String>().let {
                    Received(it.header.algorithm, it.signature, it.signatureInput, it.raw.plainSignature)
                }
        },
    ),
)

private val malformedValues = listOf(
    "empty" to byteArrayOf(),
    "two bytes" to byteArrayOf(1, 1),
    "a byte other than 0 or 1" to byteArrayOf(2),
)

val JwsCursoryProviderTest by matrixSuite {
    Signum.installSupreme()
    Signum.installCursory()
    Signum.installCursoryJoseCose()

    "the cursory scheme maps to its JWS identifier" {
        CursorySignatureScheme.toJwsAlgorithm() shouldBeSameInstanceAs CursoryJoseCoseFormats.CURSORY_JWS
    }

    "the JWS identifier is a known signature algorithm" {
        JwsAlgorithm.Signature.entries shouldContain CursoryJoseCoseFormats.CURSORY_JWS
    }

    "the JWS identifier decodes to the registered value" {
        joseCompliantSerializer.decodeFromString(JwsAlgorithmSerializer, "\"X-CURSORY\"") shouldBeSameInstanceAs
                CursoryJoseCoseFormats.CURSORY_JWS
    }

    "a cursory JWS" - {
        data(serializations, nameFn = { it.name }) - { serialization ->
            data(listOf(true, false), nameFn = { "with key bit $it" }) - { bit ->
                suspend fun signed(): Pair<Signer, Received> {
                    val signer = Signer.Ephemeral { cursory { this.bit = bit } }
                    val wire = serialization.sign(JwsSigner(listOf(signer)), CursoryJwsHeader(CursoryJoseCoseFormats.CURSORY_JWS))
                    return signer to serialization.decode(wire)
                }

                "decodes the registered algorithm" {
                    signed().second.algorithm shouldBeSameInstanceAs CursoryJoseCoseFormats.CURSORY_JWS
                }
                "decodes a cursory signature" {
                    signed().second.signature.shouldBeInstanceOf<CursorySignature>()
                }
                "retains the JwsSignatureValue source" {
                    signed().second.signature.sourceFormat shouldBe "JwsSignatureValue"
                }
                "re-encodes the signature byte-identically" {
                    val received = signed().second
                    received.signature.joseBytes shouldBe received.plainSignature
                }
                "verifies" {
                    val (signer, received) = signed()
                    CursorySignatureScheme.verifierFor(signer.publicKey)
                        .verify(received.signatureInput, received.signature) shouldBe SignatureVerifier.Success
                }
                "does not verify with a flipped signature byte" {
                    val (signer, received) = signed()
                    val forged = JwsRaw.getSignature(
                        received.algorithm,
                        byteArrayOf((1 - received.plainSignature.single()).toByte()),
                    )
                    shouldThrow<InvalidSignature> {
                        CursorySignatureScheme.verifierFor(signer.publicKey).verify(received.signatureInput, forged)
                    }
                }
            }
        }
    }

    "a general JWS carries a cursory and an ECDSA signature" - {
        suspend fun signed(): Triple<Signer, Signer, JwsGeneral<CursoryJwsHeader, String>> {
            val cursory = Signer.Ephemeral { cursory { bit = true } }
            val ecdsa = Signer.Ephemeral { ec {} }
            val headers = listOf(CursoryJoseCoseFormats.CURSORY_JWS, ecdsa.signatureAlgorithm.toJwsAlgorithm())
                .map { JwsHeaderWrapped(CursoryJwsHeader(it)) }
            val signed = JwsSigner(listOf(cursory, ecdsa)).signGeneral(PAYLOAD, headers)
            val wire = joseCompliantSerializer.encodeToString(JwsGeneral.Raw.serializer(), signed.raw)
            val received = joseCompliantSerializer.decodeFromString(JwsGeneral.Raw.serializer(), wire)
                .typed<CursoryJwsHeader, String>()
            return Triple(cursory, ecdsa, received)
        }

        "the cursory signature verifies" {
            val (cursory, _, received) = signed()
            CursorySignatureScheme.verifierFor(cursory.publicKey)
                .verify(received.signatureInputs[0], received.signatures[0]) shouldBe SignatureVerifier.Success
        }
        "the ECDSA signature verifies" {
            val (_, ecdsa, received) = signed()
            ecdsa.makeVerifier().verify(received.signatureInputs[1], received.signatures[1]) shouldBe
                    SignatureVerifier.Success
        }
    }

    "malformed cursory signature values are rejected at decode" - {
        data(malformedValues, nameFn = { it.first }) test { (_, bytes) ->
            shouldThrow<SerializationException> { JwsRaw.getSignature(CursoryJoseCoseFormats.CURSORY_JWS, bytes) }
        }
    }

    "one provider object" - {
        "implements the JWS, COSE and core ASN.1 signature interfaces" {
            CursoryJoseCoseFormats.shouldBeInstanceOf<JwsSignatureAlgorithmProvider>()
            CursoryJoseCoseFormats.shouldBeInstanceOf<CoseSignatureAlgorithmProvider>()
            CursoryJoseCoseFormats.shouldBeInstanceOf<Asn1SignatureAlgorithmProvider>()
            CursoryJoseCoseFormats.shouldBeInstanceOf<SignatureFormatProvider>()
        }
        "maps the cursory scheme to its COSE identifier as well" {
            CursorySignatureScheme.toCoseAlgorithm() shouldBeSameInstanceAs CursoryJoseCoseFormats.CURSORY_COSE
        }
        "encodes a JWS-decoded signature fresh to COSE" {
            JwsRaw.getSignature(CursoryJoseCoseFormats.CURSORY_JWS, byteArrayOf(1)).coseBytes shouldBe byteArrayOf(1)
        }
        "encodes a JWS-decoded signature fresh to ASN.1" {
            JwsRaw.getSignature(CursoryJoseCoseFormats.CURSORY_JWS, byteArrayOf(1)).asn1.toRepresentation() shouldBe
                    CursorySignature(true).asn1.toRepresentation()
        }
        "keeps the JWS source after encoding to COSE and ASN.1" {
            val decoded = JwsRaw.getSignature(CursoryJoseCoseFormats.CURSORY_JWS, byteArrayOf(1))
            val _ = decoded.coseBytes
            val _ = decoded.asn1.toRepresentation()
            decoded.sourceFormat shouldBe "JwsSignatureValue"
        }
    }
}

@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.cosef

import at.asitplus.signum.examples.ext.CursoryJoseCoseFormats
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.examples.ext.CursorySignature
import at.asitplus.signum.examples.ext.CursorySignatureScheme
import at.asitplus.signum.examples.ext.cursory
import at.asitplus.signum.examples.ext.installCursory
import at.asitplus.signum.examples.ext.installCursoryJoseCose
import at.asitplus.signum.indispensable.cosef.*
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.makeVerifier
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.indispensable.sourceFormat
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.cbor.CborLabel

@Serializable
private data class CursoryHeader(@CborLabel(1) override val algorithm: CoseAlgorithm? = null) : CoseHeader

val CoseCursoryProviderTest by matrixSuite {
    Signum.installSupreme()
    Signum.installCursory()
    Signum.installCursoryJoseCose()

    "the cursory scheme maps to its COSE identifier" {
        CursorySignatureScheme.toCoseAlgorithm() shouldBeSameInstanceAs CursoryJoseCoseFormats.CURSORY_COSE
    }

    "a cursory COSE_Sign1 decodes and verifies" {
        val signer = Signer.Ephemeral { cursory { bit = true } }
        val signed = CoseSigner(signer).sign1(CursoryHeader(CursoryJoseCoseFormats.CURSORY_COSE), byteArrayOf(0x80.toByte()))
        val received = CoseSign1<CursoryHeader, ByteArray>(signed.encodeToByteArray())
        received.header.algorithm shouldBeSameInstanceAs CursoryJoseCoseFormats.CURSORY_COSE
        received.signature.shouldBeInstanceOf<CursorySignature>()
        received.signature.sourceFormat shouldBe "CoseSignatureValue"
        CursorySignatureScheme.verifierFor(signer.publicKey).verify(received.signatureInput(), received.signature) shouldBe
                SignatureVerifier.Success
    }

    "a tampered cursory COSE_Sign1 does not verify" {
        val signer = Signer.Ephemeral { cursory { bit = false } }
        val signed = CoseSigner(signer).sign1(CursoryHeader(CursoryJoseCoseFormats.CURSORY_COSE), byteArrayOf(0x80.toByte()))
        val received = CoseSign1<CursoryHeader, ByteArray>(signed.encodeToByteArray())
        val forged = CursorySignature(!(received.signature as CursorySignature).bit)
        shouldThrow<InvalidSignature> {
            CursorySignatureScheme.verifierFor(signer.publicKey).verify(received.signatureInput(), forged)
        }
    }

    "a COSE_Sign carries a cursory and an ECDSA signature" {
        val cursory = Signer.Ephemeral { cursory { bit = true } }
        val ecdsa = Signer.Ephemeral { ec {} }
        val parameters = listOf(CursoryJoseCoseFormats.CURSORY_COSE, ecdsa.signatureAlgorithm.toCoseAlgorithm())
            .map { CoseHeaderWrapped(CursoryHeader(it)) }
        val signed = CoseSigner(listOf(cursory, ecdsa)).sign(CoseHeaderWrapped(EmptyCoseHeader), byteArrayOf(1), parameters)
        val received = CoseSign.Raw(signed.encodeToByteArray()).typed<EmptyCoseHeader, CursoryHeader, ByteArray>()
        CursorySignatureScheme.verifierFor(cursory.publicKey).verify(received.signatureInput(0), received.signatures[0]) shouldBe
                SignatureVerifier.Success
        ecdsa.makeVerifier().verify(received.signatureInput(1), received.signatures[1]) shouldBe SignatureVerifier.Success
    }

    "a malformed cursory signature value is rejected at decode" {
        shouldThrow<SerializationException> {
            COSE.getSignature(byteArrayOf(1, 1), CursoryHeader(CursoryJoseCoseFormats.CURSORY_COSE))
        }
    }
}

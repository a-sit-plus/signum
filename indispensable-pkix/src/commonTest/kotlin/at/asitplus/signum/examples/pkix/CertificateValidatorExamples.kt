package at.asitplus.signum.examples.pkix

import at.asitplus.catchingUnwrapped
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateException
import at.asitplus.signum.indispensable.pki.ExperimentalPkiApi
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.RelativeDistinguishedName
import at.asitplus.signum.indispensable.pki.TbsCertificate
import at.asitplus.signum.indispensable.pki.TrustAnchor
import at.asitplus.signum.indispensable.pki.attributes.CommonName
import at.asitplus.signum.indispensable.pki.extn.BasicConstraints
import at.asitplus.signum.indispensable.pki.extn.KeyUsage
import at.asitplus.signum.indispensable.pki.extn.UsageBit
import at.asitplus.signum.indispensable.pki.installPkix
import at.asitplus.signum.indispensable.pki.root
import at.asitplus.signum.indispensable.pki.validate.AnchoredCertificateChain
import at.asitplus.signum.indispensable.pki.validate.CertificateValidationContext
import at.asitplus.signum.indispensable.pki.validate.CertificateValidator
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlin.time.Instant

private val validFrom = Instant.parse("2025-01-01T00:00:00Z")
private val validUntil = Instant.parse("2035-01-01T00:00:00Z")
private val validationDate = Instant.parse("2026-01-01T00:00:00Z")

private fun name(commonName: String) = Name(listOf(RelativeDistinguishedName(CommonName(commonName))))

/** Creates a CA and a leaf certificate issued by it. The leaf carries the given [leafExtensions]. */
private suspend fun createChain(leafExtensions: List<at.asitplus.signum.indispensable.pki.CertificateExtension>): List<Certificate> {
    val caSigner = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1; digest = Digest.SHA384 } }
    val leafSigner = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1; digest = Digest.SHA384 } }
    val ca = caSigner.sign(
        TbsCertificate(
            serialNumber = BigInteger.fromInt(1), signatureAlgorithm = caSigner.signatureAlgorithm,
            issuerName = name("Validator Example CA"), validFrom = validFrom, validUntil = validUntil,
            subjectName = name("Validator Example CA"), publicKey = caSigner.publicKey,
            extensions = listOf(BasicConstraints(ca = true), KeyUsage(UsageBit.KEY_CERT_SIGN)),
        )
    )
    val leaf = caSigner.sign(
        TbsCertificate(
            serialNumber = BigInteger.fromInt(2), signatureAlgorithm = caSigner.signatureAlgorithm,
            issuerName = name("Validator Example CA"), validFrom = validFrom, validUntil = validUntil,
            subjectName = name("Validator Example Leaf"), publicKey = leafSigner.publicKey,
            extensions = leafExtensions,
        )
    )
    return listOf(leaf, ca)
}

private suspend fun acceptedChain() = createChain(listOf(BasicConstraints(ca = false), KeyUsage(UsageBit.DIGITAL_SIGNATURE)))
private suspend fun rejectedChain() = createChain(listOf(BasicConstraints(ca = false)))

/** The validator of the example, for the checks that are not part of the snippet. */
@OptIn(ExperimentalPkiApi::class)
private class ExtensionRequiringValidator(private val required: ObjectIdentifier) : CertificateValidator {
    override suspend fun check(currCert: Certificate): Set<ObjectIdentifier> {
        val extension = currCert.tbsCertificate.extensions.firstOrNull { it.oid == required }
            ?: throw CertificateException("Certificate lacks the required extension $required")
        return if (extension.critical) setOf(required) else emptySet()
    }
}

/** Validates [chain] against its own root with a validator that requires KeyUsage, as the example does. */
@OptIn(ExperimentalPkiApi::class)
private suspend fun validateRequiringKeyUsage(chain: List<Certificate>): Map<Certificate, Set<ObjectIdentifier>> {
    val anchor = TrustAnchor.Certificate(chain.root)
    return ExtensionRequiringValidator(KeyUsage.oid).validate(
        anchoredChain = AnchoredCertificateChain(chain, anchor),
        context = CertificateValidationContext(date = validationDate, trustAnchors = setOf(anchor)),
    )
}

/** A tiny custom [CertificateValidator], run through its default `validate`. Signum ships no chain validator. */
val CertificateValidatorExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Signum.installSupreme()
    Signum.installPkix()

    "A custom validator that requires KeyUsage" - {
        "accepts a chain that carries it and rejects one that lacks it" {
            val accepted = acceptedChain()
            val rejected = rejectedChain()

            // --8<-- [start:pkix-validator-custom]
        /* (1)! */ @OptIn(ExperimentalPkiApi::class)
            class RequiresExtension(private val required: ObjectIdentifier) : CertificateValidator {
            /* (2)! */ override suspend fun check(currCert: Certificate): Set<ObjectIdentifier> {
                /* (3)! */ val extension = currCert.tbsCertificate.extensions.firstOrNull { it.oid == required }
                        ?: throw CertificateException("Certificate lacks the required extension $required")
                /* (4)! */ return if (extension.critical) setOf(required) else emptySet()
                }
            }

        /* (5)! */ val validator = RequiresExtension(KeyUsage.oid)

        /* (6)! */ suspend fun run(chain: List<Certificate>): Map<Certificate, Set<ObjectIdentifier>> {
            /* (7)! */ val anchor = TrustAnchor.Certificate(chain.root)
                @OptIn(ExperimentalPkiApi::class)
            /* (8)! */ return validator.validate(
                    anchoredChain = AnchoredCertificateChain(chain, anchor),
                    context = CertificateValidationContext(date = validationDate, trustAnchors = setOf(anchor)),
                )
            }

        /* (9)! */ val processed = run(accepted)
        /* (10)! */ val failure = catchingUnwrapped { run(rejected) }.exceptionOrNull()
            // --8<-- [end:pkix-validator-custom]
            processed.keys.toSet() shouldBe accepted.toSet()
            failure.shouldBeInstanceOf<CertificateException>()
        }
        "reports the critical KeyUsage of every certificate as processed" {
            validateRequiringKeyUsage(acceptedChain()).values.toSet() shouldBe setOf(setOf(KeyUsage.oid))
        }
        "on a chain that lacks it" - {
            "throws a CertificateException" {
                shouldThrow<CertificateException> { validateRequiringKeyUsage(rejectedChain()) }
            }
            "names the leaf, which is last on the validation path from the trust anchor" {
                shouldThrow<CertificateException> { validateRequiringKeyUsage(rejectedChain()) }
                    .certificateIndex shouldBe 1
            }
            "says that the extension is missing" {
                shouldThrow<CertificateException> { validateRequiringKeyUsage(rejectedChain()) }
                    .message?.contains("lacks the required extension") shouldBe true
            }
        }
    }
}

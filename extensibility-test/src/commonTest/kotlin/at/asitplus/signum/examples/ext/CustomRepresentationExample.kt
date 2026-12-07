package at.asitplus.signum.examples.ext

import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.SignumEncodingHelpers.decodeFrom
import at.asitplus.signum.indispensable.SignumEncodingHelpers.encodeTo
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.CertificateExtension
import at.asitplus.signum.indispensable.pki.extn.BasicConstraints
import at.asitplus.signum.indispensable.pki.installPkix
import at.asitplus.signum.indispensable.sourceFormat
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeSameInstanceAs

// --8<-- [start:ext-representation-codec]
/* (1)! */ val BasicConstraints.Companion.fromText get() = decodeFrom { text: String ->
        val fields = text.split(',').map(String::trim)
    /* (2)! */ BasicConstraints(
            ca = "ca" in fields,
            pathLenConstraint = fields.firstOrNull { it.startsWith("pathlen=") }?.removePrefix("pathlen=")?.toUInt(),
            critical = "critical" in fields,
        )
    }

/* (3)! */ fun BasicConstraints.toText() = encodeTo<String, BasicConstraints> {
        listOfNotNull(
            if (ca) "ca" else null, pathLenConstraint?.let { "pathlen=$it" }, if (critical) "critical" else null,
        ).joinToString(",")
    }
// --8<-- [end:ext-representation-codec]

private const val HUMAN_TEXT = " ca , pathlen=2, critical # as written by a human"

val CustomRepresentationExample by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {

    "A text representation" - {
        "re-encodes a decoded value to its source and a constructed value afresh" {
            // --8<-- [start:ext-representation-retain]
            val received = " ca , pathlen=2, critical # as written by a human"
            val decoded = BasicConstraints.fromText(received)
        /* (1)! */ val again = decoded.toText()

            val constructed = BasicConstraints(ca = true, pathLenConstraint = 2u)
        /* (2)! */ val fresh = constructed.toText()
            // --8<-- [end:ext-representation-retain]
            again shouldBeSameInstanceAs received
            fresh shouldBe "ca,pathlen=2,critical"
        }
        "is the source format of a decoded value" {
            BasicConstraints.fromText(HUMAN_TEXT).sourceFormat shouldBe "String"
        }
        "leaves a constructed value without source" {
            BasicConstraints(ca = true, pathLenConstraint = 2u).sourceFormat shouldBe "<no source>"
        }
        "re-encodes a value decoded from fresh text to that text" {
            val fresh = BasicConstraints(ca = true, pathLenConstraint = 2u).toText()
            BasicConstraints.fromText(fresh).toText() shouldBeSameInstanceAs fresh
        }
    }

    // The first test installs PKIX; the suite runs sequentially, so the tests after it see the installation.
    "Values decoded from text and from DER" - {
        "are equal and encode to the same DER" {
            Signum.installPkix()
            // --8<-- [start:ext-representation-equality]
            val fromText = BasicConstraints.fromText("ca,pathlen=2,critical")
        /* (1)! */ val fromDer = CertificateExtension.fromAsn1(BasicConstraints(true, 2u, true).asn1.toDer())
        /* (2)! */ val sameBytes = fromText.asn1.toDer().contentEquals(fromDer.asn1.toDer())
            // --8<-- [end:ext-representation-equality]
            (fromText == fromDer) shouldBe true
            sameBytes shouldBe true
        }
        "keep their source formats" - {
            "String from text" {
                BasicConstraints.fromText("ca,pathlen=2,critical").sourceFormat shouldBe "String"
            }
            "X509CertificateExtension from DER" {
                CertificateExtension.fromAsn1(BasicConstraints(true, 2u, true).asn1.toDer()).sourceFormat shouldBe
                        "X509CertificateExtension"
            }
        }
        "encode to the same text" - {
            "from text" {
                (BasicConstraints.fromText("ca,pathlen=2,critical").toText() == "ca,pathlen=2,critical") shouldBe true
            }
            "from DER" {
                CertificateExtension.fromAsn1(BasicConstraints(true, 2u, true).asn1.toDer())
                    .let { it as BasicConstraints }.toText() shouldBe "ca,pathlen=2,critical"
            }
        }
    }
}

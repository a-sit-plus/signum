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
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeSameInstanceAs

// --8<-- [start:ext-representation-codec]
val BasicConstraints.Companion.fromText get() = decodeFrom { text: String -> /* (1)! */
    val fields = text.split(',').map(String::trim)
    BasicConstraints( /* (2)! */
        ca = "ca" in fields,
        pathLenConstraint = fields.firstOrNull { it.startsWith("pathlen=") }?.removePrefix("pathlen=")?.toUInt(),
        critical = "critical" in fields,
    )
}

fun BasicConstraints.toText() = encodeTo<String, BasicConstraints> { /* (3)! */
    listOfNotNull(
        if (ca) "ca" else null, pathLenConstraint?.let { "pathlen=$it" }, if (critical) "critical" else null,
    ).joinToString(",")
}
// --8<-- [end:ext-representation-codec]

val CustomRepresentationExample by testSuite {

    test("ext-representation-retain: decoded values retain their source, constructed values have none") {
        // --8<-- [start:ext-representation-retain]
        val received = " ca , pathlen=2, critical # as written by a human"
        val decoded = BasicConstraints.fromText(received)
        val again = decoded.toText() /* (1)! */

        val constructed = BasicConstraints(ca = true, pathLenConstraint = 2u)
        val fresh = constructed.toText() /* (2)! */
        // --8<-- [end:ext-representation-retain]
        again shouldBeSameInstanceAs received
        decoded.sourceFormat shouldBe "String"
        fresh shouldBe "ca,pathlen=2,critical"
        constructed.sourceFormat shouldBe "<no source>"
        BasicConstraints.fromText(fresh).toText() shouldBeSameInstanceAs fresh
    }

    test("ext-representation-equality: equality compares meaning, not representations") {
        Signum.installPkix()
        // --8<-- [start:ext-representation-equality]
        val fromText = BasicConstraints.fromText("ca,pathlen=2,critical")
        val fromDer = CertificateExtension.fromAsn1(BasicConstraints(true, 2u, true).asn1.toDer()) /* (1)! */
        val sameBytes = fromText.asn1.toDer().contentEquals(fromDer.asn1.toDer()) /* (2)! */
        // --8<-- [end:ext-representation-equality]
        (fromText == fromDer) shouldBe true
        sameBytes shouldBe true
        fromText.sourceFormat shouldBe "String"
        fromDer.sourceFormat shouldBe "X509CertificateExtension"
        (fromText.toText() == "ca,pathlen=2,critical") shouldBe true
        fromDer.let { it as BasicConstraints }.toText() shouldBe "ca,pathlen=2,critical"
    }
}

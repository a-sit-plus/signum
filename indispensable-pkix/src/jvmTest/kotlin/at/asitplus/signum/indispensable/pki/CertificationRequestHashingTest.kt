package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.attributes.CommonName
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.comparables.shouldBeLessThan
import io.kotest.matchers.shouldBe
import java.io.ByteArrayOutputStream
import java.security.KeyPairGenerator
import kotlin.time.Duration.Companion.seconds
import kotlin.time.measureTime

/** A CSR attribute that fails the test as soon as anything hashes it. */
private class UnhashableCsrAttribute(override val oid: ObjectIdentifier, val value: Int) : CsrAttribute {
    override val sourceRepresentation = SourceRepresentationStorage()
    override fun equals(other: Any?) = other is UnhashableCsrAttribute && oid == other.oid && value == other.value
    override fun hashCode(): Int = throw AssertionError("an attribute was hashed")
}

private val spki = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair().public.encoded
private val publicKey = PublicKey.fromAsn1(spki)
private val subject = Name(listOf(RelativeDistinguishedName(CommonName("subject"))))

private fun attribute(type: Int, value: Int) = UnhashableCsrAttribute(ObjectIdentifier("1.2.3.$type"), value)

private fun tbs(vararg attributes: CsrAttribute) = TbsCertificationRequest(subject, publicKey, attributes = attributes.toList())

/** A TBS CSR with [count] attributes of distinct types, all with the value "x", whose hashes all collide. */
private fun collidingCsr(count: Int): ByteArray {
    val name = tlv(0x30, tlv(0x31, tlv(0x30, tlv(0x06, byteArrayOf(0x55, 0x04, 0x03)) + tlv(0x0C, "x".encodeToByteArray()))))
    val attributes = ByteArrayOutputStream().apply {
        repeat(count) { write(tlv(0x30, tlv(0x06, collidingOid(it)) + tlv(0x31, tlv(0x0C, "x".encodeToByteArray())))) }
    }.toByteArray()
    return tlv(0x30, byteArrayOf(0x02, 0x01, 0x00) + name + spki + tlv(0xA0, attributes))
}

val CertificationRequestHashingTest by matrixSuite {
    "Equality does not hash attributes" - {
        "the same attributes in another order are equal" {
            (tbs(attribute(1, 1), attribute(2, 2)) == tbs(attribute(2, 2), attribute(1, 1))) shouldBe true
        }
        "a different value is not equal" {
            (tbs(attribute(1, 1), attribute(2, 2)) == tbs(attribute(1, 1), attribute(2, 9))) shouldBe false
        }
        "a different type is not equal" {
            (tbs(attribute(1, 1), attribute(2, 2)) == tbs(attribute(1, 1), attribute(3, 2))) shouldBe false
        }
        "another number of attributes is not equal" {
            (tbs(attribute(1, 1), attribute(2, 2)) == tbs(attribute(1, 1))) shouldBe false
        }
    }

    "A TBS CSR of 20 000 attributes with colliding hashes" - {
        val der = collidingCsr(20_000)

        // Hashing the attributes made comparison quadratic; linear work takes milliseconds.
        "compares in linear time" {
            val first = TbsCertificationRequest.fromAsn1(der)
            val second = TbsCertificationRequest.fromAsn1(der)
            val comparing = measureTime { (first == second) shouldBe true }
            comparing shouldBeLessThan 3.seconds
        }
    }
}

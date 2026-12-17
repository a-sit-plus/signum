package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.pki.attributes.CommonName
import at.asitplus.signum.indispensable.pki.attributes.Country
import at.asitplus.signum.indispensable.pki.attributes.Organization
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.collections.shouldNotContain
import io.kotest.matchers.shouldBe

/**
 * An attribute that fails the test as soon as anything hashes it. No provider knows its type, so it has no string
 * form: compare RDNs holding it with `==`, since Kotest renders both sides of `shouldNotBe`.
 */
private class UnhashableAttribute(override val oid: ObjectIdentifier, val value: Int) : AttributeTypeAndValue {
    override val sourceRepresentation = SourceRepresentationStorage()
    override fun equals(other: Any?) = other is UnhashableAttribute && oid == other.oid && value == other.value
    override fun hashCode(): Int = throw AssertionError("an attribute was hashed")
}

/** A set that does not hash its elements, so that only the RDN itself could. */
private class ListBackedSet<T>(private val elements: List<T>) : AbstractSet<T>() {
    override val size get() = elements.size
    override fun iterator() = elements.iterator()
}

private fun attribute(type: Int, value: Int) = UnhashableAttribute(ObjectIdentifier("1.2.3.$type"), value)

private fun rdn(vararg attributes: UnhashableAttribute) = RelativeDistinguishedName(ListBackedSet(attributes.toList()))

val RelativeDistinguishedNameHashingTest by matrixSuite {
    "Validation does not hash attributes" - {
        "attributes of distinct types are accepted" {
            rdn(attribute(1, 1), attribute(2, 2), attribute(3, 3)).attrsAndValues.size shouldBe 3
        }
        "a repeated type is rejected" {
            shouldThrow<Asn1Exception> { rdn(attribute(1, 1), attribute(2, 2), attribute(1, 3)) }
        }
    }

    "Equality does not hash attributes" - {
        "the same attributes in another order are equal" {
            (rdn(attribute(1, 1), attribute(2, 2), attribute(3, 3)) == rdn(attribute(3, 3), attribute(1, 1), attribute(2, 2))) shouldBe true
        }
        "a different value is not equal" {
            (rdn(attribute(1, 1), attribute(2, 2)) == rdn(attribute(2, 2), attribute(1, 9))) shouldBe false
        }
        "a different type is not equal" {
            (rdn(attribute(1, 1), attribute(2, 2)) == rdn(attribute(1, 1), attribute(3, 2))) shouldBe false
        }
        "an RDN with another number of attributes is not equal" {
            (rdn(attribute(1, 1), attribute(2, 2)) == rdn(attribute(1, 1))) shouldBe false
        }
    }

    "A parsed RDN" - {
        val parsed = RelativeDistinguishedName.fromString("O=Example+CN=Alice+C=AT")
        "iterates its attributes in source order" {
            parsed.attrsAndValues.toList() shouldBe listOf(Organization("Example"), CommonName("Alice"), Country("AT"))
        }
        "contains each of its attributes" {
            parsed.attrsAndValues shouldContain CommonName("Alice")
            parsed.attrsAndValues shouldContain Organization("Example")
            parsed.attrsAndValues shouldContain Country("AT")
        }
        "does not contain another value of one of its types" {
            parsed.attrsAndValues shouldNotContain CommonName("Bob")
        }
        "equals a set of the same attributes" {
            parsed.attrsAndValues shouldBe setOf(CommonName("Alice"), Country("AT"), Organization("Example"))
            setOf(CommonName("Alice"), Country("AT"), Organization("Example")) shouldBe parsed.attrsAndValues
        }
    }
}

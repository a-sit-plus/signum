package at.asitplus.signum.indispensable.pki

import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.comparables.shouldBeLessThan
import io.kotest.matchers.shouldBe
import java.io.ByteArrayOutputStream
import kotlin.time.Duration.Companion.seconds
import kotlin.time.measureTime

/** One RDN of [count] attributes of distinct types, all with the value "x", whose hashes all collide. */
private fun collidingRdn(count: Int): ByteArray = tlv(0x31, ByteArrayOutputStream().apply {
    repeat(count) { write(tlv(0x30, tlv(0x06, collidingOid(it)) + tlv(0x0C, "x".encodeToByteArray()))) }
}.toByteArray())

val RelativeDistinguishedNameCollisionTest by matrixSuite {
    "An RDN of 20 000 attributes with colliding hashes" - {
        val der = collidingRdn(20_000)

        "has colliding attribute types" {
            (0 until 3000).map { collidingOid(it).contentHashCode() }.distinct().size shouldBe 1
        }

        // Hashing the attributes took 4.8 s to decode and 21 s to compare on a laptop; linear work takes milliseconds.
        "decodes and compares in linear time" {
            lateinit var first: RelativeDistinguishedName
            val decoding = measureTime { first = RelativeDistinguishedName.fromAsn1(der) }
            val second = RelativeDistinguishedName.fromAsn1(der)
            val comparing = measureTime { (first == second) shouldBe true }
            decoding shouldBeLessThan 3.seconds
            comparing shouldBeLessThan 3.seconds
        }
    }
}

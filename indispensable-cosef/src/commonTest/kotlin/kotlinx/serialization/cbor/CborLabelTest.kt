/*
 * Adapted from kotlinx.serialization v1.13.0 (formats/cbor/commonTest) for Signum.
 */

package kotlinx.serialization.cbor

import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import kotlinx.serialization.*
import kotlinx.serialization.cbor.CborLabelTestScope.ClassWithCborLabel
import kotlinx.serialization.cbor.CborLabelTestScope.ClassWithCborLabelAndTag
import kotlinx.serialization.cbor.CborLabelTestScope.ClassWithoutCborLabel
import kotlinx.serialization.cbor.CborLabelTestScope.WithNegativeLabel
import kotlinx.serialization.cbor.CborLabelTestScope.reference
import kotlinx.serialization.cbor.CborLabelTestScope.referenceHexLabelString
import kotlinx.serialization.cbor.CborLabelTestScope.referenceHexNameString

// Nested in upstream's test class; kept in a holder to avoid name clashes within the package.
private object CborLabelTestScope {

    val reference = ClassWithCborLabel(alg = -7)


    /**
     * BF    # map(*)
     *    01 # unsigned(1)
     *    26 # negative(6)
     *    FF # primitive(*)
     */
    val referenceHexLabelString = "bf0126ff"

    /**
     * BF           # map(*)
     *    63        # text(3)
     *       616C67 # "alg"
     *    26        # negative(6)
     *    FF        # primitive(*)
     */
    val referenceHexNameString = "bf63616c6726ff"

    @Serializable
    data class ClassWithCborLabel(
        @CborLabel(1)
        @SerialName("alg")
        val alg: Int
    )

    @Serializable
    data class ClassWithCborLabelAndTag(
        @CborLabel(1)
        @SerialName("alg")
        @KeyTags(5U)
        val alg: Int
    )

    @Serializable
    data class ClassWithoutCborLabel(
        @SerialName("alg")
        val algorithm: Int
    )

    @Serializable
    data class WithNegativeLabel(
        @CborLabel(1)
        val id: Int,
        @CborLabel(-2)
        val cool: Boolean? = null,
        @CborLabel(Long.MIN_VALUE)
        val evenCooler: Boolean? = null
    )
}

val CborLabelTest by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {

    test("writeReadVerifyCborLabel") {
        // upstream expects indefinite-length "bf0126ff"; our configuration writes definite lengths
        assertEquals(underlyingCbor.encodeToHexString(ClassWithCborLabel.serializer(), reference), format.encodeToHexString(ClassWithCborLabel.serializer(), reference))
        assertEquals(reference, format.decodeFromHexString(ClassWithCborLabel.serializer(), referenceHexLabelString))
    }

    test("writeReadVerifySerialName") {
        // dropped: encoding with names (our configuration has preferCborLabelsOverNames = true)
        // Signum diverges from upstream, which decodes a labelled element by its name too: a text key is a different
        // COSE label (RFC 9052 Section 3.1), so StructuredCose rejects it. Keep this when re-porting.
        assertFailsWith<SerializationException> {
            format.decodeFromHexString(ClassWithCborLabel.serializer(), referenceHexNameString)
        }
    }

    test("writeReadVerifyCborLabelWithTags") {
        val referenceWithTag = ClassWithCborLabelAndTag(alg = -7)
        /**
         * A1       # map(1)
         *    C5    # tag(5)
         *       01 # unsigned(1)
         *    26    # negative(6)
         */
        val referenceHexLabelWithTagString = "a1c50126"
        assertEquals(referenceHexLabelWithTagString, format.encodeToHexString(ClassWithCborLabelAndTag.serializer(), referenceWithTag))
        assertEquals(referenceWithTag, format.decodeFromHexString(ClassWithCborLabelAndTag.serializer(), referenceHexLabelWithTagString))
    }

    test("writeReadVerifyCborLabelWithTagsThrowing") {
        /**
         * A1       # map(1)
         *    C6    # tag(6)        // wrong tag: declared is 5U, meaning C5 in hex
         *       01 # unsigned(1)
         *    26    # negative(6)
         */
        val referenceHexLabelWithTagString = "a1c60126"
        // upstream expects the internal CborDecodingException; its public supertype is checked instead
        assertFailsWith(SerializationException::class) {
            format.decodeFromHexString(ClassWithCborLabelAndTag.serializer(), referenceHexLabelWithTagString)
        }
    }

    test("writeReadVerifyCborLabelWithTagsAndUnknownKeys") {
        val referenceWithTag = ClassWithCborLabelAndTag(alg = -7)
        /**
         * A2           # map(2)
         *    C5        # tag(5)
         *       01     # unsigned(1)
         *    26        # negative(6)
         *    02        # unsigned(2)
         *    63        # text(3)
         *       62617A # "baz"
         */
        val referenceHexLabelWithTagString = "a2c50126026362617a"
        assertEquals(referenceWithTag, format.decodeFromHexString(ClassWithCborLabelAndTag.serializer(), referenceHexLabelWithTagString))
    }

    test("writeClassWithoutLabelBuPreferLabel") {

        //only serialName is present, no label, so fallback to serialName
        val referenceWithoutLabel = ClassWithoutCborLabel(algorithm = 9)
        /**
         * BF           # map(*)
         *    63        # text(3)
         *       616C67 # "alg"
         *    09        # unsigned(9)
         *    FF        # primitive(*)
         */

        val referenceHexStringWithoutLabel = "bf63616c6709ff"

        assertEquals(referenceWithoutLabel, format.decodeFromHexString(ClassWithoutCborLabel.serializer(), referenceHexStringWithoutLabel))
    }

    test("withNegativeLabel") {
        val target = WithNegativeLabel(3, true, false)
        // a3010321f53b7ffffffffffffffff4
        /**
         * A3                     # map(3)
         *    01                  # unsigned(1)
         *    03                  # unsigned(3)
         *    21                  # negative(1)
         *    F5                  # primitive(21)
         *    3B 7FFFFFFFFFFFFFFF # negative(9223372036854775807)
         *    F4                  # primitive(20)
         */
        val roundTripResult: WithNegativeLabel = format.decodeFromByteArray(format.encodeToByteArray(target))
        assertEquals(target, roundTripResult)
        val decodeFromFixedBytes: WithNegativeLabel = format.decodeFromHexString("a3010321f53b7ffffffffffffffff4")
        assertEquals(target, decodeFromFixedBytes)
    }
}

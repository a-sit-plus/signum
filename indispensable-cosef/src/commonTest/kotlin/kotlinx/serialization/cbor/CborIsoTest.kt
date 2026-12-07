/*
 * Adapted from kotlinx.serialization v1.13.0 (formats/cbor/commonTest) for Signum.
 */

package kotlinx.serialization.cbor

import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import kotlinx.serialization.*
import kotlinx.serialization.cbor.CborIsoTestScope.DataClass
import kotlinx.serialization.cbor.CborIsoTestScope.reference
import kotlinx.serialization.cbor.CborIsoTestScope.referenceHexString
import kotlin.test.*

// Nested in upstream's test class; kept in a holder because `DataClass` also exists in other files of this package.
private object CborIsoTestScope {

    val reference = DataClass(
        bytes = "foo".encodeToByteArray()
    )

    /**
     * A1               # map(1)
     *    65            # text(5)
     *       6279746573 # "bytes"
     *    43            # bytes(3)
     *       666F6F     # "foo"
     *
     */
    val referenceHexString = "a165627974657343666f6f"

    @Serializable
    data class DataClass(
        @SerialName("bytes")
        val bytes: ByteArray,
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other == null || this::class != other::class) return false

            other as DataClass

            return bytes.contentEquals(other.bytes)
        }

        override fun hashCode(): Int {
            return bytes.contentHashCode()
        }
    }
}

val CborIsoTest by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {

    test("writeReadVerifyCoseSigned") {
        assertEquals(reference, format.decodeFromHexString(DataClass.serializer(), referenceHexString))
        assertEquals(referenceHexString, format.encodeToHexString(DataClass.serializer(), reference))
    }
}

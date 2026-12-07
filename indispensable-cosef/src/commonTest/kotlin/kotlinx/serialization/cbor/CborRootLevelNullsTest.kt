/*
 * Copyright 2017-2020 JetBrains s.r.o. Use of this source code is governed by the Apache 2.0 license.
 * Adapted from kotlinx.serialization v1.13.0 (formats/cbor/commonTest) for Signum.
 */

package kotlinx.serialization.cbor

import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import kotlinx.serialization.*
import kotlinx.serialization.builtins.*
import kotlinx.serialization.cbor.CborRootLevelNullsTestScope.Simple
import kotlin.test.*

// Nested in upstream's test class; kept in a holder because `Simple` also exists in SampleClasses.kt.
private object CborRootLevelNullsTestScope {
    @Serializable
    data class Simple(val a: Int = 42)
}

val CborRootLevelNullsTest by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    test("testNull") {
        val obj: Simple? = null
        // upstream iterates over Cbor and Cbor { useDefiniteLengthEncoding = true }; only our configuration remains
        val content = format.encodeToByteArray(Simple.serializer().nullable, obj)
        assertTrue(content.contentEquals(byteArrayOf(0xf6.toByte())))
    }
}

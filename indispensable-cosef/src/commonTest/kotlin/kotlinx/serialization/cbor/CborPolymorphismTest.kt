/*
 * Copyright 2017-2020 JetBrains s.r.o. Use of this source code is governed by the Apache 2.0 license.
 * Adapted from kotlinx.serialization v1.13.0 (formats/cbor/commonTest) for Signum.
 */

package kotlinx.serialization.cbor

import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import kotlinx.serialization.*
import kotlinx.serialization.cbor.CborPolymorphismTestScope.A
import kotlin.test.*

// Nested in upstream's test class; kept in a holder to avoid name clashes within the package.
private object CborPolymorphismTestScope {
    @Serializable
    sealed class A {
        @Serializable
        data class B(val b: String) : A()
    }
}

val CborPolymorphismTest by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {

    // dropped: `val cbor = Cbor { serializersModule = SimplePolymorphicModule }` (our format has no serializersModule); tests use `format`

    test("testSealedWithOneSubclass") {
        assertSerializedToBinaryAndRestored(
            A.B("bbb"),
            A.serializer(),
            format,
            // upstream literal is indefinite-length and embeds the serial name of upstream's nested class
            hexResultToCheck = underlyingCbor.encodeToHexString(A.serializer(), A.B("bbb"))
        )
    }

    test("testSealedWithMultipleSubclasses") {
        val obj = SealedBox(
            listOf(
                SimpleSealed.SubSealedB(33),
                SimpleSealed.SubSealedA("str")
            )
        )
        assertSerializedToBinaryAndRestored(obj, SealedBox.serializer(), format)
    }

    // testOpenPolymorphism: dropped, needs a serializersModule our format does not offer.
}

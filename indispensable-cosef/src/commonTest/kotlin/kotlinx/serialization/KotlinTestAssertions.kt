/*
 * The kotlin.test assertions the ported kotlinx-serialization-cbor tests use, with kotlin.test's signatures, delegating
 * to Kotest. kotlin.test's `message` becomes a Kotest clue.
 *
 * The module must not depend on kotlin-test: on Kotlin/Wasm, kotlin-test makes the compiler emit a `startUnitTests`
 * export next to the one TestBalloon generates, and Node refuses to load the test bundle with the export declared
 * twice. So a re-ported test drops upstream's `import kotlin.test.*` (these come in through `kotlinx.serialization.*`),
 * and an assertion it needs that is missing here is added here.
 */

package kotlinx.serialization

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.assertions.withClue
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.should
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldContainIgnoringCase
import io.kotest.matchers.types.beInstanceOf
import kotlin.reflect.KClass

@PublishedApi
internal inline fun <R> clued(message: String?, assertion: () -> R): R =
    if (message == null) assertion() else withClue(message, assertion)

fun <T> assertEquals(expected: T, actual: T, message: String? = null): Unit =
    clued(message) { actual shouldBe expected }

fun assertTrue(actual: Boolean, message: String? = null): Unit =
    clued(message) { actual.shouldBeTrue() }

fun assertContains(charSequence: CharSequence, other: CharSequence, ignoreCase: Boolean = false, message: String? = null): Unit =
    clued(message) {
        if (ignoreCase) charSequence.toString() shouldContainIgnoringCase other.toString()
        else charSequence.toString() shouldContain other.toString()
    }

inline fun <reified T : Throwable> assertFailsWith(message: String? = null, block: () -> Any?): T =
    clued(message) { shouldThrow<T>(block) }

inline fun <T : Throwable> assertFailsWith(exceptionClass: KClass<T>, message: String? = null, block: () -> Any?): T =
    clued(message) {
        val thrown = shouldThrowAny(block)
        thrown should beInstanceOf(exceptionClass)
        @Suppress("UNCHECKED_CAST")
        thrown as T
    }

fun assertContentEquals(expected: ByteArray?, actual: ByteArray?, message: String? = null): Unit =
    clued(message) { actual shouldBe expected }

fun assertContentEquals(expected: CharArray?, actual: CharArray?, message: String? = null): Unit =
    clued(message) { actual shouldBe expected }

fun assertContentEquals(expected: FloatArray?, actual: FloatArray?, message: String? = null): Unit =
    clued(message) { actual shouldBe expected }

fun assertContentEquals(expected: DoubleArray?, actual: DoubleArray?, message: String? = null): Unit =
    clued(message) { actual shouldBe expected }

@ExperimentalUnsignedTypes
fun assertContentEquals(expected: UByteArray?, actual: UByteArray?, message: String? = null): Unit =
    clued(message) { actual shouldBe expected }

@ExperimentalUnsignedTypes
fun assertContentEquals(expected: UShortArray?, actual: UShortArray?, message: String? = null): Unit =
    clued(message) { actual shouldBe expected }

@ExperimentalUnsignedTypes
fun assertContentEquals(expected: UIntArray?, actual: UIntArray?, message: String? = null): Unit =
    clued(message) { actual shouldBe expected }

@ExperimentalUnsignedTypes
fun assertContentEquals(expected: ULongArray?, actual: ULongArray?, message: String? = null): Unit =
    clued(message) { actual shouldBe expected }

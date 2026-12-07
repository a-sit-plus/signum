package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import kotlinx.serialization.Serializable

@Serializable
private data class RawAndMessageHolder(
    @Serializable(with = CborRaw.InlineSerializer::class) val raw: CborRaw,
    val message: CoseSign1.Raw,
)

/** A decoding entry point, and how to look at what it decoded. */
private class EntryPoint(val name: String, val input: ByteArray, val decode: (ByteArray) -> Any)

/**
 * Nothing Signum decodes references the caller's input: overwriting the input after decoding changes no decoded value.
 * Decoding parses the input in place, so this guards against a view of it escaping.
 */
val InputIndependenceTest by matrixSuite {
    // [h'A10126', {4: h'3131'}, h'0102', h'0304']
    val sign1 = "8443A10126A104423131420102420304".hexBytes()
    // [1, {"a": 24(h'820203')}, 3(4)]
    val structure = "8301A16161D81843820203C304".hexBytes()
    // {"raw": <structure>, "message": <sign1>}
    val holder = "A263726177".hexBytes() + structure + "676D657373616765".hexBytes() + sign1

    val entryPoints = listOf(
        EntryPoint("CborRaw.deserialize", structure) { CborRaw.deserialize(it) },
        EntryPoint("CborRaw.deserialize, then items()", structure) { CborRaw.deserialize(it).items() },
        EntryPoint("CborRaw.deserialize, then entries()", structure) { CborRaw.deserialize(it).items()[1].entries() },
        EntryPoint("CborRaw.deserialize, then get()", structure) { CborRaw.deserialize(it).items()[1]["a"]!! },
        EntryPoint("CborRaw.deserialize, then untagged", structure) { CborRaw.deserialize(it).items()[2].untagged },
        EntryPoint("CborRaw.deserialize, then unwrapEmbedded()", structure) {
            CborRaw.deserialize(it).items()[1]["a"]!!.unwrapEmbedded()
        },
        EntryPoint("CoseSign1.Raw(bytes)", sign1) { CoseSign1.Raw(it) },
        EntryPoint("its unprotected header", sign1) { CoseSign1.Raw(it).unprotectedHeader },
        EntryPoint("CoseSign1(bytes)", sign1) { CoseSign1<TestCoseHeader, ByteArray>(it) },
        EntryPoint("coseCompliantSerializer, CborRaw property and embedded message", holder) {
            coseCompliantSerializer.decodeFromByteArray(RawAndMessageHolder.serializer(), it)
        },
        EntryPoint("coseCompliantSerializer, children of a decoded CborRaw", holder) {
            coseCompliantSerializer.decodeFromByteArray(RawAndMessageHolder.serializer(), it).raw.items()
        },
    )

    "a decoded value is unchanged when the input is overwritten" - {
        data("decoding entry points", entryPoints, nameFn = { it.name }) test { entryPoint ->
            val input = entryPoint.input.copyOf()
            val decoded = entryPoint.decode(input)
            input.fill(0x55)
            decoded shouldBe entryPoint.decode(entryPoint.input)
        }
    }
}

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.string.shouldContain
import kotlinx.serialization.SerializationException
import kotlinx.serialization.decodeFromByteArray

val CoseKeyTagTest by matrixSuite {
    "An untagged symmetric COSE_Key decodes" {
        // {1: 4 (Symmetric), -1: h'0102'}
        val _ = coseCompliantSerializer.decodeFromByteArray<CoseKey>("a20104204201 02".replace(" ", "").hexToByteArray())
    }

    "A tagged COSE_Key value is rejected, as tagged labels are" - {
        listOf(
            "kty" to "a101c104", // {1: 1(4)}
            "k" to "a20104 20c1420102", // {1: 4, -1: 1(h'0102')}
        ).asData(nameFn = { it.first }) test { (_, hex) ->
            shouldThrow<SerializationException> {
                coseCompliantSerializer.decodeFromByteArray<CoseKey>(hex.replace(" ", "").hexToByteArray())
            }.message shouldContain "tag"
        }
    }
}

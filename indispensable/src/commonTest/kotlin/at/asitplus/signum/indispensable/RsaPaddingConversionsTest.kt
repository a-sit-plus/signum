@file:OptIn(at.asitplus.signum.HazardousMaterials::class)

package at.asitplus.signum.indispensable

import at.asitplus.signum.HazardousMaterials
import at.asitplus.signum.indispensable.asymmetric.RSAPadding
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe

private class RsaPaddingRow(val constant: RSAPadding, val string: String, val oaepDigest: Digest?)

/** The reviewed source of truth: one row per declared constant. */
@OptIn(HazardousMaterials::class)
private val rsaPaddingTable = listOf(
    RsaPaddingRow(RSAPadding.PKCS1, "PKCS1", null),
    RsaPaddingRow(RSAPadding.NONE, "NONE", null),
    RsaPaddingRow(RSAPadding.OAEP.SHA1, "OAEP_SHA1", Digest.SHA1),
    RsaPaddingRow(RSAPadding.OAEP.SHA256, "OAEP_SHA256", Digest.SHA256),
    RsaPaddingRow(RSAPadding.OAEP.SHA384, "OAEP_SHA384", Digest.SHA384),
    RsaPaddingRow(RSAPadding.OAEP.SHA512, "OAEP_SHA512", Digest.SHA512),
)

val RsaPaddingConversionsTest by matrixSuite {
    "entries are exactly the table" {
        RSAPadding.entries shouldBe rsaPaddingTable.map { it.constant }.toSet()
    }

    data(rsaPaddingTable, nameFn = { it.string }) test { row ->
        row.constant.toString() shouldBe row.string
        RSAPadding.fromString(row.string) shouldBe row.constant
        (row.constant as? RSAPadding.OAEP)?.digest shouldBe row.oaepDigest
    }
}

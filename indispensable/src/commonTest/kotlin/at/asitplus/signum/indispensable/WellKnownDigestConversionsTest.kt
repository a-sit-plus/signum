package at.asitplus.signum.indispensable

import at.asitplus.awesn1.Asn1Null
import at.asitplus.awesn1.KnownOIDs
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.hmacWithSHA1
import at.asitplus.awesn1.hmacWithSHA256
import at.asitplus.awesn1.hmacWithSHA384
import at.asitplus.awesn1.hmacWithSHA512
import at.asitplus.awesn1.sha1
import at.asitplus.awesn1.sha_256
import at.asitplus.awesn1.sha_384
import at.asitplus.awesn1.sha_512
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.WellKnownDigest
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCode
import at.asitplus.signum.indispensable.misc.BitLength
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import kotlinx.serialization.json.Json

private class DigestRow(
    val constant: WellKnownDigest,
    val name: String,
    val oid: ObjectIdentifier,
    val inputBlockSize: BitLength,
    val outputLength: BitLength,
    val hmacOid: ObjectIdentifier,
)

/** The reviewed source of truth: one row per declared constant. */
private val digestTable = listOf(
    DigestRow(WellKnownDigest.SHA1, "SHA1", KnownOIDs.sha1, 512.bit, 160.bit, KnownOIDs.hmacWithSHA1),
    DigestRow(WellKnownDigest.SHA256, "SHA256", KnownOIDs.sha_256, 512.bit, 256.bit, KnownOIDs.hmacWithSHA256),
    DigestRow(WellKnownDigest.SHA384, "SHA384", KnownOIDs.sha_384, 1024.bit, 384.bit, KnownOIDs.hmacWithSHA384),
    DigestRow(WellKnownDigest.SHA512, "SHA512", KnownOIDs.sha_512, 1024.bit, 512.bit, KnownOIDs.hmacWithSHA512),
)

val WellKnownDigestConversionsTest by matrixSuite {
    "entries are exactly the table" {
        WellKnownDigest.entries shouldBe digestTable.map { it.constant }.toSet()
    }

    data(digestTable, nameFn = { it.name }) test { row ->
        row.constant.name shouldBe row.name
        row.constant.oid shouldBe row.oid
        row.constant.inputBlockSize shouldBe row.inputBlockSize
        row.constant.outputLength shouldBe row.outputLength
        HMAC.byDigest(row.constant).oid shouldBe row.hmacOid

        val json = Json.encodeToString(WellKnownDigest.Serializer, row.constant)
        json shouldBe "\"${row.name}\""
        Json.decodeFromString(WellKnownDigest.Serializer, json) shouldBe row.constant

        Digest.fromAsn1(X509AlgorithmIdentifier(row.oid, null)) shouldBe row.constant
        row.constant.asn1.toRepresentation().oid shouldBe row.oid

        MessageAuthenticationCode.fromAsn1(X509AlgorithmIdentifier(row.hmacOid, Asn1Null)) shouldBe
            HMAC.byDigest(row.constant)
    }
}

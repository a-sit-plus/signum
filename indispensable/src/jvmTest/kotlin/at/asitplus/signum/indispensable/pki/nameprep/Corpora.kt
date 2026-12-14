package at.asitplus.signum.indispensable.pki.nameprep

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.TagClass
import at.asitplus.awesn1.encoding.parseFirst
import at.asitplus.catchingUnwrapped
import java.util.Base64
import java.util.zip.ZipInputStream

/** A DER-encoded `Name` taken from a corpus. */
internal class NameSample(val label: String, val der: ByteArray) {
    override fun toString() = label
}

/** The third-party corpora, vendored as `nameCorpora/corpora.zip` in the jvmTest resources (see the README next to it). */
internal object Corpora {
    private val files: Map<String, ByteArray> by lazy {
        ZipInputStream(requireNotNull(Corpora::class.java.getResourceAsStream("/nameCorpora/corpora.zip"))).use { zip ->
            generateSequence { zip.nextEntry }.filterNot { it.isDirectory }.associate { it.name to zip.readBytes() }
        }
    }

    private fun dir(path: String) = files.filterKeys { it.startsWith("$path/") }.toSortedMap()

    /** BoringSSL's hand-written name vectors, keyed by file name without `.pem`. */
    val boringSslVectors: Map<String, NameSample> by lazy {
        dir("boringssl/pki/testdata/verify_name_match_unittest/names").entries.associate { (path, bytes) ->
            val stem = path.substringAfterLast('/').removeSuffix(".pem")
            val base64 = bytes.decodeToString().substringAfter("-----BEGIN NAME-----").substringBefore("-----END NAME-----")
            stem to NameSample(stem, Base64.getMimeDecoder().decode(base64))
        }
    }

    /** The inputs of BoringSSL's `NormalizeName` fuzzer, one name each. */
    val boringSslFuzzerNames: List<NameSample> by lazy {
        dir("boringssl/fuzz/verify_name_match_normalizename_fuzzer_corpus").map { (path, bytes) -> NameSample(path.takeLast(10), bytes) }
    }

    /** Issuer and subject of every corpus input that starts with a certificate, however broken the rest of it is. */
    val certificateNames: List<NameSample> by lazy {
        (dir("boringssl/fuzz/cert_corpus") + dir("openssl-fuzz-corpora/x509")).flatMap { (path, bytes) ->
            // Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { [0] version OPTIONAL, serial, signature, issuer, validity, subject, … }, … }
            val tbs = catchingUnwrapped { Asn1Element.parseFirst(bytes).first.asSequence().children.first().asSequence().children }
                .getOrNull() ?: return@flatMap emptyList()
            val fields = tbs.dropWhile { it.tag.tagClass == TagClass.CONTEXT_SPECIFIC }
            listOf("issuer" to fields.getOrNull(2), "subject" to fields.getOrNull(4))
                .filter { (_, name) -> name?.tag == Asn1Element.Tag.SEQUENCE }
                .map { (role, name) -> NameSample("${path.takeLast(10)}/$role", name!!.derEncoded) }
        }
    }
}

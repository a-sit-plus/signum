package at.asitplus.signum.indispensable.pki.nameprep

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Structure
import at.asitplus.awesn1.TagClass
import at.asitplus.awesn1.encoding.parse
import at.asitplus.awesn1.encoding.parseFirst
import java.util.Base64
import java.util.zip.GZIPInputStream

/** A DER-encoded `Name` taken from a corpus. */
internal class NameSample(val source: String, val label: String, val der: ByteArray) {
    override fun toString() = "$source:$label"
}

/** A file of the vendored corpora. */
internal class CorpusFile(val name: String, val bytes: ByteArray) {
    fun readBytes() = bytes
    fun readText() = bytes.decodeToString()
}

/**
 * The third-party corpora, vendored as `nameCorpora/corpora.tar.gz` in the jvmTest resources (pinned commits,
 * Apache-2.0; see the README next to it). `./gradlew :indispensable:refreshNameCorpora` regenerates the tarball.
 */
internal object Corpora {
    /** Every regular file of the tarball, by path. Reads ustar headers and GNU `@LongLink` entries, as Gradle writes them. */
    private val files: Map<String, ByteArray> by lazy {
        val data = Corpora::class.java.getResourceAsStream("/nameCorpora/corpora.tar.gz")
            .let { requireNotNull(it) { "nameCorpora/corpora.tar.gz is missing from the jvmTest resources" } }
            .use { GZIPInputStream(it).readBytes() }
        fun field(header: ByteArray, offset: Int, length: Int) =
            header.copyOfRange(offset, offset + length).takeWhile { it != 0.toByte() }.toByteArray().decodeToString()
        buildMap {
            var position = 0
            var longName: String? = null
            while (position + 512 <= data.size) {
                val header = data.copyOfRange(position, position + 512)
                if (header.all { it == 0.toByte() }) break
                val size = field(header, 124, 12).trim().ifEmpty { "0" }.toInt(8)
                val content = data.copyOfRange(position + 512, position + 512 + size)
                val name = longName ?: field(header, 0, 100).let { n -> field(header, 345, 155).let { p -> if (p.isEmpty()) n else "$p/$n" } }
                longName = null
                when (header[156].toInt().toChar()) {
                    'L' -> longName = content.takeWhile { it != 0.toByte() }.toByteArray().decodeToString()
                    '0', '\u0000' -> put(name, content)
                }
                position += 512 + (size + 511) / 512 * 512
            }
        }
    }

    /** The files directly inside [path], sorted by name. */
    private fun dir(path: String): List<CorpusFile> = files.entries
        .filter { (name, _) -> name.startsWith("$path/") && '/' !in name.removePrefix("$path/") }
        .map { (name, bytes) -> CorpusFile(name.substringAfterLast('/'), bytes) }
        .sortedBy { it.name }

    /** BoringSSL's hand-written name vectors (`pki/testdata/verify_name_match_unittest/names`), keyed by file stem. */
    val boringSslVectors: Map<String, NameSample> by lazy {
        dir("boringssl/pki/testdata/verify_name_match_unittest/names").associate { f ->
            val pem = f.readText().substringAfter("-----BEGIN NAME-----").substringBefore("-----END NAME-----")
            val stem = f.name.removeSuffix(".pem")
            stem to NameSample("boringssl-vectors", stem, Base64.getMimeDecoder().decode(pem))
        }
    }

    /**
     * Inputs of BoringSSL's two-name fuzzers. The checked-in seeds carry a little-endian 16-bit length prefix; the
     * current harness reads the length from the end (libFuzzer's `FuzzedDataProvider`). We take whichever split
     * yields two well-formed DER elements, and the `FuzzedDataProvider` split otherwise.
     */
    fun boringSslPairs(fuzzer: String): List<Pair<NameSample, NameSample>> = dir("boringssl/fuzz/${fuzzer}_corpus").map { f ->
        val data = f.readBytes()
        val (a, b) = listOfNotNull(legacySplit(data), fuzzedDataProviderSplit(data))
            .firstOrNull { (a, b) -> runCatching { Asn1Element.parse(a); Asn1Element.parse(b) }.isSuccess }
            ?: fuzzedDataProviderSplit(data)
        NameSample(fuzzer, "${f.name.take(10)}#1", a) to NameSample(fuzzer, "${f.name.take(10)}#2", b)
    }

    private fun legacySplit(data: ByteArray): Pair<ByteArray, ByteArray>? {
        if (data.size < 2) return null
        val n = (data[0].toInt() and 0xFF) or ((data[1].toInt() and 0xFF) shl 8)
        if (n > data.size - 2) return null
        return data.copyOfRange(2, 2 + n) to data.copyOfRange(2 + n, data.size)
    }

    /** `ConsumeIntegral<uint16_t>` takes bytes from the end, the last one most significant. */
    private fun fuzzedDataProviderSplit(data: ByteArray): Pair<ByteArray, ByteArray> {
        var remaining = data.size
        var size = 0
        repeat(2) { if (remaining > 0) size = (size shl 8) or (data[--remaining].toInt() and 0xFF) }
        val first = minOf(size, remaining)
        return data.copyOfRange(0, first) to data.copyOfRange(first, remaining)
    }

    /** Single names fed to BoringSSL's `NormalizeName` fuzzer. */
    val boringSslNormalizeInputs: List<NameSample> by lazy {
        dir("boringssl/fuzz/verify_name_match_normalizename_fuzzer_corpus").map { NameSample("normalizename", it.name.take(10), it.readBytes()) }
    }

    /** Issuer and subject of every corpus input that starts with a certificate (BoringSSL cert_corpus, OpenSSL x509). */
    val certificateNames: List<NameSample> by lazy {
        listOf("boringssl/fuzz/cert_corpus" to "boringssl-certs", "openssl-fuzz-corpora/x509" to "openssl-x509").flatMap { (path, source) ->
            dir(path).flatMap { f -> certificateNames(f.readBytes()).map { (role, der) -> NameSample(source, "${f.name.take(10)}/$role", der) } }
        }
    }

    /**
     * Walks `Certificate ::= SEQUENCE { tbs SEQUENCE { [0] version?, serial, sigAlg, issuer, validity, subject, … } … }`.
     * Fuzzer inputs may carry trailing data after the certificate; awesn1 must accept the certificate itself.
     */
    private fun certificateNames(input: ByteArray): List<Pair<String, ByteArray>> = runCatching {
        val certificate = Asn1Element.parseFirst(input).first as Asn1Structure
        val tbs = certificate.children.first() as Asn1Structure
        val fields = tbs.children.let { if (it.first().tag.tagClass == TagClass.CONTEXT_SPECIFIC && it.first().tag.tagValue == 0uL) it.drop(1) else it }
        listOf("issuer" to fields[2], "subject" to fields[4])
            .filter { it.second.tag == Asn1Element.Tag.SEQUENCE }
            .map { (role, element) -> role to element.derEncoded }
    }.getOrDefault(emptyList())
}

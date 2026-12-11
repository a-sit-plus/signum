package at.asitplus.signum.indispensable.pki.nameprep

/**
 * Unicode 3.2 character data, parsed directly from `UnicodeData-3.2.0.txt` and
 * `CompositionExclusions-3.2.0.txt`, and a Normalization Form KC built on it (UAX #15).
 *
 * RFC 4518 Section 2 fixes the repertoire of LDAP string preparation at Unicode 3.2, so the reference
 * implementation must not use the JVM's (newer) `java.text.Normalizer`.
 */
internal object Unicode32 {

    internal fun resourceLines(name: String): List<String> =
        (Unicode32::class.java.getResourceAsStream("/rfc4518/$name") ?: error("missing resource rfc4518/$name"))
            .bufferedReader(Charsets.UTF_8).readLines()

    private class CharData(val category: String, val ccc: Int, val decomposition: IntArray?, val compatibility: Boolean)

    private val data: Map<Int, CharData>

    /** Code point ranges given as `<…, First>` / `<…, Last>` pairs. They carry no decompositions. */
    private val ranges: List<Pair<IntRange, String>>

    init {
        val map = HashMap<Int, CharData>(16_384)
        val rangeList = mutableListOf<Pair<IntRange, String>>()
        var rangeStart: Int? = null
        for (line in resourceLines("UnicodeData-3.2.0.txt")) {
            if (line.isBlank()) continue
            val f = line.split(';')
            val cp = f[0].toInt(16)
            val name = f[1]
            val category = f[2]
            when {
                name.endsWith(", First>") -> { rangeStart = cp; continue }
                name.endsWith(", Last>") -> { rangeList += (rangeStart!!..cp) to category; rangeStart = null; continue }
            }
            val decompositionField = f[5].trim()
            val compatibility = decompositionField.startsWith("<")
            val decomposition = decompositionField.substringAfter('>').trim().takeIf { it.isNotEmpty() }
                ?.split(' ')?.map { it.toInt(16) }?.toIntArray()
            map[cp] = CharData(category, f[3].toInt(), decomposition, compatibility)
        }
        data = map
        ranges = rangeList
    }

    /** General category in Unicode 3.2, or `null` for an unassigned code point. */
    fun generalCategory(cp: Int): String? =
        data[cp]?.category ?: ranges.firstOrNull { cp in it.first }?.second

    fun isCombiningMark(cp: Int): Boolean = generalCategory(cp).let { it == "Mn" || it == "Mc" || it == "Me" }

    fun combiningClass(cp: Int): Int = data[cp]?.ccc ?: 0

    // Hangul syllables are decomposed and composed algorithmically (Unicode 3.2, Section 3.12).
    private const val S_BASE = 0xAC00
    private const val L_BASE = 0x1100
    private const val V_BASE = 0x1161
    private const val T_BASE = 0x11A7
    private const val L_COUNT = 19
    private const val V_COUNT = 21
    private const val T_COUNT = 28
    private const val N_COUNT = V_COUNT * T_COUNT
    private const val S_COUNT = L_COUNT * N_COUNT

    /**
     * Primary composites: characters with a canonical two-character decomposition that are not fully excluded
     * from composition. Full exclusion is the exclusions file plus singletons plus non-starter decompositions.
     */
    private val composition: Map<Long, Int> = run {
        val excluded = resourceLines("CompositionExclusions-3.2.0.txt")
            .map { it.substringBefore('#').trim() }
            .filter { it.isNotEmpty() }
            .map { it.toInt(16) }
            .toSet()
        buildMap {
            for ((cp, d) in data) {
                val decomposition = d.decomposition ?: continue
                if (d.compatibility || decomposition.size != 2) continue
                if (cp in excluded) continue
                if (d.ccc != 0 || combiningClass(decomposition[0]) != 0) continue
                put(pairKey(decomposition[0], decomposition[1]), cp)
            }
        }
    }

    private fun pairKey(first: Int, second: Int) = (first.toLong() shl 21) or second.toLong()

    private fun decompose(cp: Int, out: MutableList<Int>, compatibility: Boolean) {
        val sIndex = cp - S_BASE
        if (sIndex in 0 until S_COUNT) {
            out += L_BASE + sIndex / N_COUNT
            out += V_BASE + (sIndex % N_COUNT) / T_COUNT
            val t = T_BASE + sIndex % T_COUNT
            if (t != T_BASE) out += t
            return
        }
        val d = data[cp]
        val decomposition = d?.decomposition
        if (decomposition == null || (d.compatibility && !compatibility)) {
            out += cp
            return
        }
        decomposition.forEach { decompose(it, out, compatibility) }
    }

    private fun canonicalOrder(cps: MutableList<Int>) {
        // Stable bubble sort of each run of non-starters by combining class.
        var i = 1
        while (i < cps.size) {
            val ccc = combiningClass(cps[i])
            if (ccc != 0 && i > 0 && combiningClass(cps[i - 1]) > ccc) {
                val tmp = cps[i]; cps[i] = cps[i - 1]; cps[i - 1] = tmp
                i = maxOf(1, i - 1)
            } else i++
        }
    }

    private fun composePair(first: Int, second: Int): Int? {
        val lIndex = first - L_BASE
        if (lIndex in 0 until L_COUNT) {
            val vIndex = second - V_BASE
            if (vIndex in 0 until V_COUNT) return S_BASE + (lIndex * V_COUNT + vIndex) * T_COUNT
        }
        val sIndex = first - S_BASE
        if (sIndex in 0 until S_COUNT && sIndex % T_COUNT == 0) {
            val tIndex = second - T_BASE
            if (tIndex in 1 until T_COUNT) return first + tIndex
        }
        return composition[pairKey(first, second)]
    }

    private fun compose(cps: List<Int>): List<Int> {
        if (cps.isEmpty()) return cps
        val out = cps.toMutableList()
        var starterPos = 0
        var starter = out[0]
        var lastClass = combiningClass(starter).let { if (it != 0) 256 else 0 }
        var compPos = 1
        for (decompPos in 1 until cps.size) {
            val ch = cps[decompPos]
            val chClass = combiningClass(ch)
            val composite = composePair(starter, ch)
            if (composite != null && (lastClass < chClass || lastClass == 0)) {
                out[starterPos] = composite
                starter = composite
            } else {
                if (chClass == 0) {
                    starterPos = compPos
                    starter = ch
                }
                lastClass = chClass
                out[compPos++] = ch
            }
        }
        return out.subList(0, compPos)
    }

    fun nfkc(cps: List<Int>): List<Int> {
        val decomposed = ArrayList<Int>(cps.size * 2)
        cps.forEach { decompose(it, decomposed, compatibility = true) }
        canonicalOrder(decomposed)
        return compose(decomposed)
    }

    fun nfd(cps: List<Int>): List<Int> {
        val decomposed = ArrayList<Int>(cps.size * 2)
        cps.forEach { decompose(it, decomposed, compatibility = false) }
        canonicalOrder(decomposed)
        return decomposed
    }

    fun nfc(cps: List<Int>): List<Int> = compose(nfd(cps))

    fun nfkd(cps: List<Int>): List<Int> {
        val decomposed = ArrayList<Int>(cps.size * 2)
        cps.forEach { decompose(it, decomposed, compatibility = true) }
        canonicalOrder(decomposed)
        return decomposed
    }
}

internal fun String.codePointList(): List<Int> = codePoints().toArray().toList()

internal fun List<Int>.codePointString(): String = buildString { this@codePointString.forEach { appendCodePoint(it) } }

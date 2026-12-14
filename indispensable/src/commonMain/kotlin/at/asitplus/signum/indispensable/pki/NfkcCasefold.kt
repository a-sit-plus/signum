package at.asitplus.signum.indispensable.pki

/**
 * `toNFKC_Casefold` over the Unicode 17.0.0 tables of [UnicodeTables]: every code point is replaced by its
 * `NFKC_Casefold` mapping (UAX #44, published in DerivedNormalizationProps.txt), then the text is normalized to NFC
 * (UAX #15). The mapping combines NFKC, full case folding and the removal of default-ignorable code points, repeated
 * until stable, so the result is case-folded NFKC.
 */
internal object NfkcCasefold {
    private val mappings by lazy { CodePointMap(records(UnicodeTables.casefold)) }
    private val removed by lazy { CodePointRanges(records(UnicodeTables.casefoldRemoved)) }
    private val decompositions by lazy { CodePointMap(records(UnicodeTables.decompositions)) }

    /** `first` to the pairs `second composite` it composes with. */
    private val compositions by lazy { CodePointMap(records(UnicodeTables.compositions)) }
    private val combiningClasses by lazy { CodePointMap(records(UnicodeTables.combiningClasses)) }

    fun apply(input: IntList): IntList {
        val mapped = IntList(input.size + 4)
        for (i in 0 until input.size) {
            val cp = input[i]
            if (cp in removed) continue
            val mapping = mappings[cp]
            if (mapping == null) mapped.add(cp) else mapping.forEach(mapped::add)
        }
        return nfc(mapped)
    }

    // Hangul syllables (Unicode Section 3.12) compose and decompose algorithmically.
    private const val S_BASE = 0xAC00
    private const val L_BASE = 0x1100
    private const val V_BASE = 0x1161
    private const val T_BASE = 0x11A7
    private const val L_COUNT = 19
    private const val V_COUNT = 21
    private const val T_COUNT = 28
    private const val N_COUNT = V_COUNT * T_COUNT
    private const val S_COUNT = L_COUNT * N_COUNT

    fun nfc(input: IntList): IntList {
        val decomposed = IntList(input.size + 4)
        for (i in 0 until input.size) decompose(input[i], decomposed)
        canonicalOrder(decomposed)
        return compose(decomposed)
    }

    private fun combiningClass(cp: Int) = combiningClasses[cp]?.first() ?: 0

    private fun decompose(cp: Int, out: IntList) {
        val sIndex = cp - S_BASE
        if (sIndex in 0 until S_COUNT) {
            out.add(L_BASE + sIndex / N_COUNT)
            out.add(V_BASE + (sIndex % N_COUNT) / T_COUNT)
            val t = T_BASE + sIndex % T_COUNT
            if (t != T_BASE) out.add(t)
            return
        }
        val decomposition = decompositions[cp]
        if (decomposition == null) out.add(cp) else decomposition.forEach(out::add)
    }

    /**
     * Stable sort of every run of non-starters by combining class (Unicode canonical ordering). The stdlib sort takes
     * O(n log n) per run; swapping neighbours would take O(n²), which a long run of marks turns into a denial of service.
     */
    private fun canonicalOrder(cps: IntList) {
        var start = 0
        while (start < cps.size) {
            if (combiningClass(cps[start]) == 0) { start++; continue }
            var end = start + 1
            while (end < cps.size && combiningClass(cps[end]) != 0) end++
            if (end - start > 1) (start until end).map { cps[it] }.sortedBy { combiningClass(it) }
                .forEachIndexed { offset, cp -> cps[start + offset] = cp }
            start = end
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
        val pairs = compositions[first] ?: return null
        for (i in pairs.indices step 2) if (pairs[i] == second) return pairs[i + 1]
        return null
    }

    /** The canonical composition algorithm (UAX #15), on a canonically ordered decomposition. */
    private fun compose(cps: IntList): IntList {
        if (cps.size == 0) return cps
        var starterPos = 0
        var starter = cps[0]
        var lastClass = if (combiningClass(starter) != 0) 256 else 0
        var compPos = 1
        for (decompPos in 1 until cps.size) {
            val ch = cps[decompPos]
            val chClass = combiningClass(ch)
            val composite = composePair(starter, ch)
            if (composite != null && (lastClass < chClass || lastClass == 0)) {
                cps[starterPos] = composite
                starter = composite
            } else {
                if (chClass == 0) {
                    starterPos = compPos
                    starter = ch
                }
                lastClass = chClass
                cps[compPos++] = ch
            }
        }
        cps.truncate(compPos)
        return cps
    }
}

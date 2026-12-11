package at.asitplus.signum.indispensable.pki.nameprep

import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe

/*
 * Checks the part of the oracle that is not ICU's: insignificant space handling (RFC 4518 Section 2.6.1).
 * Steps 2 to 4 are ICU4J's RFC4518_LDAP_CI profile and are not re-tested here.
 */

val OracleTest by matrixSuite {

    "insignificant space handling follows RFC 4518 Section 2.6.1" - {
        val cases = listOf(
            "foo bar  " to " foo  bar ", // the RFC's own example
            "" to "  ",
            "   " to "  ",
            "a" to " a ",
            " a　 b\t" to " a  b ", // IDEOGRAPHIC SPACE and TAB map to SPACE first
            "a ́" to " a ́ ", // a SPACE followed by a combining mark is no space
        )
        data("input", cases, nameFn = { (input, _) -> input.codePointList().hex().ifEmpty { "empty" } }) test { (input, expected) ->
            Rfc4518Oracle.prepare(input)?.codePointList()?.hex() shouldBe expected.codePointList().hex()
        }
    }

    "the REPLACEMENT CHARACTER makes a value Undefined, although ICU passes it through" {
        Rfc4518Oracle.prepare("a�") shouldBe null
    }
}

package at.asitplus.signum.examples.core

import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe

/**
 * Infrastructure probe for the documentation example wiring (DOCS_MIGRATION_PLAN.md §3.3, Gate G0).
 * Proves that docs mode selects suites in `at.asitplus.signum.examples` on JVM, iOS simulator and pixelAVD.
 * Removed at Gate G2, once real examples exist.
 */
val InfraProbeExample by testSuite {
    test("docs-mode probe") {
        // --8<-- [start:core-infra-probe]
        val greeting = "Signum".encodeToByteArray()
        // --8<-- [end:core-infra-probe]
        greeting.size shouldBe 6
    }
}

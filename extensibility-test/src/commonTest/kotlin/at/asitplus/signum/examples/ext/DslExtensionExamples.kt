package at.asitplus.signum.examples.ext

import at.asitplus.signum.dsl.DSL
import at.asitplus.signum.dsl.EphemeralSignerConfiguration
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe

// --8<-- [start:ext-dsl]
class DemoKeyConfiguration : EphemeralSignerConfiguration.AlgorithmSpecific() { /* (1)! */
    var sizeBits: Int = 256
}

class DemoOtherConfiguration : EphemeralSignerConfiguration.AlgorithmSpecific()

val EphemeralSignerConfiguration.demoKey get() = /* (2)! */
    _algSpecific.defaultOption("DEMO_KEY", ::DemoKeyConfiguration)

val EphemeralSignerConfiguration.demoOther get() =
    _algSpecific.option("DEMO_OTHER", ::DemoOtherConfiguration) /* (3)! */
// --8<-- [end:ext-dsl]

val DslExtensionExamples by testSuite {
    test("ext-dsl: defaults, explicit configuration and a competing option") {
        // --8<-- [start:ext-dsl-use]
        val untouched = DSL.options(EphemeralSignerConfiguration().demoKey) /* (1)! */

        val configured = DSL.options(EphemeralSignerConfiguration().apply { demoKey { sizeBits = 512 } }.demoKey)

        val competing = EphemeralSignerConfiguration().apply { demoOther {} }
        val declined = DSL.options(competing.demoKey) /* (2)! */
        // --8<-- [end:ext-dsl-use]
        untouched?.sizeBits shouldBe 256
        configured?.sizeBits shouldBe 512
        declined shouldBe null
        (DSL.options(competing.demoOther) != null) shouldBe true
        DSL.options(EphemeralSignerConfiguration().demoOther) shouldBe null
    }
}

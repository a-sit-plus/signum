package at.asitplus.signum.examples.ext

import at.asitplus.signum.dsl.DSL
import at.asitplus.signum.dsl.EphemeralSignerConfiguration
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe

// --8<-- [start:ext-dsl]
/* (1)! */ class DemoKeyConfiguration : EphemeralSignerConfiguration.AlgorithmSpecific() {
        var sizeBits: Int = 256
    }

    class DemoOtherConfiguration : EphemeralSignerConfiguration.AlgorithmSpecific()

/* (2)! */ val EphemeralSignerConfiguration.demoKey get() =
        _algSpecific.defaultOption("DEMO_KEY", ::DemoKeyConfiguration)

    val EphemeralSignerConfiguration.demoOther get() =
    /* (3)! */ _algSpecific.option("DEMO_OTHER", ::DemoOtherConfiguration)
// --8<-- [end:ext-dsl]

val DslExtensionExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    "The default demoKey option" - {
        "applies its defaults, takes explicit configuration and yields to a competing option" {
            // --8<-- [start:ext-dsl-use]
        /* (1)! */ val untouched = DSL.options(EphemeralSignerConfiguration().demoKey)

            val configured = DSL.options(EphemeralSignerConfiguration().apply { demoKey { sizeBits = 512 } }.demoKey)

            val competing = EphemeralSignerConfiguration().apply { demoOther {} }
        /* (2)! */ val declined = DSL.options(competing.demoKey)
            // --8<-- [end:ext-dsl-use]
            untouched?.sizeBits shouldBe 256
            configured?.sizeBits shouldBe 512
            declined shouldBe null
        }
    }

    "The competing demoOther option" - {
        "is set once configured" {
            val competing = EphemeralSignerConfiguration().apply { demoOther {} }
            (DSL.options(competing.demoOther) != null) shouldBe true
        }
        "is absent when not configured" {
            DSL.options(EphemeralSignerConfiguration().demoOther) shouldBe null
        }
    }
}

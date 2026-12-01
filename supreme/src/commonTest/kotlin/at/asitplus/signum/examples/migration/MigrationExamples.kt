package at.asitplus.signum.examples.migration

import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.WellKnownDigest
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.Signer
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.shouldBe

val MigrationExamples by testSuite {
    test("migration-renames") {
        // --8<-- [start:migration-renames]
        /* (1)! */ val publicKey: EcdsaPublicKey = Signer.Ephemeral { ec { } }.publicKey as EcdsaPublicKey
        /* (2)! */ val algorithm: SignatureAlgorithm = EcdsaAlgorithm.withSHA256
        // --8<-- [end:migration-renames]
        publicKey.curve shouldBe ECCurve.SECP_256_R_1
        algorithm
    }

    test("migration-ephemeralkey") {
        // --8<-- [start:migration-ephemeralkey]
        /* (1)! */ val sha256Signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1; digest = Digest.SHA256 } }
        /* (2)! */ val sha384Signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1; digest = Digest.SHA384 } }
        // --8<-- [end:migration-ephemeralkey]
        sha256Signer.signatureAlgorithm.equalsCryptographically(EcdsaAlgorithm.withSHA256) shouldBe true
        sha384Signer.signatureAlgorithm.equalsCryptographically(EcdsaAlgorithm.withSHA384) shouldBe true
        (sha256Signer.publicKey == sha384Signer.publicKey) shouldBe false
    }

    test("migration-algorithms") {
        // --8<-- [start:migration-algorithms]
        /* (1)! */ val digests = WellKnownDigest.entries
        /* (2)! */ val curve = ECCurve.SECP_256_R_1
        /* (3)! */ val builtInP256 = curve === ECCurve.SECP_256_R_1
        /* (4)! */ val algorithm = EcdsaAlgorithm(Digest.SHA256)
        // --8<-- [end:migration-algorithms]
        digests shouldContain WellKnownDigest.SHA256
        builtInP256 shouldBe true
        algorithm shouldBe EcdsaAlgorithm.withSHA256
    }
}

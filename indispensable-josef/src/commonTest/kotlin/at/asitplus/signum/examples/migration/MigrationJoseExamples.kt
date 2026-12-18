package at.asitplus.signum.examples.migration

import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.examples.josef.AppClaims
import at.asitplus.signum.examples.josef.AppHeader
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.JwsSigner
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.josef.jsonWebKey
import at.asitplus.signum.indispensable.josef.jwkId
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe

private fun migrationHeader() =
    AppHeader(algorithm = JwsAlgorithm.Signature.ES256, keyId = "key-1", type = "JWT", tenant = "acme")

private fun migrationClaims() = AppClaims(issuer = "https://issuer.example", subject = "alice")

/** The compact JWS of the signing example, parsed back. */
private suspend fun parsedCompact(): JwsCompact<AppHeader, AppClaims> =
    JwsCompact(JwsSigner(listOf(Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } })).signCompact(migrationHeader(), migrationClaims()).toString())

/*
 * Current counterparts of the legacy JOSE examples (`docs/migration-legacy/.../josef/LegacyJoseExamples.kt`),
 * used by `migration.md`. `AppHeader` and `AppClaims` are the application types of the JOSE module page.
 */
val MigrationJoseExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Signum.installSupreme()

    "An application header carries its key ID" {
        // --8<-- [start:migration-jws-header]
    /* (1)! */ val header = AppHeader(
            algorithm = JwsAlgorithm.Signature.ES256,
            keyId = "key-1",
            type = "JWT",
        /* (2)! */ tenant = "acme",
        )
        // --8<-- [end:migration-jws-header]
        header.keyId shouldBe "key-1"
    }

    "JWT claims round-trip through JSON" {
        // --8<-- [start:migration-jwt]
    /* (1)! */ val claims = AppClaims(issuer = "https://issuer.example", subject = "alice")
    /* (2)! */ val json = joseCompliantSerializer.encodeToString(claims)
    /* (3)! */ val parsed: AppClaims = joseCompliantSerializer.decodeFromString(json)
        // --8<-- [end:migration-jwt]
        parsed shouldBe claims
    }

    "A compact JWS parsed from its serialization" - {
        "carries the signed key ID and subject" {
            val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }
            val header = migrationHeader()
            val claims = migrationClaims()

            // --8<-- [start:migration-jws-sign]
        /* (1)! */ val jwsSigner = JwsSigner(listOf(signer))
        /* (2)! */ val jws: JwsCompact<AppHeader, AppClaims> = jwsSigner.signCompact(
                protectedHeader = header,
                payload = claims,
            )
        /* (3)! */ val compact: String = jws.toString()
            // --8<-- [end:migration-jws-sign]

            // --8<-- [start:migration-jws-parse]
        /* (1)! */ val received: JwsCompact<AppHeader, AppClaims> = JwsCompact(compact)
        /* (2)! */ val keyId = received.header.keyId
        /* (3)! */ val subject = received.payload.subject
            // --8<-- [end:migration-jws-parse]
            keyId shouldBe "key-1"
            subject shouldBe "alice"
        }
        "carries the signed tenant" { parsedCompact().header.tenant shouldBe "acme" }
    }

    "A JWK converts back to the same public key with its key ID" {
        val publicKey: PublicKey = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }.publicKey

        // --8<-- [start:migration-jwk]
    /* (1)! */ val jwk: JsonWebKey = publicKey.jsonWebKey.copy(keyId = "signing-key-1")
    /* (2)! */ val restored: PublicKey = jwk.toPublicKey()
    /* (3)! */ val keyId: String? = restored.jwkId
        // --8<-- [end:migration-jwk]
        restored shouldBe publicKey
        keyId shouldBe "signing-key-1"
    }
}

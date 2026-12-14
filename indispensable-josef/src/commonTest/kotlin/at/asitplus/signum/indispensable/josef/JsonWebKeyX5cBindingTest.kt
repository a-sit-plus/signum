package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

/**
 * RFC 7517 Section 4.7: "The key in the first certificate MUST match the public key represented by other members of the
 * JWK." Otherwise, validating the chain would vouch for a key that the JWK does not carry.
 */
val JsonWebKeyX5cBindingTest by matrixSuite {
    // Leaf: a public RSA-2048 certificate (from indispensable-pkix GeneralNameDecodingTest), x5c is standard base64.
    val rsaCertificate =
        "MIIDDjCCAfagAwIBAgITBmkNiyOeghKn10MwmYC7ggPHDjANBgkqhkiG9w0BAQUFADAPMQ0wCwYDVQQKDARQeUNBMB4XDTE1MDQyMDEzMzgxOFoX" +
            "DTE2MDQxOTEzMzgxOFowDzENMAsGA1UECgwEUHlDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALKXpkqcSgZeT5NpvKzMdbVy2zJZ" +
            "UaCqF6ghWHAEhebCl9FgS7CY/RcBjZj2lPS6Xep614zDQbV17q2WliZNJH7s3Q3tq7mhlYDsScd5cZPyM/p+0dCzVTeUp0NE636TDzobcqRk6qWT" +
            "53vBgvWvS3RF4UfanUB+l6KwsD0YXOX82TmHIzX2CQApD9m7rTPvB4L5hbqo2lwlHzRZM3Ejh0X5vazBKU4nADS/ePY7KQjGM/UUD37Sm7ApxQa3" +
            "EaMx+QQvmWHC/J53wY1fOAAWj60baZ6+24/GZJzThXPdcFIB5Jh6+iFoPUr/iF8RN54C7pZJ3G1wV37zp1Dv/32FPqkCAwEAAaNjMGEwXwYDVR0R" +
            "BFgwVoEFZW1haWyBDWVtYWlsIDxlbWFpbD6BE2VtYWlsIDxlbWFpbEBlbWFpbD6BH2VtYWlsIDxlbWFpbEB4bi0tZW1sLXZsYTRjLmNvbT6BCG15" +
            "ZW1haWw6MA0GCSqGSIb3DQEBBQUAA4IBAQCeV4X93YQMWRZpSUdxDSFUpu3GOXvJeDB+rUWnTEoRohjWU3QO8qOVqS+WqkP1EkYSTJc4bs50NCIK" +
            "8QS1LJPt3jMfYDiVW0WP4sV57XzoLE6qtuaTKn0oAqz5Vn9c5LG5MTPcYlDEuGQet4DvqtF+oAqjOeAm/rELW22K/JxAR6nZT3wnH5WyaK7nQItR" +
            "LFarWRraA8q8sIOVs1HR+vubEYk/5u6n3AXmzxZztWLp5Ow0/8x6XU/IwJlqg+rjfDJeYJCW8p8G/lStcKSPsBvJC45fZFFI2oOUNs0J+FsKoCih" +
            "zN3ShbirxMbMY+HyZLL0a0t1JexOoqEvUORZXAFL"
    fun jwkWithX5c(members: String, x5c: String = rsaCertificate) =
        joseCompliantSerializer.decodeFromString(JsonWebKey.serializer(), """{$members,"x5c":["$x5c"]}""")
    // the P-256 base point G, unrelated to the certificate
    val foreignMembers = """"kty":"EC","crv":"P-256",""" +
        """"x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU""""

    "A JWK whose x5c leaf holds a different key does not convert to a public key" {
        shouldThrow<UnsupportedCryptoException> { jwkWithX5c(foreignMembers).toPublicKey() }
    }

    "A JWK whose x5c leaf does not parse does not convert to a public key" {
        shouldThrow<UnsupportedCryptoException> { jwkWithX5c(foreignMembers, x5c = "MAA=").toPublicKey() }
    }

    "A JWK whose x5c leaf holds its key converts to that key" {
        val leafKey = jwkWithX5c(foreignMembers).certificateChain!!.let(::CertificateChain).first().publicKey
        val jwk = leafKey.jsonWebKey.copy(certificateChain = jwkWithX5c(foreignMembers).certificateChain)
        jwk.toPublicKey() shouldBe leafKey
    }
}

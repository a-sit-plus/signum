package at.asitplus.signum.examples.core

/*
 * Fixed test vectors shared by the core documentation examples.
 * Everything below was produced once with OpenSSL for a throw-away P-256 key, so all examples are deterministic:
 *   openssl ecparam -name prime256v1 -genkey -noout      (SEC1)
 *   openssl pkcs8 -topk8 -nocrypt                        (PKCS#8)
 *   openssl req -new -x509 -subj "/CN=Signum Docs Example" / openssl req -new   (certificate / CSR, self-signed)
 *   openssl dgst -sha256 -sign                           (DER signature over `signedMessage`)
 */
internal object CoreExampleFixtures {

    val sec1PrivateKeyPem = """
        -----BEGIN EC PRIVATE KEY-----
        MHcCAQEEIGFyRX0SmF5d3zp/DJpC2anp1HDcW3ayJt3mmDOV4uxQoAoGCCqGSM49
        AwEHoUQDQgAEgjyXZYcEscy6lVaLJak6IHXlf93H0f6PjH/jTZ/NA+y6ezmZmnD1
        HryMwYxrBpjZY3KjDUzsz5US0x6LYCEpNQ==
        -----END EC PRIVATE KEY-----
    """.trimIndent()

    val pkcs8PrivateKeyPem = """
        -----BEGIN PRIVATE KEY-----
        MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgYXJFfRKYXl3fOn8M
        mkLZqenUcNxbdrIm3eaYM5Xi7FChRANCAASCPJdlhwSxzLqVVoslqTogdeV/3cfR
        /o+Mf+NNn80D7Lp7OZmacPUevIzBjGsGmNljcqMNTOzPlRLTHotgISk1
        -----END PRIVATE KEY-----
    """.trimIndent()

    val publicKeyPem = """
        -----BEGIN PUBLIC KEY-----
        MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgjyXZYcEscy6lVaLJak6IHXlf93H
        0f6PjH/jTZ/NA+y6ezmZmnD1HryMwYxrBpjZY3KjDUzsz5US0x6LYCEpNQ==
        -----END PUBLIC KEY-----
    """.trimIndent()

    val certificatePem = """
        -----BEGIN CERTIFICATE-----
        MIIBYDCCAQagAwIBAgICEmcwCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwTU2lnbnVt
        IERvY3MgRXhhbXBsZTAgFw0yNjExMzAyMDE3MzNaGA8yMTI2MTEwNjIwMTczM1ow
        HjEcMBoGA1UEAwwTU2lnbnVtIERvY3MgRXhhbXBsZTBZMBMGByqGSM49AgEGCCqG
        SM49AwEHA0IABII8l2WHBLHMupVWiyWpOiB15X/dx9H+j4x/402fzQPsuns5mZpw
        9R68jMGMawaY2WNyow1M7M+VEtMei2AhKTWjMjAwMB0GA1UdDgQWBBS9P9l8ukrG
        jqVG8q6zSI5nB8gjijAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUC
        IEYaUTt3AFEWHqbjOefASqnWLtm6jljwfC5F9VEurROAAiEA7xRzWjl00X1+iupv
        8gYoE/AzAPsT0ZYe5VkkUx9pM1g=
        -----END CERTIFICATE-----
    """.trimIndent()

    val csrPem = """
        -----BEGIN CERTIFICATE REQUEST-----
        MIHZMIGAAgEAMB4xHDAaBgNVBAMME1NpZ251bSBEb2NzIEV4YW1wbGUwWTATBgcq
        hkjOPQIBBggqhkjOPQMBBwNCAASCPJdlhwSxzLqVVoslqTogdeV/3cfR/o+Mf+NN
        n80D7Lp7OZmacPUevIzBjGsGmNljcqMNTOzPlRLTHotgISk1oAAwCgYIKoZIzj0E
        AwIDSAAwRQIhANK5U+bh9ol42j6ZXaKofc1WnKBtX2ildss7mB2QM9oRAiBQ4x5Y
        +vthqGQT+WaFVS6A2UKI66yTvdyXU6fd59Q4Vw==
        -----END CERTIFICATE REQUEST-----
    """.trimIndent()

    /** The message that was signed with [sec1PrivateKeyPem] (ECDSA with SHA-256). */
    val signedMessage = "Signum docs example message".encodeToByteArray()

    /** ECDSA-with-SHA-256 signature over [signedMessage] in DER (`ECDSA-Sig-Value`), as produced by OpenSSL and the JCA. */
    val signatureDerHex =
        "30460221009a2844b7d2e596f6e2fb91d0cbd84c7cda9e030d60de8eedb43450738ae936e4" +
            "02210083dd6ea3805bc9bc40b6ab8ba6c7c4f87ad894994157b24d5b47c3ce2edc84bc"
}

internal fun hexToBytes(hex: String): ByteArray =
    ByteArray(hex.length / 2) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

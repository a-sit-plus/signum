package at.asitplus.signum.examples.core

/*
 * Fixed test vectors shared by the core documentation examples.
 * Everything below was produced once with OpenSSL for a throw-away P-384 key, so all examples are deterministic:
 *   openssl ecparam -name secp384r1 -genkey -noout       (SEC1)
 *   openssl pkcs8 -topk8 -nocrypt                        (PKCS#8)
 *   openssl req -new -x509 -sha384 -subj "/CN=Signum Docs Example" -set_serial 4711 -days 36500
 *       -addext "basicConstraints=critical,CA:TRUE" / openssl req -new -sha384   (certificate / CSR, self-signed)
 *   openssl dgst -sha384 -sign                           (DER signature over `signedMessage`)
 */
internal object CoreExampleFixtures {

    val sec1PrivateKeyPem = """
        -----BEGIN EC PRIVATE KEY-----
        MIGkAgEBBDCZu+DlkIELtNV3rfUEM7KC/ier1RZFYFqxEnlabyfQ0+vhLadOR5+r
        EMExfoH/qGqgBwYFK4EEACKhZANiAAT9xhxik7tQC2nToHU+MqzKU7SObMaXk0qE
        wuNKHDhzVsVsPRS7E2Eyr4j+ClHQs/bCEfPeoMI2iPlYsG8dtuYR7TIAioDNNrg0
        pEISpsRUB8Yuut+1aN9TNyJ4eWakHyI=
        -----END EC PRIVATE KEY-----
    """.trimIndent()

    val pkcs8PrivateKeyPem = """
        -----BEGIN PRIVATE KEY-----
        MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDCZu+DlkIELtNV3rfUE
        M7KC/ier1RZFYFqxEnlabyfQ0+vhLadOR5+rEMExfoH/qGqhZANiAAT9xhxik7tQ
        C2nToHU+MqzKU7SObMaXk0qEwuNKHDhzVsVsPRS7E2Eyr4j+ClHQs/bCEfPeoMI2
        iPlYsG8dtuYR7TIAioDNNrg0pEISpsRUB8Yuut+1aN9TNyJ4eWakHyI=
        -----END PRIVATE KEY-----
    """.trimIndent()

    val publicKeyPem = """
        -----BEGIN PUBLIC KEY-----
        MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE/cYcYpO7UAtp06B1PjKsylO0jmzGl5NK
        hMLjShw4c1bFbD0UuxNhMq+I/gpR0LP2whHz3qDCNoj5WLBvHbbmEe0yAIqAzTa4
        NKRCEqbEVAfGLrrftWjfUzcieHlmpB8i
        -----END PUBLIC KEY-----
    """.trimIndent()

    val certificatePem = """
        -----BEGIN CERTIFICATE-----
        MIIBnDCCASOgAwIBAgICEmcwCgYIKoZIzj0EAwMwHjEcMBoGA1UEAwwTU2lnbnVt
        IERvY3MgRXhhbXBsZTAgFw0yNjEyMDcxMzM4MjhaGA8yMTI2MTExMzEzMzgyOFow
        HjEcMBoGA1UEAwwTU2lnbnVtIERvY3MgRXhhbXBsZTB2MBAGByqGSM49AgEGBSuB
        BAAiA2IABP3GHGKTu1ALadOgdT4yrMpTtI5sxpeTSoTC40ocOHNWxWw9FLsTYTKv
        iP4KUdCz9sIR896gwjaI+Viwbx225hHtMgCKgM02uDSkQhKmxFQHxi6637Vo31M3
        Inh5ZqQfIqMyMDAwHQYDVR0OBBYEFCHQjy+jP8cfRN7+F3f2y3miAy09MA8GA1Ud
        EwEB/wQFMAMBAf8wCgYIKoZIzj0EAwMDZwAwZAIwDuQ2fIn6hwUrLAYSVsFwB0N+
        OCif6amcaYbkEk9SDgmYSRcqNzsrTTlfOCCuKVS/AjBodhf4DLjNgCKX9bKB6JsA
        U9M3j7ZfZucPGRpG8wLR4JhLDRRYSS2nMfG7/PbrxRA=
        -----END CERTIFICATE-----
    """.trimIndent()

    val csrPem = """
        -----BEGIN CERTIFICATE REQUEST-----
        MIIBFjCBnQIBADAeMRwwGgYDVQQDDBNTaWdudW0gRG9jcyBFeGFtcGxlMHYwEAYH
        KoZIzj0CAQYFK4EEACIDYgAE/cYcYpO7UAtp06B1PjKsylO0jmzGl5NKhMLjShw4
        c1bFbD0UuxNhMq+I/gpR0LP2whHz3qDCNoj5WLBvHbbmEe0yAIqAzTa4NKRCEqbE
        VAfGLrrftWjfUzcieHlmpB8ioAAwCgYIKoZIzj0EAwMDaAAwZQIxAJQ0NCAfSEhA
        ZqMwY6+1ZrbkHFIp3i6napfndtLgGZtfTDTED7exXZZHPYMzGKVY0AIwAp6G0UcR
        7SUAY59wxBdu9R4m8rTj8kVZrBtsT5zeJnKeTIKxgka7c5akZWhkLa2x
        -----END CERTIFICATE REQUEST-----
    """.trimIndent()

    /** The message that was signed with [sec1PrivateKeyPem] (ECDSA with SHA-384). */
    val signedMessage = "Signum docs example message".encodeToByteArray()

    /** ECDSA-with-SHA-384 signature over [signedMessage] in DER (`ECDSA-Sig-Value`), as produced by OpenSSL and the JCA. */
    val signatureDerHex =
        "30650230714179ce42ff658602e3a5b75d50a279deb97256c569957cf4963f004c1f4b16b60a34d13f29df065e3e46c6d57a092" +
            "a02310085c12368af8edcf5608bc3e9647bde1305b607e01c83f18a77fc189232ac9337a7e338fa0f3c0a4ac37a1a49d42cae5e"
}

internal fun hexToBytes(hex: String): ByteArray =
    ByteArray(hex.length / 2) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

package at.asitplus.signum.supreme.sign

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.encoding.parse
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaAlgorithm.Parameters.PssPadded
import at.asitplus.signum.indispensable.sign.RsaAlgorithm.Parameters.PssPadded.MaskGenerationFunction.Pkcs1Mgf1
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import kotlin.io.encoding.Base64

/**
 * D-TRUST CA 1-21-2 2022, the CA that issued the certificate of issue #505.
 * Source: https://www.d-trust.net/cgi-bin/D-TRUST_CA_1-21-2_2022.crt
 */
private const val D_TRUST_CA = """
    MIIHOjCCBPKgAwIBAgIQaCdli1dz+KMbuyf3lty87DA9BgkqhkiG9w0BAQowMKAN
    MAsGCWCGSAFlAwQCA6EaMBgGCSqGSIb3DQEBCDALBglghkgBZQMEAgOiAwIBQDBF
    MQswCQYDVQQGEwJERTEVMBMGA1UEChMMRC1UcnVzdCBHbWJIMR8wHQYDVQQDExZE
    LVRSVVNUIFJvb3QgQ0EgMSAyMDIxMB4XDTIyMDgyMzA3MDc0N1oXDTM2MDIxNzA5
    Mzk1OVowXjELMAkGA1UEBhMCREUxFTATBgNVBAoTDEQtVHJ1c3QgR21iSDEfMB0G
    A1UEAxMWRC1UUlVTVCBDQSAxLTIxLTIgMjAyMjEXMBUGA1UEYRMOTlRSREUtSFJC
    NzQzNDYwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQCbvn4EmPDwGajo
    /jsAs2P2y3apBzJCaSVDKVPWohhNysOjiGxksY+FOpmUJJRqmAr9lNO6LwWo/65i
    Gj2DyQ3R5hKzJKBoMWQzXgHt/LJqEgzq0gDbE7zjrigDdtavHYY0jWMu9eI0Enpw
    m/vSbukSjEbBozkJXkU8l6Geea6qXR6YcbMimks1V5wBoldMD7JbzscwN3lQ6bTU
    Uv8ZX8eY9CmNMuvl3ZyeeCzJAlRMg79FolnxkfhcBGazzsDXxq6xlI68V22LQOG2
    tYmxcjG3S2aokrSvddRKHk17Y8SNBBhkFowMmmS8KWO3ehH0SGWJZUntlzMZ0KcP
    mTiC4VbKiIYCysPFFGdFCyufMczxqxgXC2FMaLIi+xg4G1eZUyV7a8NnfYqBDwdn
    3OgUkZ7nH1dCmfR0DF7/b4kNen8iuWaPGmX0w8ESnYBdZ49aFhG1UXy08Bo+fWvY
    o93ooBUH/SZu0NPHLpfkXobIWCPmn2g00DamXRO1msfdkWMAYHn6cRy2eDi84uzY
    QZ5i3K8/gvH7pzpvHmc8HucSZ6m9J+gKqUgjXsWDemlO8nJXwfzHMyOQhhy2XjJt
    4Bww4IPvgEcLrQ0J0E8gYOt05q0FaxYIKdAQDshrLrGKTcL4DSsvE7p0Qdu5X+T5
    beHiH9KWROu4Pwyn2Rt+IwenxT+rawIDAQABo4IBqzCCAacwHwYDVR0jBBgwFoAU
    VK4w45gcixPMbx7Y8ESmb+QFt/MwgY4GCCsGAQUFBwEBBIGBMH8wNgYIKwYBBQUH
    MAGGKmh0dHA6Ly9kdHItcm9vdC1jYS0xLTIwMjEub2NzcC5kLXRydXN0Lm5ldDBF
    BggrBgEFBQcwAoY5aHR0cDovL3d3dy5kLXRydXN0Lm5ldC9jZ2ktYmluL0QtVFJV
    U1RfUm9vdF9DQV8xXzIwMjEuY3J0MGgGA1UdIARhMF8wCQYHBACL7EABAzBSBgor
    BgEEAaU0AmQCMEQwQgYIKwYBBQUHAgEWNmh0dHA6Ly93d3cuZC10cnVzdC5uZXQv
    aW50ZXJuZXQvZmlsZXMvRC1UUlVTVF9UU1BTLnBkZjBGBgNVHR8EPzA9MDugOaA3
    hjVodHRwOi8vY3JsLmQtdHJ1c3QubmV0L2NybC9kLXRydXN0X3Jvb3RfY2FfMV8y
    MDIxLmNybDAdBgNVHQ4EFgQUHsyYCLdNSSufL1hgyFo5iiNiVjIwDgYDVR0PAQH/
    BAQDAgEGMBIGA1UdEwEB/wQIMAYBAf8CAQAwPQYJKoZIhvcNAQEKMDCgDTALBglg
    hkgBZQMEAgOhGjAYBgkqhkiG9w0BAQgwCwYJYIZIAWUDBAIDogMCAUADggIBADB/
    rqoA3qQNjKgo5CCoML7qKRYUnhd+Z9uZyzcEgPJhbXULUcp9IGzEaeVZOYAE7baM
    JQN6AHTFCj/Q0OMF2USwCyeA+sAS8agj0LKmoiSAkHUv1wPg2/C4yIrkyJBQZraP
    qtnqAvOwNAhawJVvu+Vsf5T/b2Ag72PmAi23I2gkoTEoe2SJjV5JYBi4c2TUNlyP
    CKGrh8hPYB1JPSa4WLwWpDbe08VKc4ODajGE86AJaDp4/BsgM45bZqEYsiZLw7NV
    ETBHWFz+MylTvZH6aP7ZOMCnn+m1jqlZ9JR+9rrv7/JPPXhcO8xIkYwyZWjtg/Q0
    nMwnNDN1GKjwyvipfE/C8kRxp6reYPUYy473iSXCFQQk+8XB/WT+la4Q3+Rne5Yl
    oFoqNR2OHloFGJJAURVN3kuCe90KtnEbrDEG4sUevVh8szjMRt7o1O/LTmsx3jhG
    /KGRXlMi05XmRlr2udeBfaY+pVuz4GZ9f3XhK/7fxGr4B863Jcvvd8Ae8iUrpqM4
    WiNwa02Wj5vFCQ4ruh7tFdUAfzQ6+70BRr6cc4+n+P6vo/97EzQ6LZ+9l2iD5a8S
    nBU7K5ou0CnXN/3TGCMQC7MHvkkwy1udNY9LlKZGPmMR9N+stLYF8ngZdbItdgqG
    Ah3p5ZI1zGAXVBW0yxUw9/w/fb+KjNknvjDD2naL
"""

/** The issuer of [D_TRUST_CA]. Source: http://www.d-trust.net/cgi-bin/D-TRUST_Root_CA_1_2021.crt */
private const val D_TRUST_ROOT = """
    MIIGezCCBDOgAwIBAgIQTmDKw6I5NNBapKAbVqz1NDA9BgkqhkiG9w0BAQowMKAN
    MAsGCWCGSAFlAwQCA6EaMBgGCSqGSIb3DQEBCDALBglghkgBZQMEAgOiAwIBQDBF
    MQswCQYDVQQGEwJERTEVMBMGA1UEChMMRC1UcnVzdCBHbWJIMR8wHQYDVQQDExZE
    LVRSVVNUIFJvb3QgQ0EgMSAyMDIxMB4XDTIxMDIxNzA5NDAwMFoXDTM2MDIxNzA5
    Mzk1OVowRTELMAkGA1UEBhMCREUxFTATBgNVBAoTDEQtVHJ1c3QgR21iSDEfMB0G
    A1UEAxMWRC1UUlVTVCBSb290IENBIDEgMjAyMTCCAiIwDQYJKoZIhvcNAQEBBQAD
    ggIPADCCAgoCggIBAL0zceKBgw+sEwyV1ziCpxg9lZgqZdV2eWTZg62T1IWszN8Z
    AELhbVCCThG12S3DycdGVh71NfOdDEUzFud2/kBeaJjR8OqQH93gtx94atX8lP+U
    gD0ZBamQV8vVijXHARzO3EIMSgjJfSeryxex7z1Qj7vonrz5H6I7//0dVwFAegCh
    m2Lgdnb9fwyjUKsu6PAGt+Qpsk+XF6MifH8/1lXDpRmO1FHDwEm8Hm6fo+BRvAFF
    FPMXaetR3I57f9GGPSNNaSowQ2JmUV2MHgWlMoOMg4SXfIGnHXcT9cBgzUZvJhGI
    79Q2h9zqXlh17yJtnID/0wzkUHBh26SEP/CyTa2OS8LYzvw8tPICYQG7kJMlDf5m
    adDh6fXWhqSDelPHTFoEAfLwHDrEy63AQIfwy1KKE8S/hpju9OmUEBWtl4dWO6ik
    Eute28/1CSouGlqgk4Vk/uT+yujbsGrjjZr6vQbb1Cnl96CJgtlrHlVitZ0qzADp
    x6zitpTQOw1EHDoJr6uyUkPw2H/E1sNN8hvP6RA7t4BIDEy+mVxxRTZeIgt/WG6r
    coE9Qfm38mnhp9TAoiPkFzil1vQyt/OKZ/8xvfm0JogV0s7iRaxdKOxcATXh2q2/
    uTipfHxcZEc7YzAKfnTTeLOhMBZdLKZL88hFM9OJL+4sNGvuv89vsNgdEnFvAgMB
    AAGjggEFMIIBATAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBRUrjDjmByLE8xv
    HtjwRKZv5AW38zAOBgNVHQ8BAf8EBAMCAQYwgb4GA1UdHwSBtjCBszA7oDmgN4Y1
    aHR0cDovL2NybC5kLXRydXN0Lm5ldC9jcmwvZC10cnVzdF9yb290X2NhXzFfMjAy
    MS5jcmwwdKByoHCGbmxkYXA6Ly9kaXJlY3RvcnkuZC10cnVzdC5uZXQvQ049RC1U
    UlVTVCUyMFJvb3QlMjBDQSUyMDElMjAyMDIxLE89RC1UcnVzdCUyMEdtYkgsQz1E
    RT9jZXJ0aWZpY2F0ZXJldm9jYXRpb25saXN0MD0GCSqGSIb3DQEBCjAwoA0wCwYJ
    YIZIAWUDBAIDoRowGAYJKoZIhvcNAQEIMAsGCWCGSAFlAwQCA6IDAgFAA4ICAQB7
    rTEftfXTtlpYqll4VZdcJC0RSE36arf7/yD9mg2PpMnQMuRCOEBPrKO0LbKlEfWi
    D9LSPd53HeLDOa8kaBdkemxplr7vKcXNzZFoPMvT5UhrJ0ZdscDgK4a//6RDoBDI
    th8bMZp4zmYwlyghyCrvIoHI7S+pwht6pyufMKV2XjYDQ/swW0aoQM99FfsCAjDA
    txOAiovXpmiejGqpM0iWIu35HZsBHCE9600MVu6L8kCzFSkRdb2AZxpeNSjKLM9H
    jBJ7oNJPq6Zsuno4sTbx0DsWA/0sPoNeYzvipMCExyAk0/OzQMfHFyQOf+R9oYsM
    6EmusfFbS6xxHdm0tIcOtYwyptzsrFb4Cb1lAuiasYGVu0ERQNxz1a/laMBYwCFx
    cssJPTPHF4pndH19IZhFEZggkekdERTmFw0xqVEAvKaBIinAwj27C6zrhf3aSx98
    Etl9vvhLj9f0rt6BEDQRewJuCOMmI8ONRAHeTiB74N1dWwtAB4WC6sf+9G6UC9y1
    /xVlL1YsMxew4jTsoSmhGv0PEPsEldSJAkDWYMc3lSrQG6FwbimXDwqTZh+QWhTi
    GOIYZ4euu8h2XOdhFPojUjPdC4KvIdb2sBH04Lc+tb+EWFoYfhNd44EerSNK/Slg
    hOyzAmH5K9WHiQSLxuZki8O3POzw4JGN+CbYjove0w==
"""

/** `AlgorithmIdentifier` of SHA-512 with absent parameters. */
private val sha512WithoutParameters = "300b0609608648016503040203".hexToByteArray()

/**
 * D-Trust omits the parameters of the hash algorithms inside RSASSA-PSS-params instead of writing NULL. RFC 4055
 * Section 2.1 requires accepting both (https://github.com/a-sit-plus/signum/issues/505).
 */
val DTrustCertificateTest by matrixSuite {
    val root = Certificate.fromAsn1(Base64.Mime.decode(D_TRUST_ROOT))

    data("certificate", listOf("CA" to D_TRUST_CA, "root" to D_TRUST_ROOT), nameFn = { it.first }) - { (_, encoded) ->
        val der = Base64.Mime.decode(encoded)
        val certificate = Certificate.fromAsn1(der)
        val parameters = (certificate.signatureAlgorithm as RsaAlgorithm).parameters as PssPadded

        "is signed with the default PSS algorithm for SHA-512" {
            certificate.signatureAlgorithm shouldBe RsaAlgorithm(PssPadded(Digest.SHA512))
        }
        "has absent hash parameters in both places" {
            parameters.digest.asn1.toDer() shouldBe sha512WithoutParameters
            (parameters.mgfAlgorithm as Pkcs1Mgf1).digest.asn1.toDer() shouldBe sha512WithoutParameters
        }
        "re-encodes byte for byte" {
            certificate.asn1.toDer() shouldBe der
        }
        "re-encodes its TBS certificate byte for byte" {
            val tbs = (Asn1Element.parse(der) as Asn1Sequence).children.first()
            certificate.tbsCertificate.asn1.toDer() shouldBe tbs.derEncoded
        }
        "verifies under the root's key" {
            certificate.signatureAlgorithm.verifierFor(root.publicKey)
                .verify(certificate.tbsCertificate.asn1.toDer(), certificate.signature) shouldBe SignatureVerifier.Success
        }
        "does not verify when its TBS certificate is modified" {
            val modified = certificate.tbsCertificate.asn1.toDer().also { it[it.lastIndex] = (it.last() + 1).toByte() }
            shouldThrow<InvalidSignature> {
                certificate.signatureAlgorithm.verifierFor(root.publicKey).verify(modified, certificate.signature)
            }
        }
    }
}

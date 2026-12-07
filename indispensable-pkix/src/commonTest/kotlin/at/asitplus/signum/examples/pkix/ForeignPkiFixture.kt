package at.asitplus.signum.examples.pkix

/**
 * A certificate chain issued by someone else (leaf first, then its issuer), used as a portable fixture by the
 * PKIX examples. It is copied byte for byte from `indispensable/src/jvmTest/resources/certs/xf-unknown-critical-ext.chain.pem`.
 *
 * The leaf carries a KeyUsage and an AuthorityKeyIdentifier extension, plus a critical extension with the OID
 * `2.5.29.15.9.9.9.9`, which no known type understands. The issuer is self-issued and carries SubjectKeyIdentifier,
 * AuthorityKeyIdentifier, BasicConstraints and KeyUsage.
 *
 * The leaf holds a P-256 key, signed with RSA by its issuer. Unlike the other examples, which use P-384, this chain is
 * someone else's: the point is to read what a third party issued, on whatever curve they chose.
 *
 * Deliberately not part of any included snippet region.
 */
internal val foreignChainPem = """
-----BEGIN CERTIFICATE-----
MIIDijCCAnKgAwIBAgIIAQFjqfCMZdYwDQYJKoZIhvcNAQELBQAwcTELMAkGA1UE
BhMCR0IxDzANBgNVBAgTBkxvbmRvbjEPMA0GA1UEBxMGTG9uZG9uMQ8wDQYDVQQK
EwZHb29nbGUxDDAKBgNVBAsTA0VuZzEhMB8GA1UEAxMYRmFrZUNlcnRpZmljYXRl
QXV0aG9yaXR5MB4XDTIzMDgxMTA2NDg0NloXDTI2MDQxMjA2NDg0NlowggEnMQsw
CQYDVQQGEwJVUzETMBEGA1UECAwKQ2FsaWZvcm5pYTEWMBQGA1UEBwwNTW91bnRh
aW4gVmlldzETMBEGA1UECgwKR29vZ2xlIEluYzEVMBMGA1UEAwwMKi5nb29nbGUu
Y29tMYGMMIGJBgNVBAQMgYFSRkM1MjgwIHM0LjIgJ0EgY2VydGlmaWNhdGUtdXNp
bmcgc3lzdGVtIE1VU1QgcmVqZWN0IHRoZSBjZXJ0aWZpY2F0ZSBpZiBpdCBlbmNv
dW50ZXJzIGEgY3JpdGljYWwgZXh0ZW5zaW9uIGl0IGRvZXMgbm90IHJlY29nbml6
ZScxMDAuBgNVBCoMJ1VucmVjb2duaXplZCBjcml0aWNhbCBleHRlbnNpb24gcHJl
c2VudDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABLrdrvPwAwPVXyJV4b8dFs3w
wB6EdvlwIjwasxr5SSTEoBQp9rGgLkuGO59x860UnvLRxKjYFEOKsOt4zjejJBCj
OTA3MA8GA1UdIwQIMAaABAECAwQwDwYDVR0PAQH/BAUDAweAgDATBgdVHQ8JCQkJ
AQH/BAUDAweAgDANBgkqhkiG9w0BAQsFAAOCAQEAxhWKPILCvb5WpfWS5kfRovvk
vdn2CQrTC4cY+md6PKCgQURAPvLABd1U/8jZ9XRVQQ/kE5KT3ihGuFnZ9C+Wd38X
UdmeGKoaeaE7ARX0+VM6xd+KWMLzERN+1hChSUBsl0+Fa1Kg3t1BhY80Sdcldctz
Eflj5iIV2IKPUJs0opLsVnlp0LrSq0cB/ECI7bF7pwdAsotVhIMmLDXPxpUw15oB
B3blaCNFgOL22DSMmJJfjRYhPSeD4pDe0MCJak/t7x5SD5Oq81xE4umhkif6FaFM
fmXKVuHl+LAy775u4I58iKhyPW0A/qvIT9c7cloUVO1rZ4Q6m+vD4lGh1U+PcQ==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIDpzCCAo+gAwIBAgIEBAbK/jANBgkqhkiG9w0BAQsFADBxMQswCQYDVQQGEwJH
QjEPMA0GA1UECBMGTG9uZG9uMQ8wDQYDVQQHEwZMb25kb24xDzANBgNVBAoTBkdv
b2dsZTEMMAoGA1UECxMDRW5nMSEwHwYDVQQDExhGYWtlQ2VydGlmaWNhdGVBdXRo
b3JpdHkwHhcNMjMxMDEwMDY0ODQwWhcNMjQxMDA5MDY0ODQwWjBxMQswCQYDVQQG
EwJHQjEPMA0GA1UECBMGTG9uZG9uMQ8wDQYDVQQHEwZMb25kb24xDzANBgNVBAoT
Bkdvb2dsZTEMMAoGA1UECxMDRW5nMSEwHwYDVQQDExhGYWtlQ2VydGlmaWNhdGVB
dXRob3JpdHkwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDWH5ATQjwc
3aEmsFpltt2PE/hb/Ff9RIaD5W6+Kbi29Q//H4YZFGbk8BVokVuD5yxPsF9aCGfz
T1YqdBtpl1r5Sn9A6BlfSguS6rVDN/zq3L7/OHFIBKF28nibyrxd3sd5wBH2X+AB
c6FU2rP2EeV2T+tCvWNukOH/M6fxkhITKrcJ9ZdFT36MCAsjklBxV/pXzAX3ZXBp
i/2pvYmHqgIlnadCONylUmGn5XY0h9gY/6PUASMBiPyhj1wcwguWgdBm0nwhJ51m
VezRTUs45xs9cbpKMiqkSuHR/kiPqnAfDawyf6KsZhiSCNIZfYZT7Mh4m4a5F2sn
/pZHFn6Kz6SbAgMBAAGjRzBFMA0GA1UdDgQGBAQBAgMEMA8GA1UdIwQIMAaABAEC
AwQwEgYDVR0TAQH/BAgwBgEB/wIBCjAPBgNVHQ8BAf8EBQMDB/+AMA0GCSqGSIb3
DQEBCwUAA4IBAQDKbgFp4SuOghVwFRAWI2f/gOBLIF1UQYzUGqfeVLZGS06xqqYO
lX+RH5RmeY+eG/AtuCi4vgn6f9h0W/0L68sjbs4qIK9t/fBDaaQ6ebzdN5c7s8L9
dX85XnCMHTa5h1zUZURVMwIL97xO/oSsDYF3fX3mU0QyDiA/FWmzvncI8Zu0iWAI
oF9O8CGwWVbU4/iFHCWjbEYjQfqpw88l7qqstW5DkM7P6+T6GGJxQQQ6BmYhh7dn
AS8U1xH6xGhV29ZI2sbbsNaWFlE6Z2Emaov8b1g7iQEEDmQ6xuV8KQ2Ykv9PQ/G1
u6S9IqrmGqWJpkkub533uSa6/rVveTz6aq7G
-----END CERTIFICATE-----
""".trimIndent()

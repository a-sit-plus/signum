package at.asitplus.signum.indispensable

import at.asitplus.signum.indispensable.sign.RsaPrivateKey
import at.asitplus.signum.indispensable.sign.RsaPublicKey
import com.ionspin.kotlin.bignum.integer.BigInteger

/** A 512-bit RSA test key (generated with OpenSSL), small enough to construct and check quickly. */
internal object RsaTestKey {
    private fun hex(s: String) = BigInteger.parseString(s, 16)

    val n = hex("b81d46ca2d4273639cec85705434624629df2d012671963b662ff9de28ffae8961abc56f1d51e4c69c3942351684e312020e69e7f71020a57beb3bd06b3a4267")
    val e = BigInteger(65537)
    val d = hex("23f08b160239bb7e916e5629f435f98d0ab566fa977f8abcf3989fe4ef09e20ed87ce738a0162cd238b968c193e2ec235069819f4554c9188b84c672ce52a2b9")
    val p = hex("dd346bdfba7a9465e1c00f9fa890b359ee2b5c8fed6f2b63dc565cf1c51bad5d")
    val q = hex("d51347eb7d8507e3e8c42103ad4c6a06b5add2842485b6ef86b39689ddfb2e93")
    val dp = hex("6f110520feb6d1901e3b9b1ca53c9271131efe88ddc4b5da9c2558e1a4007399")
    val dq = hex("c3ba0f61a18e96fde32e6e893b22ab6e786b30aad405c45268b10542a5977b63")
    val qi = hex("191c41348a0308bfd1f55a1e5c1e8d4ea1b8999da4f8a56e276184094d08e32d")

    val publicKey = RsaPublicKey(n, e)

    /** The private values, for checks that none of them leaks. */
    val secrets = listOf(d, p, q, dp, dq, qi)

    fun parameters(
        privateKey: BigInteger = d,
        otherPrimeInfos: List<RsaPrivateKey.PrimeInfo>? = null,
    ) = RsaPrivateKey.Parameters(publicKey, privateKey, p, q, dp, dq, qi, otherPrimeInfos)

    fun privateKey(
        privateKey: BigInteger = d,
        otherPrimeInfos: List<RsaPrivateKey.PrimeInfo>? = null,
    ) = RsaPrivateKey(parameters(privateKey, otherPrimeInfos))
}

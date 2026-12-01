@file:OptIn(SecretExposure::class, SignumInternals::class)

package at.asitplus.signum.spi.layer2

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Null
import at.asitplus.awesn1.Asn1OctetString
import at.asitplus.awesn1.Asn1String
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.Pkcs8PrivateKeyInfo
import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.crypto.X509SignatureValue
import at.asitplus.awesn1.crypto.pki.Pkcs10CsrAttribute
import at.asitplus.awesn1.crypto.pki.X500AttributeTypeAndValue
import at.asitplus.awesn1.crypto.pki.X509CertificateExtension
import at.asitplus.awesn1.crypto.pki.X509GeneralName
import at.asitplus.awesn1.crypto.pki.X509GeneralNames
import at.asitplus.awesn1.encoding.parse
import at.asitplus.io.MultiBase
import at.asitplus.io.UVarInt
import at.asitplus.io.multibaseEncode
import at.asitplus.signum.MalformedEncodingException
import at.asitplus.signum.ProviderOperationFailed
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.JcaMappingProvider
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.byJcaName
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.IndispensableDigestsAlgorithmProviderAsn1
import at.asitplus.signum.indispensable.digest.IndispensableHMACProvider
import at.asitplus.signum.indispensable.digest.WellKnownDigest
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.jcaName
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCode
import at.asitplus.signum.indispensable.pki.AttributeTypeAndValue
import at.asitplus.signum.indispensable.pki.AttributeTypeAndValueProvider
import at.asitplus.signum.indispensable.pki.CertificateExtension
import at.asitplus.signum.indispensable.pki.CertificateExtensionProvider
import at.asitplus.signum.indispensable.pki.extn.CertificatePolicies
import at.asitplus.signum.indispensable.pki.extn.PolicyQualifierInfo
import at.asitplus.signum.indispensable.pki.CsrAttribute
import at.asitplus.signum.indispensable.pki.GeneralName
import at.asitplus.signum.indispensable.pki.installPkix
import at.asitplus.signum.indispensable.pki.toRfc2253String
import at.asitplus.signum.indispensable.pki.x500.HardwareModuleName
import at.asitplus.signum.indispensable.pki.x500.MacAddressName
import at.asitplus.signum.indispensable.pki.x500.OtherName
import at.asitplus.signum.indispensable.pki.x500.SmtpUtf8Mailbox
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.IndispensableAsn1PrivateKeyFormatsProvider
import at.asitplus.signum.indispensable.sign.IndispensableAsn1PublicKeyFormatsProvider
import at.asitplus.signum.indispensable.sign.RsaPrivateKey
import at.asitplus.signum.indispensable.sign.asn1
import at.asitplus.signum.indispensable.toJcaPrivateKey
import at.asitplus.signum.indispensable.toJcaPublicKey
import at.asitplus.signum.indispensable.toPrivateKey
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.signum.indispensable.withSignatureAlgorithm
import at.asitplus.signum.test.isolatedScenario
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.serialization.encodeToByteArray
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.KeyPairGenerator
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPrivateKey
import java.security.spec.ECGenParameterSpec
import java.security.PrivateKey as JcaPrivateKey
import java.security.PublicKey as JcaPublicKey

// ---------------------------------------------------------------------------------------------------------------
// Fixtures of this file (work package 2: codecs and platform mapping)
// ---------------------------------------------------------------------------------------------------------------

private val foreignOid = ObjectIdentifier("1.3.6.1.4.1.55555.99")
private val terminalAtvOid = ObjectIdentifier("1.3.6.1.4.1.55555.98")
private const val TERMINAL_ATV_ALIAS = "SPIWP2TERMINAL"
private val challengePasswordOid = ObjectIdentifier("1.2.840.113549.1.9.7")

/** The terminal failure the armed codec fixtures throw (thread-confined, so concurrent suites are unaffected). */
private val codecFailure = ThreadLocal<ProviderOperationFailed?>()

private fun <T> withCodecFailure(failure: ProviderOperationFailed, block: () -> T): T {
    codecFailure.set(failure)
    try { return block() } finally { codecFailure.remove() }
}

private fun terminal() = ProviderOperationFailed("CodecContractTest fixture", "TerminalFixture")

/** A registered JCA mapping that fails terminally while armed and declines otherwise. */
private object TerminalJcaMapping : JcaMappingProvider {
    private fun armed(): Nothing? = codecFailure.get()?.let { throw it }
    override fun jcaPublicKeyToPublicKey(publicKey: JcaPublicKey): PublicKey? = armed()
    override fun jcaPrivateKeyToPrivateKey(privateKey: JcaPrivateKey): PrivateKey.WithPublicKey? = armed()
    override fun publicKeyToJcaPublicKey(publicKey: PublicKey): JcaPublicKey? = armed()
    override fun privateKeyToJcaPrivateKey(privateKey: PrivateKey): JcaPrivateKey? = armed()
    override fun curveForJcaName(name: String): ECCurve? = armed()
    override fun jcaNameForCurve(curve: ECCurve): String? = armed()
}

/** A registered text provider that fails terminally for its own alias and OID and declines everything else. */
private object TerminalAtvProvider : AttributeTypeAndValueProvider {
    override fun decodeATV(key: AttributeTypeAndValueProvider.Key, value: AttributeTypeAndValueProvider.Value): AttributeTypeAndValue? {
        if ((key as? AttributeTypeAndValueProvider.StringAlias)?.str != TERMINAL_ATV_ALIAS) return null
        throw codecFailure.get() ?: return null
    }

    override fun encodeATV(atv: AttributeTypeAndValue): Pair<AttributeTypeAndValueProvider.Key, AttributeTypeAndValueProvider.Value>? {
        if (atv.oid != terminalAtvOid) return null
        throw codecFailure.get() ?: return null
    }
}

private val terminalExtensionOid = ObjectIdentifier("1.3.6.1.4.1.55555.97")

/** A registered extension codec whose backend fails while armed (an IOException carrying the payload). */
private object BackendExtensionProvider : CertificateExtensionProvider {
    override fun decodeFromAsn1(asn1: X509CertificateExtension): CertificateExtension? {
        if (asn1.oid != terminalExtensionOid || codecFailure.get() == null) return null
        throw java.io.IOException("backend unreachable while decoding ${asn1.value.decodeToString()}")
    }
    override fun encodeToAsn1(value: CertificateExtension): X509CertificateExtension? = null
}

private object CodecFixtures {
    private val installed by lazy {
        Layer2Providers.install()
        Signum.installPkix()
        ServiceLoader.register<JcaMappingProvider>(TerminalJcaMapping)
        ServiceLoader.register<AttributeTypeAndValueProvider>(TerminalAtvProvider)
        ServiceLoader.register<CertificateExtensionProvider>(BackendExtensionProvider)
    }
    fun install() = installed
}

private fun javaNeedles(label: String, v: java.math.BigInteger): Map<String, String> =
    Canary.needles(label, v.toByteArray().let { if (it.size > 1 && it[0] == 0.toByte()) it.copyOfRange(1, it.size) else it }) +
        mapOf("$label/decimal" to v.toString(10), "$label/hex-nolead" to v.toString(16))

private val tokenNeedles = Canary.needles("token", Canary.token.encodeToByteArray()) + mapOf("token/text" to Canary.token)

/** A DER TLV with a short-form length. */
private fun tlv(tag: Int, vararg parts: ByteArray): ByteArray {
    val content = parts.fold(ByteArray(0)) { acc, p -> acc + p }
    require(content.size < 128)
    return byteArrayOf(tag.toByte(), content.size.toByte()) + content
}

private fun ObjectIdentifier.der() = encodeToTlv().derEncoded
private fun utf8(text: String) = Asn1String.UTF8(text).encodeToTlv()
/** A structurally valid SEQUENCE that is not a named-curve OID (stands in for explicit EC domain parameters). */
private val explicitEcParameters = Asn1Element.parse(byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x01))

private fun otherName(oid: ObjectIdentifier, payload: Asn1Element) =
    X509GeneralName.Other(X509GeneralName.Other.SemanticValue.Generic(oid, payload))

private fun did(codec: UVarInt, keyBytes: ByteArray) =
    "did:key:" + (codec.encodeToByteArray() + keyBytes).multibaseEncode(MultiBase.Base.BASE58_BTC)

private fun p256JcaKeyPair() =
    KeyPairGenerator.getInstance("EC", "SunEC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

val CodecContractTest by matrixSuite {
    CodecFixtures.install()

    // ============================================================================================== OtherName / GeneralName
    "E4 an otherName without a registered codec decodes to OtherName.Unknown and re-encodes its original encoding" {
        val source = otherName(foreignOid, utf8("x"))
        val decoded = GeneralName.fromAsn1(source).shouldBeInstanceOf<OtherName.Unknown>()
        decoded.oid shouldBe foreignOid
        decoded.asn1.toRepresentation() shouldBe source
        GeneralName.fromAsn1(source) shouldBe decoded
        OtherName(source).shouldBeInstanceOf<OtherName.Unknown>().asn1.toRepresentation() shouldBe source
    }

    "E4 an otherName inside a certificate extension round-trips byte-exactly when its codec is missing" {
        val names = X509GeneralNames(listOf(otherName(foreignOid, utf8("x")), otherName(SmtpUtf8Mailbox.OID, utf8("a@b"))))
        val ext = X509CertificateExtension(ObjectIdentifier("2.5.29.17"), false, Signum.Der.encodeToByteArray(names))
        val decoded = CertificateExtension.fromAsn1(ext)
        decoded.asn1.toDer().contentEquals(Signum.Der.encodeToByteArray(ext)) shouldBe true
    }

    "E4 a recognised otherName with a malformed payload stays OtherName.Unknown with its encoding and a malformed-encoding diagnostic" {
        // MAC address OID, but a UTF8String where an OCTET STRING of 6 or 8 bytes is required
        val broken = otherName(MacAddressName.OID, utf8("x"))
        val decoded = GeneralName.fromAsn1(broken).shouldBeInstanceOf<OtherName.Unknown>()
        decoded.asn1.toRepresentation() shouldBe broken
        decoded.lookupResult.cause.shouldBeInstanceOf<MalformedEncodingException>()
    }

    "E4 built-in otherName codecs still decode and re-encode" {
        val smtp = otherName(SmtpUtf8Mailbox.OID, utf8("x"))
        GeneralName.fromAsn1(smtp) shouldBe SmtpUtf8Mailbox("x")
        SmtpUtf8Mailbox("x").asn1.toRepresentation() shouldBe smtp
        val hwName = HardwareModuleName(foreignOid, byteArrayOf(1, 2, 3))
        GeneralName.fromAsn1(hwName.asn1.toRepresentation()) shouldBe hwName
        val mac = MacAddressName(byteArrayOf(1, 2, 3, 4, 5, 6))
        GeneralName.fromAsn1(mac.asn1.toRepresentation()) shouldBe mac
    }

    "E4 OtherName.Unknown renders without the identity data it retains" {
        val decoded = GeneralName.fromAsn1(otherName(foreignOid, utf8(Canary.token))).shouldBeInstanceOf<OtherName.Unknown>()
        Canary.scanText(decoded.toString(), tokenNeedles) shouldBe emptySet()
    }

    // ============================================================================================== digest / MAC algorithm identifiers
    "C1 a recognised digest or HMAC OID with invalid parameters stays Unknown with its encoding and a malformed-encoding diagnostic" {
        val digest = X509AlgorithmIdentifier(WellKnownDigest.Companion.SHA256.oid, utf8("x"))
        val d = Digest.fromAsn1(digest).shouldBeInstanceOf<Digest.Unknown>()
        d.asn1.toRepresentation() shouldBe digest
        d.lookupResult.cause.shouldBeInstanceOf<MalformedEncodingException>()
        val hmac = X509AlgorithmIdentifier(HMAC.SHA256.oid, utf8("x"))
        val m = MessageAuthenticationCode.fromAsn1(hmac).shouldBeInstanceOf<MessageAuthenticationCode.Unknown>()
        m.asn1.toRepresentation() shouldBe hmac
        m.lookupResult.cause.shouldBeInstanceOf<MalformedEncodingException>()
    }


    "C1 the built-in digest and HMAC codecs recognise the OID before validating parameters: a foreign OID with parameters is declined" {
        val foreign = X509AlgorithmIdentifier(foreignOid, utf8("x"))
        IndispensableDigestsAlgorithmProviderAsn1.decodeFromAsn1(foreign) shouldBe null
        IndispensableHMACProvider.decodeFromAsn1(foreign) shouldBe null
    }

    "C1 a foreign algorithm identifier with parameters becomes Unknown and re-encodes its original encoding" {
        val foreign = X509AlgorithmIdentifier(foreignOid, utf8("x"))
        Digest.fromAsn1(foreign).shouldBeInstanceOf<Digest.Unknown>().asn1.toRepresentation() shouldBe foreign
        MessageAuthenticationCode.fromAsn1(foreign).shouldBeInstanceOf<MessageAuthenticationCode.Unknown>()
            .asn1.toRepresentation() shouldBe foreign
        // control: the well-known values still decode
        Digest.fromAsn1(X509AlgorithmIdentifier(WellKnownDigest.Companion.SHA256.oid, Asn1Null)) shouldBe WellKnownDigest.Companion.SHA256
        MessageAuthenticationCode.fromAsn1(X509AlgorithmIdentifier(HMAC.SHA256.oid, Asn1Null)) shouldBe HMAC.SHA256
    }

    // ============================================================================================== SPKI / PKCS#8 / DID / Signature
    "C2 the built-in key codecs recognise the curve before validating: EC keys with explicit domain parameters are declined" {
        val pub = EcdsaPrivateKey.WithPublicKey(Canary.scalar, ECCurve.SECP_256_R_1).publicKey
        val spki = (pub as PublicKey).asn1.toRepresentation()
        val explicitSpki = spki.copy(algorithmIdentifier = X509AlgorithmIdentifier(EcdsaPrivateKey.oid, explicitEcParameters))
        IndispensableAsn1PublicKeyFormatsProvider.decodeFromAsn1(explicitSpki) shouldBe null

        val pkcs8 = EcdsaPrivateKey.WithPublicKey(Canary.scalar, ECCurve.SECP_256_R_1).asn1.toRepresentation()
        val explicitPkcs8 = pkcs8.copy(privateKeyAlgorithm = X509AlgorithmIdentifier(EcdsaPrivateKey.oid, explicitEcParameters))
        IndispensableAsn1PrivateKeyFormatsProvider.decodeFromAsn1(explicitPkcs8) shouldBe null
    }

    "C2 unsupported SPKI and PKCS#8 (explicit EC parameters) become Unknown and re-encode byte-exactly" {
        val pub = EcdsaPrivateKey.WithPublicKey(Canary.scalar, ECCurve.SECP_256_R_1).publicKey as PublicKey
        val explicitSpki = pub.asn1.toRepresentation()
            .copy(algorithmIdentifier = X509AlgorithmIdentifier(EcdsaPrivateKey.oid, explicitEcParameters))
        PublicKey.fromAsn1(explicitSpki).shouldBeInstanceOf<PublicKey.Unknown>()
            .asn1.toDer().contentEquals(Signum.Der.encodeToByteArray<SubjectPublicKeyInfo>(explicitSpki)) shouldBe true

        val pkcs8 = EcdsaPrivateKey.WithPublicKey(Canary.scalar, ECCurve.SECP_256_R_1).asn1.toRepresentation()
        val explicitPkcs8 = pkcs8.copy(privateKeyAlgorithm = X509AlgorithmIdentifier(EcdsaPrivateKey.oid, explicitEcParameters))
        PrivateKey.fromAsn1(explicitPkcs8).shouldBeInstanceOf<PrivateKey.Unknown>()
            .asn1.toDer().contentEquals(Signum.Der.encodeToByteArray<Pkcs8PrivateKeyInfo>(explicitPkcs8)) shouldBe true
    }

    "S5 unsupported PKCS#8 becomes PrivateKey.Unknown that re-encodes byte-exactly and never renders its private bytes" {
        val pkcs8 = EcdsaPrivateKey.WithPublicKey(Canary.scalar, ECCurve.SECP_256_R_1).asn1.toRepresentation()
        val needles = Canary.needles("scalar", Canary.scalar)
        val variants = listOf(
            pkcs8.copy(privateKeyAlgorithm = X509AlgorithmIdentifier(pkcs8.algorithmOid, foreignOid.encodeToTlv())),
            pkcs8.copy(privateKeyAlgorithm = X509AlgorithmIdentifier(foreignOid, null)),
        )
        for (variant in variants) {
            val decoded = PrivateKey.fromAsn1(variant).shouldBeInstanceOf<PrivateKey.Unknown>()
            decoded.asn1.toDer().contentEquals(Signum.Der.encodeToByteArray<Pkcs8PrivateKeyInfo>(variant)) shouldBe true
            val onUse = shouldThrow<UnsupportedCryptoException> { decoded.toJcaPrivateKey() }
            Canary.scan(onUse, needles) shouldBe emptySet()
            Canary.scanText(decoded.toString(), needles) shouldBe emptySet()
        }
    }

    "S5 recognised PKCS#8 with malformed private bytes is declined without exposing those bytes and without a malformed-encoding diagnostic" {
        val pkcs8 = EcdsaPrivateKey.WithPublicKey(Canary.scalar, ECCurve.SECP_256_R_1).asn1.toRepresentation()
        val garbage = Asn1OctetString(Canary.token.encodeToByteArray())
        val variants = listOf(
            pkcs8.copy(privateKey = garbage), // EC on P-256
            pkcs8.copy(privateKeyAlgorithm = X509AlgorithmIdentifier(RsaPrivateKey.oid, Asn1Null), privateKey = garbage),
        )
        for (variant in variants) {
            val decoded = PrivateKey.fromAsn1(variant).shouldBeInstanceOf<PrivateKey.Unknown>()
            decoded.asn1.toDer().contentEquals(Signum.Der.encodeToByteArray<Pkcs8PrivateKeyInfo>(variant)) shouldBe true
            Canary.scan(decoded.lookupResult, tokenNeedles) shouldBe emptySet()
            Canary.scanText(decoded.toString(), tokenNeedles) shouldBe emptySet()
            var cause: Throwable? = decoded.lookupResult
            while (cause != null) { (cause is MalformedEncodingException) shouldBe false; cause = cause.cause }
        }
    }

    "C3 PublicKey.fromDid declines an unrecognised multicodec and reports a malformed recognised key as unsupported with its parse diagnostic" {
        shouldThrow<UnsupportedCryptoException> { PublicKey.fromDid(did(UVarInt(0x7777u), byteArrayOf(4, 1, 2))) }
        shouldThrow<UnsupportedCryptoException> { PublicKey.fromDid(did(EcdsaPublicKey.DID_KEY_CODEC_P256, byteArrayOf(4, 1, 2))) }
            .cause.shouldBeInstanceOf<MalformedEncodingException>()
        // control: a well-formed key round-trips
        val pub = EcdsaPrivateKey.WithPublicKey(Canary.scalar, ECCurve.SECP_256_R_1).publicKey
        PublicKey.fromDid(pub.didEncoded) shouldBe pub
    }

    "C4 a malformed signature value for a recognised algorithm is unsupported with its parse diagnostic" {
        val unparsed = Signature.fromAsn1(X509SignatureValue(byteArrayOf(1, 2, 3)))
        shouldThrow<UnsupportedCryptoException> { unparsed.withSignatureAlgorithm(EcdsaAlgorithm.withSHA256) }
            .cause.shouldBeInstanceOf<MalformedEncodingException>()
    }

    // ============================================================================================== CSR attributes, extensions, policy qualifiers
    "C5 an unsupported CSR attribute becomes Unknown, re-encodes byte-exactly and never renders its value" {
        val source = Pkcs10CsrAttribute(challengePasswordOid, utf8(Canary.token))
        val decoded = CsrAttribute.fromAsn1(source).shouldBeInstanceOf<CsrAttribute.Unknown>()
        decoded.asn1.toDer().contentEquals(Signum.Der.encodeToByteArray(source)) shouldBe true
        Canary.scanText(decoded.toString(), tokenNeedles) shouldBe emptySet()
    }

    "C5 a malformed extensionRequest CSR attribute stays Unknown with its encoding and a malformed-encoding diagnostic" {
        val broken = Pkcs10CsrAttribute(Pkcs10CsrAttribute.EXTENSION_REQUEST_OID, utf8("x"))
        val decoded = CsrAttribute.fromAsn1(broken).shouldBeInstanceOf<CsrAttribute.Unknown>()
        decoded.asn1.toDer().contentEquals(Signum.Der.encodeToByteArray(broken)) shouldBe true
        decoded.lookupResult.cause.shouldBeInstanceOf<MalformedEncodingException>()
    }

    "C6 an unsupported certificate extension and a malformed known one both stay Unknown and re-encode byte-exactly" {
        val foreign = X509CertificateExtension(foreignOid, true, utf8("x").derEncoded)
        CertificateExtension.fromAsn1(foreign).shouldBeInstanceOf<CertificateExtension.Unknown>()
            .asn1.toDer().contentEquals(Signum.Der.encodeToByteArray(foreign)) shouldBe true
        val brokenBasicConstraints = X509CertificateExtension(ObjectIdentifier("2.5.29.19"), true, utf8("x").derEncoded)
        val broken = CertificateExtension.fromAsn1(brokenBasicConstraints).shouldBeInstanceOf<CertificateExtension.Unknown>()
        broken.asn1.toDer().contentEquals(Signum.Der.encodeToByteArray(brokenBasicConstraints)) shouldBe true
        broken.lookupResult.cause.shouldBeInstanceOf<MalformedEncodingException>()
    }

    "C7 policy qualifiers: unknown and malformed qualifiers stay Unknown inside interpreted policies and round-trip byte-exactly" {
        val anyPolicy = ObjectIdentifier("2.5.29.32.0")
        val cps = ObjectIdentifier("1.3.6.1.5.5.7.2.1")
        fun policies(qualifierOid: ObjectIdentifier) =
            tlv(0x30, tlv(0x30, anyPolicy.der(), tlv(0x30, tlv(0x30, qualifierOid.der(), utf8("x").derEncoded))))
        val unknown = X509CertificateExtension(ObjectIdentifier("2.5.29.32"), false, policies(foreignOid))
        CertificateExtension.fromAsn1(unknown).asn1.toDer().contentEquals(Signum.Der.encodeToByteArray(unknown)) shouldBe true
        // CPS requires an IA5String
        val broken = X509CertificateExtension(ObjectIdentifier("2.5.29.32"), false, policies(cps))
        val decoded = CertificateExtension.fromAsn1(broken)
        decoded.shouldBeInstanceOf<CertificatePolicies>().certificatePolicies.single().policyQualifiers.single()
            .shouldBeInstanceOf<PolicyQualifierInfo.Unknown>().lookupResult.cause.shouldBeInstanceOf<MalformedEncodingException>()
        decoded.asn1.toDer().contentEquals(Signum.Der.encodeToByteArray(broken)) shouldBe true
    }

    // ============================================================================================== ATV text
    "ATV1 an explicit ProviderOperationFailed from a text provider propagates unchanged through AttributeTypeAndValue.fromString" {
        val failure = terminal()
        withCodecFailure(failure) {
            shouldThrow<ProviderOperationFailed> { AttributeTypeAndValue.fromString("$TERMINAL_ATV_ALIAS=x") }
        } shouldBeSameInstanceAs failure
    }

    "ATV1 an explicit ProviderOperationFailed from a text provider propagates unchanged through toRfc2253String" {
        val atv = AttributeTypeAndValue.fromAsn1(X500AttributeTypeAndValue(terminalAtvOid, utf8("x")))
        val failure = terminal()
        withCodecFailure(failure) {
            shouldThrow<ProviderOperationFailed> { atv.toRfc2253String() }
        } shouldBeSameInstanceAs failure
    }

    "ATV2 a malformed hex value for a recognised attribute is unsupported with its parse diagnostic" {
        // CN with a truncated DER TLV
        shouldThrow<UnsupportedCryptoException> { AttributeTypeAndValue.fromString("CN=#0405") }
            .cause.shouldBeInstanceOf<MalformedEncodingException>()
    }

    "T1 a backend failure of a codec provider is terminal: it propagates as ProviderOperationFailed and is not kept as Unknown" {
        val ext = X509CertificateExtension(terminalExtensionOid, false, utf8(Canary.token).derEncoded)
        val failure = withCodecFailure(terminal()) {
            shouldThrow<ProviderOperationFailed> { CertificateExtension.fromAsn1(ext) }
        }
        failure.shouldBeInstanceOf<ProviderOperationFailed>()
        Canary.scan(failure, tokenNeedles) shouldBe emptySet()
    }

    "ATV3 text attributes still parse and render; an unrecognised alias is declined without echoing the value" {
        AttributeTypeAndValue.fromString("CN=Alice").toRfc2253String() shouldBe "CN=Alice"
        AttributeTypeAndValue.fromString("1.2.3.4=x").toRfc2253String() shouldBe "1.2.3.4=x"
        val declined = shouldThrow<UnsupportedCryptoException> { AttributeTypeAndValue.fromString("NOSUCHALIAS=${Canary.token}") }
        Canary.scan(declined, tokenNeedles) shouldBe emptySet()
    }

    // ============================================================================================== JCA mappings
    "J1 a terminal failure of a registered JCA mapping propagates from the typed EC conversions instead of retrying the built-in mapper" {
        val pair = p256JcaKeyPair()
        val pub = pair.public as ECPublicKey
        val priv = pair.private as ECPrivateKey
        val signumPub = pub.toPublicKey()
        val signumPriv = priv.toPrivateKey()
        for (call in listOf<() -> Any>(
            { pub.toPublicKey() }, { priv.toPrivateKey() }, { signumPub.toJcaPublicKey() }, { signumPriv.toJcaPrivateKey() },
        )) {
            val failure = terminal()
            withCodecFailure(failure) { shouldThrow<ProviderOperationFailed> { call() } } shouldBeSameInstanceAs failure
        }
    }

    "J1 a terminal failure of a registered JCA mapping propagates from the curve name mappings" {
        for (call in listOf<() -> Any?>({ ECCurve.SECP_256_R_1.jcaName }, { ECCurve.byJcaName("secp256r1") })) {
            val failure = terminal()
            withCodecFailure(failure) { shouldThrow<ProviderOperationFailed> { call() } } shouldBeSameInstanceAs failure
        }
    }

    "J1 a terminal failure of a registered JCA mapping propagates from the generic key conversions" {
        val pair = p256JcaKeyPair()
        for (call in listOf<() -> Any>(
            { (pair.public as JcaPublicKey).toPublicKey() }, { (pair.private as JcaPrivateKey).toPrivateKey() },
        )) {
            val failure = terminal()
            withCodecFailure(failure) { shouldThrow<ProviderOperationFailed> { call() } } shouldBeSameInstanceAs failure
        }
    }

    "J2 standard JCA key and curve mappings still work in both directions" {
        val bc = BouncyCastleProvider()
        for (curve in listOf(ECCurve.SECP_256_R_1, ECCurve.SECP_384_R_1, ECCurve.SECP_521_R_1)) {
            ECCurve.byJcaName(curve.jcaName) shouldBe curve
            for (generator in listOf(KeyPairGenerator.getInstance("EC", "SunEC"), KeyPairGenerator.getInstance("EC", bc))) {
                generator.initialize(ECGenParameterSpec(curve.jcaName))
                val pair = generator.generateKeyPair()
                val pub = (pair.public as ECPublicKey).toPublicKey()
                pub.curve shouldBe curve
                (pair.public as JcaPublicKey).toPublicKey() shouldBe pub
                pub.toJcaPublicKey().toPublicKey() shouldBe pub
                val priv = (pair.private as ECPrivateKey).toPrivateKey()
                priv.publicKey shouldBe pub
                (pair.private as JcaPrivateKey).toPrivateKey().publicKey shouldBe pub
                priv.toJcaPrivateKey().toPrivateKey().publicKey shouldBe pub
            }
        }
        for (generator in listOf(KeyPairGenerator.getInstance("RSA", "SunRsaSign"), KeyPairGenerator.getInstance("RSA", bc))) {
            generator.initialize(2048)
            val pair = generator.generateKeyPair()
            val pub = (pair.public as JcaPublicKey).toPublicKey()
            pub.toJcaPublicKey().toPublicKey() shouldBe pub
            val priv = (pair.private as JcaPrivateKey).toPrivateKey()
            priv.publicKey shouldBe pub
            priv.toJcaPrivateKey().toPrivateKey().publicKey shouldBe pub
        }
    }

    "J3 typed and generic JCA conversions work on a cold start, before anything else installed the built-in mappings" {
        isolatedScenario(CodecColdStartScenarios::class.java, "jcaColdStart")
    }

    "S2 a JCA private key no mapping supports never reaches the diagnostics, even when its toString prints secrets" {
        val rsa = KeyPairGenerator.getInstance("RSA", "SunRsaSign").apply { initialize(2048) }.generateKeyPair().private as RSAPrivateKey
        val leakyRsa: JcaPrivateKey = object : RSAPrivateKey by rsa {
            override fun getEncoded(): ByteArray? = null
            override fun getFormat(): String? = null
            override fun toString() = "Test RSA private exponent ${rsa.privateExponent}"
        }
        val ec = p256JcaKeyPair().private as ECPrivateKey
        val leakyEc: JcaPrivateKey = object : ECPrivateKey by ec {
            override fun getEncoded(): ByteArray? = null
            override fun getFormat(): String? = null
            override fun toString() = "Test EC private scalar ${ec.s}"
        }
        for ((key, needles) in listOf(leakyRsa to javaNeedles("d", rsa.privateExponent), leakyEc to javaNeedles("s", ec.s))) {
            val failure = shouldThrow<UnsupportedCryptoException> { key.toPrivateKey() }
            Canary.scan(failure, needles) shouldBe emptySet()
        }
    }

    "S2 unsupported JCA private keys (Ed25519, X25519) are declined without exposing their private bytes" {
        val bc = BouncyCastleProvider()
        for (generator in listOf(
            KeyPairGenerator.getInstance("Ed25519", "SunEC"), KeyPairGenerator.getInstance("Ed25519", bc),
            KeyPairGenerator.getInstance("X25519", "SunEC"), KeyPairGenerator.getInstance("X25519", bc),
        )) {
            val key = generator.generateKeyPair().private
            val secret = ASN1OctetString.getInstance(PrivateKeyInfo.getInstance(key.encoded).parsePrivateKey()).octets
            val failure = shouldThrow<UnsupportedCryptoException> { key.toPrivateKey() }
            Canary.scan(failure, Canary.needles("private", secret) + Canary.needles("pkcs8", key.encoded)) shouldBe emptySet()
        }
    }
}

internal object CodecColdStartScenarios {
    @JvmStatic
    fun jcaColdStart() {
        val pair = p256JcaKeyPair()
        val pub = (pair.public as ECPublicKey).toPublicKey()
        pub.curve shouldBe ECCurve.SECP_256_R_1
        (pair.private as ECPrivateKey).toPrivateKey().publicKey shouldBe pub
        (pair.public as JcaPublicKey).toPublicKey() shouldBe pub
    }
}

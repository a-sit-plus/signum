package at.asitplus.signum.examples.ext

import at.asitplus.awesn1.Asn1BitString
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.io.UVarInt
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.VerifierConfiguration
import at.asitplus.signum.indispensable.Asn1PublicKeyFormatProvider
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.io.InstantLongSerializer
import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JsonWebKeySet
import at.asitplus.signum.indispensable.josef.JwkCurve
import at.asitplus.signum.indispensable.josef.JwkPublicKeyFormatProvider
import at.asitplus.signum.indispensable.josef.JwkType
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.JwsHeader
import at.asitplus.signum.indispensable.josef.JwsSignatureAlgorithmProvider
import at.asitplus.signum.indispensable.josef.JwsSignatureValue
import at.asitplus.signum.indispensable.josef.JwtPayload
import at.asitplus.signum.indispensable.josef.installJosef
import at.asitplus.signum.indispensable.josef.io.JwtAudienceSerializer
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.josef.jsonWebKey
import at.asitplus.signum.indispensable.pki.CertificateChainBytes
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureInput
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.SignatureVerifierProvider
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.Transient
import org.bouncycastle.crypto.params.Ed448PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed448PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed448Signer
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

// --8<-- [start:ext-ed448-types]
/* (1)! */ object Ed448 : SignatureAlgorithm {
        override val sourceRepresentation get() = SourceRepresentationStorage()

    /* (2)! */ val OID = ObjectIdentifier("1.3.101.113")
        val ALG = X509AlgorithmIdentifier(OID, null)
    }

/* (3)! */ class Ed448PublicKey(x: ByteArray) : PublicKey {
    /* (4)! */ val x = x.copyOf().also { require(it.size == 57) { "An Ed448 public key has 57 bytes, not ${it.size}" } }

        override val sourceRepresentation = SourceRepresentationStorage()
        override val additionalProperties = mutableMapOf<String, String>()
    /* (5)! */ override val didCodec get() = DID_CODEC
        override val didKeyBytes get() = x.copyOf()

    /* (6)! */ override fun equals(other: Any?) = (other is Ed448PublicKey) && x.contentEquals(other.x)
        override fun hashCode() = x.contentHashCode()

        companion object {
            val DID_CODEC = UVarInt(0x1203u)
        }
    }

/* (7)! */ class Ed448Signature(bytes: ByteArray) : Signature {
        val bytes = bytes.copyOf().also { require(it.size == 114) { "An Ed448 signature has 114 bytes, not ${it.size}" } }

        override val sourceRepresentation = SourceRepresentationStorage()
        override fun equals(other: Any?) = (other is Ed448Signature) && bytes.contentEquals(other.bytes)
        override fun hashCode() = bytes.contentHashCode()
    }
// --8<-- [end:ext-ed448-types]

// --8<-- [start:ext-ed448-verifier]
/* (1)! */ class Ed448Verifier(override val publicKey: Ed448PublicKey) : SignatureVerifier {
        override val signatureAlgorithm get() = Ed448

        override suspend fun verify(data: SignatureInput, sig: Signature): SignatureVerifier.Success {
            require(sig is Ed448Signature) { "Not an Ed448 signature: ${sig::class.simpleName}" }
        /* (2)! */ require(data.format == null) { "Ed448 verifies the message itself, not a digest of it" }
        /* (3)! */ val verifier = org.bouncycastle.crypto.signers.Ed448Signer(ByteArray(0)).apply {
                init(false, Ed448PublicKeyParameters(publicKey.x))
            }
            data.data.forEach { verifier.update(it, 0, it.size) }
        /* (4)! */ if (!verifier.verifySignature(sig.bytes)) throw InvalidSignature("Ed448 signature does not verify")
            return SignatureVerifier.Success
        }
    }

/* (5)! */ object Ed448VerifierProvider : SignatureVerifierProvider {
        override suspend fun verifierFor(
            algorithm: SignatureAlgorithm, key: PublicKey, config: VerifierConfiguration
        ): SignatureVerifier? {
            if (algorithm != Ed448) return null
        /* (6)! */ require(key is Ed448PublicKey) { "Ed448 needs an Ed448 key, not ${key::class.simpleName}" }
            return Ed448Verifier(key)
        }
    }
// --8<-- [end:ext-ed448-verifier]

// --8<-- [start:ext-ed448-asn1]
/* (1)! */ object Ed448KeyFormats : Asn1PublicKeyFormatProvider {
    /* (2)! */ override fun encodeToAsn1(value: PublicKey) =
            (value as? Ed448PublicKey)?.let { SubjectPublicKeyInfo(Ed448.ALG, Asn1BitString(it.x)) }

        override fun decodeFromAsn1(publicKeyInfo: SubjectPublicKeyInfo) =
            publicKeyInfo.takeIf { it.algorithmIdentifier == Ed448.ALG }
                ?.let { Ed448PublicKey(it.subjectPublicKey.bitCarryingBytes) }

    /* (3)! */ override fun decodeFromDidKey(codec: UVarInt, keyBytes: ByteArray) =
            if (codec == Ed448PublicKey.DID_CODEC) Ed448PublicKey(keyBytes) else null
    }
// --8<-- [end:ext-ed448-asn1]

// --8<-- [start:ext-ed448-jose]
/* (1)! */ object Ed448Jose : JwsSignatureAlgorithmProvider, JwkPublicKeyFormatProvider {
    /* (2)! */ val ED448 = JwsAlgorithm.Signature("Ed448", Ed448)

        override fun decodeFromJws(identifier: String) = ED448.takeIf { it.identifier == identifier }
        override fun encodeToJws(value: SignatureAlgorithm) = ED448.takeIf { value == Ed448 }

    /* (3)! */ override fun parseJwsSignature(signatureAlgorithm: SignatureAlgorithm, signature: JwsSignatureValue) =
            if (signatureAlgorithm == Ed448) Ed448Signature(signature.bytes) else null

        override fun encodeToJws(value: Signature) = (value as? Ed448Signature)?.let { JwsSignatureValue(it.bytes) }

    /* (4)! */ private val CRV_ED448 = JwkCurve.UNKNOWN("Ed448")

    /* (5)! */ override fun encodeToJwk(value: PublicKey) =
            (value as? Ed448PublicKey)?.let { JsonWebKey(type = JwkType.OKP, curve = CRV_ED448, x = it.x) }

        override fun decodeFromJwk(jwk: JsonWebKey) =
            if ((jwk.type !== JwkType.OKP) || (jwk.curve != CRV_ED448)) null
        /* (6)! */ else Ed448PublicKey(requireNotNull(jwk.x) { "An Ed448 JWK needs x" })
    }
// --8<-- [end:ext-ed448-jose]

// --8<-- [start:ext-ed448-register]
    private val ed448 by lazy {
    /* (1)! */ Signum.installJosef()
    /* (2)! */ ServiceLoader.register<SignatureVerifierProvider>(Ed448VerifierProvider)
        ServiceLoader.register<Asn1PublicKeyFormatProvider>(Ed448KeyFormats)
        ServiceLoader.register<JwsSignatureAlgorithmProvider>(Ed448Jose)
        ServiceLoader.register<JwkPublicKeyFormatProvider>(Ed448Jose)
    }

/* (3)! */ fun Signum.installEd448() { ed448 }
// --8<-- [end:ext-ed448-register]

/** The relying party's view of an ID token header: `alg`, `kid` and `typ`. */
@Serializable
data class IdTokenHeader(
    @SerialName("alg") override val algorithm: JwsAlgorithm,
    @SerialName("kid") override val keyId: String? = null,
    @SerialName("typ") override val type: String? = null,
) : JwsHeader {
    @Transient override val contentType: String? = null
    @Transient override val certificateChain: CertificateChainBytes? = null
    @Transient override val jsonWebKey: JsonWebKey? = null
    @Transient override val jsonWebKeySetUrl: String? = null
    @Transient override val certificateUrl: String? = null
    @Transient override val certificateSha1Thumbprint: ByteArray? = null
    @Transient override val certificateSha256Thumbprint: ByteArray? = null
    @Transient override val crit: List<String>? = null
}

/** The registered claims of an ID token that the relying party checks. */
@Serializable
data class IdTokenClaims(
    @SerialName("iss") override val issuer: String? = null,
    @SerialName("sub") override val subject: String? = null,
    @SerialName("aud") @Serializable(with = JwtAudienceSerializer::class) override val audience: List<String>? = null,
    @SerialName("nbf") @Serializable(with = InstantLongSerializer::class) override val notBefore: Instant? = null,
    @SerialName("iat") @Serializable(with = InstantLongSerializer::class) override val issuedAt: Instant? = null,
    @SerialName("exp") @Serializable(with = InstantLongSerializer::class) override val expiration: Instant? = null,
    @SerialName("jti") override val jwtId: String? = null,
) : JwtPayload

private val issuedAt = Instant.fromEpochSeconds(1_800_000_000)
private val now = issuedAt + 1.minutes

private fun ByteArray.base64Url(): String = Base64.getUrlEncoder().withoutPadding().encodeToString(this)
private fun String.base64Url(): String = encodeToByteArray().base64Url()

/**
 * A partner's identity provider that knows nothing about Signum: a Bouncy Castle key pair, a JWKS and ID tokens
 * written by hand, as RFC 8037 and RFC 9864 describe them.
 */
private class PartnerIdp(val keyId: String = "partner-2026-1") {
    companion object {
        /** The members of an Ed448 JWK that RFC 7638 hashes, in lexicographic order (RFC 8037 Section 2). */
        fun okpJson(x: ByteArray) = """{"crv":"Ed448","kty":"OKP","x":"${x.base64Url()}"}"""
    }

    private val privateKey = Ed448PrivateKeyParameters(SecureRandom())
    val publicKey: ByteArray = privateKey.generatePublicKey().encoded

    val jwks = """{"keys":[{"kty":"OKP","crv":"Ed448","use":"sig","alg":"Ed448","kid":"$keyId","x":"${publicKey.base64Url()}"}]}"""

    fun idToken(subject: String = "alice"): String {
        val header = """{"alg":"Ed448","typ":"JWT","kid":"$keyId"}"""
        val claims = """{"iss":"https://login.partner.example","sub":"$subject","aud":"https://app.example",""" +
                """"iat":${issuedAt.epochSeconds},"exp":${(issuedAt + 10.minutes).epochSeconds}}"""
        val signingInput = "${header.base64Url()}.${claims.base64Url()}"
        val signer = Ed448Signer(ByteArray(0)).apply { init(true, privateKey) }
        signingInput.encodeToByteArray().let { signer.update(it, 0, it.size) }
        return "$signingInput.${signer.generateSignature().base64Url()}"
    }
}

/** The RFC 7638 thumbprint of [json], computed without Signum. */
private fun thumbprintOf(json: String) =
    MessageDigest.getInstance("SHA-256").digest(json.encodeToByteArray()).base64Url()

/** The partner's key as the relying party finds it in the JWKS. */
private fun PartnerIdp.publishedKey(): PublicKey =
    joseCompliantSerializer.decodeFromString<JsonWebKeySet>(jwks).keys.single().toPublicKey()

/** Verifies [idToken] as the example does, against the JWKS [jwks]. */
private suspend fun verifyIdToken(jwks: String, idToken: String): SignatureVerifier.Success {
    val received = JwsCompact<IdTokenHeader, IdTokenClaims>(idToken)
    val key = joseCompliantSerializer.decodeFromString<JsonWebKeySet>(jwks).keys
        .single { it.keyId == received.header.keyId }.toPublicKey()
    return Ed448.verifierFor(key).verify(received.signatureInput, received.signature)
}

val Ed448JwtExample by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    // --8<-- [start:ext-ed448-register-call]
/* (1)! */ Signum.installEd448()
    // --8<-- [end:ext-ed448-register-call]

    "An Ed448 ID token from a partner's identity provider" - {
        "verifies with the key that the partner's JWKS names by kid" {
            val partner = PartnerIdp()
            val jwks = partner.jwks
            val idToken = partner.idToken()

            // --8<-- [start:ext-ed448-jwt]
        /* (1)! */ val keySet = joseCompliantSerializer.decodeFromString<JsonWebKeySet>(jwks)
        /* (2)! */ val received = JwsCompact<IdTokenHeader, IdTokenClaims>(idToken)
        /* (3)! */ require(received.header.algorithm == Ed448Jose.ED448) { "Unexpected algorithm" }
        /* (4)! */ val issuerKey = keySet.keys.single { it.keyId == received.header.keyId }.toPublicKey()
        /* (5)! */ Ed448.verifierFor(issuerKey).verify(received.signatureInput, received.signature)

            val claims = received.payload
        /* (6)! */ require(claims.issuer == "https://login.partner.example") { "Unexpected issuer" }
            require("https://app.example" in claims.audience.orEmpty()) { "Not meant for us" }
            require(claims.expiration.let { it != null && now < it }) { "Expired" }
            // --8<-- [end:ext-ed448-jwt]
            Ed448.verifierFor(issuerKey).verify(received.signatureInput, received.signature) shouldBe
                    SignatureVerifier.Success
            claims.subject shouldBe "alice"
        }
        "decodes its alg to the registered Ed448 algorithm" {
            JwsCompact<IdTokenHeader, IdTokenClaims>(PartnerIdp().idToken()).header.algorithm shouldBeSameInstanceAs
                    Ed448Jose.ED448
        }
        "decodes its signature to an Ed448Signature" {
            JwsCompact<IdTokenHeader, IdTokenClaims>(PartnerIdp().idToken()).signature.shouldBeInstanceOf<Ed448Signature>()
        }
        "with the payload of another token fails verification" {
            val partner = PartnerIdp()
            val (header, _, signature) = partner.idToken("alice").split('.')
            val (_, otherPayload, _) = partner.idToken("mallory").split('.')
            shouldThrow<InvalidSignature> { verifyIdToken(partner.jwks, "$header.$otherPayload.$signature") }
        }
        "signed by another key under the same kid fails verification" {
            val impostor = PartnerIdp()
            shouldThrow<InvalidSignature> { verifyIdToken(PartnerIdp().jwks, impostor.idToken()) }
        }
        "with a truncated signature is rejected while decoding" {
            val (header, payload, signature) = PartnerIdp().idToken().split('.')
            val truncated = Base64.getUrlDecoder().decode(signature).copyOf(113).base64Url()
            shouldThrowAny { JwsCompact<IdTokenHeader, IdTokenClaims>("$header.$payload.$truncated") }
        }
    }

    "An Ed448 public key from the partner's JWKS" - {
        "decodes to the partner's key" {
            val partner = PartnerIdp()
            partner.publishedKey() shouldBe Ed448PublicKey(partner.publicKey)
        }
        "travels as SPKI, did:key and JWK" {
            val issuerKey = PartnerIdp().publishedKey()

            // --8<-- [start:ext-ed448-keys]
        /* (1)! */ PublicKey.fromAsn1(issuerKey.asn1.toDer()) shouldBe issuerKey
        /* (2)! */ PublicKey.fromDid(issuerKey.didEncoded) shouldBe issuerKey
        /* (3)! */ issuerKey.jsonWebKey.toPublicKey() shouldBe issuerKey
        /* (4)! */ val kid = issuerKey.jsonWebKey.jwkThumbprint.substringAfterLast(':')
            // --8<-- [end:ext-ed448-keys]
            kid shouldBe thumbprintOf(PartnerIdp.okpJson(issuerKey.jsonWebKey.x!!))
        }
        "encodes to the same SPKI as Bouncy Castle" {
            val partner = PartnerIdp()
            val bouncyCastle = SubjectPublicKeyInfoFactory
                .createSubjectPublicKeyInfo(Ed448PublicKeyParameters(partner.publicKey)).encoded
            partner.publishedKey().asn1.toDer() shouldBe bouncyCastle
        }
        "re-encodes to the JWK it was received as" {
            val partner = PartnerIdp()
            val received = joseCompliantSerializer.decodeFromString<JsonWebKeySet>(partner.jwks).keys.single()
            partner.publishedKey().jsonWebKey shouldBe received
        }
        "constructed from its bytes, encodes to an OKP JWK on Ed448" {
            val partner = PartnerIdp()
            joseCompliantSerializer.encodeToString(JsonWebKey.serializer(), Ed448PublicKey(partner.publicKey).jsonWebKey) shouldBe
                    PartnerIdp.okpJson(partner.publicKey)
        }
    }
}

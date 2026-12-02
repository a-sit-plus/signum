package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.*
import at.asitplus.awesn1.crypto.pki.X509CertificateExtension
import at.asitplus.awesn1.crypto.pki.X509GeneralName
import at.asitplus.awesn1.serialization.ExplicitlyTagged
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.SignumEncodingHelpers.decodeFrom
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.pki.extn.*
import at.asitplus.signum.indispensable.pki.x500.*
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray
import kotlin.jvm.JvmSynthetic

/**
 * ASN.1 is one representation of the PKIX types; dispatch uses the existing provider mechanism.
 *
 * Decoding returns `null` only for values it does not recognise. A recognised value with a malformed body throws
 * [UnsupportedCryptoException], so that another provider can still recover it and otherwise the enclosing structure
 * keeps it as an unknown value with its original encoding.
 */
@OptIn(SignumInternals::class)
object PkixAsn1Provider : CertificateExtensionProvider, GeneralNameFormatProvider {
    override fun decodeFromAsn1(asn1: X509CertificateExtension): CertificateExtension? = declineMalformed("extension ${asn1.oid}") {
        with(asn1) {
            when (oid) {
                BasicConstraints.oid -> Signum.Der.decodeFromByteArray<BasicConstraints.Asn1Representation>(value).let {
                    val ca = it.cA ?: false
                    BasicConstraints(ca, it.pathLenConstraint?.toLong()?.also { length ->
                        require(length in 0..UInt.MAX_VALUE.toLong()) { "Invalid path length constraint" }
                    }?.toUInt(), critical)
                }
                KeyUsage.oid -> KeyUsage(UsageBit.parseExtension(Signum.Der.decodeFromByteArray<Asn1BitString>(value)), critical)
                SubjectKeyIdentifier.oid -> SubjectKeyIdentifier(Signum.Der.decodeFromByteArray<ByteArray>(value), critical)
                AuthorityKeyIdentifier.oid -> Signum.Der.decodeFromByteArray<AuthorityKeyIdentifier.Asn1Representation>(value).let {
                    AuthorityKeyIdentifier(it.keyIdentifier, it.authorityCertIssuer?.map { name -> GeneralName.fromAsn1(name) }.orEmpty(), it.authorityCertSerialNumber?.toBigInteger(), critical)
                }
                ExtendedKeyUsage.oid -> ExtendedKeyUsage(Signum.Der.decodeFromByteArray<List<ObjectIdentifier>>(value).toSet(), critical)
                InhibitAnyPolicy.oid -> InhibitAnyPolicy(Signum.Der.decodeFromByteArray<Asn1Integer>(value).toInt(), critical)
                PolicyConstraints.oid -> Signum.Der.decodeFromByteArray<PolicyConstraints.Asn1Representation>(value).let {
                    PolicyConstraints(it.requireExplicitPolicy?.toInt(), it.inhibitPolicyMapping?.toInt(), critical)
                }
                PolicyMappings.oid -> PolicyMappings(Signum.Der.decodeFromByteArray<List<CertificatePolicyMap>>(value), critical)
                CertificatePolicies.oid -> CertificatePolicies(decodeCertificatePolicies(value), critical)
                KnownOIDs.subjectAltName_2_5_29_17 -> SubjectAlternativeName(AlternativeNames.fromAsn1(value).generalNames, critical)
                KnownOIDs.issuerAltName_2_5_29_18 -> IssuerAlternativeName(AlternativeNames.fromAsn1(value).generalNames, critical)
                NameConstraints.oid -> Signum.Der.decodeFromByteArray<NameConstraints.Asn1Representation>(value).let {
                    NameConstraints(
                        it.permitted?.let { trees -> GeneralSubtrees(trees.map { tree -> GeneralSubtree.fromAsn1(tree) }) },
                        it.excluded?.let { trees -> GeneralSubtrees(trees.map { tree -> GeneralSubtree.fromAsn1(tree) }) },
                        critical,
                    )
                }
                else -> null
            }
        }
    }

    override fun encodeToAsn1(value: CertificateExtension): X509CertificateExtension? {
        val body = when (value) {
            is AlternativeNamesExtension -> AlternativeNames(value.generalNames).asn1.toDer()
            is BasicConstraints -> Signum.Der.encodeToByteArray(BasicConstraints.Asn1Representation(
                value.ca.takeIf { it }, value.pathLenConstraint?.let { Asn1Integer(it) },
            ))
            is KeyUsage -> Signum.Der.encodeToByteArray(Asn1BitString(BitSet().apply { value.keyUsage.forEach { set(it.index) } }))
            is SubjectKeyIdentifier -> Signum.Der.encodeToByteArray(value.keyIdentifier)
            is AuthorityKeyIdentifier -> Signum.Der.encodeToByteArray(AuthorityKeyIdentifier.Asn1Representation(
                value.keyIdentifier, value.authorityCertIssuer.map { it.asn1.toRepresentation() }.ifEmpty { null }, value.authorityCertSerialNumber?.toAsn1Integer(),
            ))
            is ExtendedKeyUsage -> Signum.Der.encodeToByteArray(value.keyUsages.toList())
            is InhibitAnyPolicy -> Signum.Der.encodeToByteArray(Asn1Integer(value.skipCerts))
            is PolicyConstraints -> Signum.Der.encodeToByteArray(PolicyConstraints.Asn1Representation(
                value.requireExplicitPolicy?.let { Asn1Integer(it) }, value.inhibitPolicyMapping?.let { Asn1Integer(it) },
            ))
            is PolicyMappings -> Signum.Der.encodeToByteArray(value.policyMappings)
            is CertificatePolicies -> encodeCertificatePolicies(value.certificatePolicies)
            is NameConstraints -> Signum.Der.encodeToByteArray(NameConstraints.Asn1Representation(
                value.permitted?.trees?.map { it.asn1.toRepresentation() }, value.excluded?.trees?.map { it.asn1.toRepresentation() },
            ))
            else -> return null
        }
        return X509CertificateExtension(value.oid, value.critical, body)
    }

    override fun decodeFromAsn1(generalName: X509GeneralName): GeneralName? =
        if (generalName is X509GeneralName.Other) decodeOtherNameOrUnknown(generalName)
        else declineMalformed("GeneralName") { decodeStructuredName(generalName) }

    /** A missing OtherName codec is optional: the name stays an opaque [OtherName.Unknown] with its original encoding. */
    // takes the boxed source, so that the retained representation stays the caller's instance
    private fun decodeOtherNameOrUnknown(generalName: X509GeneralName): OtherName = try {
        decodeFrom<X509GeneralName, OtherName> { decodeOtherName(generalName as X509GeneralName.Other) }(generalName)
    } catch (failure: UnsupportedCryptoException) {
        OtherName.Unknown(generalName, failure)
    }

    private fun decodeStructuredName(generalName: X509GeneralName): GeneralName? =
        when (generalName) {
            is X509GeneralName.Dns -> DNSName.fromAsn1Model(generalName)
            is X509GeneralName.Rfc822 -> RFC822Name.fromAsn1Model(generalName)
            is X509GeneralName.UniformResourceIdentifier -> UriName.fromAsn1Model(generalName)
            is X509GeneralName.IpAddress -> IPAddressName.fromAsn1Model(generalName)
            is X509GeneralName.Directory -> DirectoryName.fromAsn1Model(generalName)
            is X509GeneralName.RegisteredId -> RegisteredIDName.fromAsn1Model(generalName)
            is X509GeneralName.EdiParty -> Signum.Der.decodeFromTlv(EDIPartyName.Asn1Representation.serializer(), Asn1Sequence(generalName.elements)).let {
                EDIPartyName(it.partyName.value.value, it.nameAssigner?.value?.value)
            }
            is X509GeneralName.X400Address -> X400AddressName.fromAsn1Model(generalName)
            else -> null
        }

    @SignumInternals
    @JvmSynthetic
    override fun decodeOtherNameForLookup(
        source: X509GeneralName.Other,
        defer: (UnsupportedCryptoException, (UnsupportedCryptoException) -> GeneralName) -> Nothing,
    ): OtherName = try {
        decodeOtherName(source)
    } catch (failure: UnsupportedCryptoException) {
        defer(failure) { OtherName.Unknown(source, it) }
    }

    override fun encodeToAsn1(generalName: GeneralName): X509GeneralName? = when (generalName) {
        is DNSName -> X509GeneralName.Dns(generalName.value)
        is RFC822Name -> X509GeneralName.Rfc822(generalName.value)
        is UriName -> X509GeneralName.UniformResourceIdentifier(generalName.host)
        is IPAddressName -> X509GeneralName.IpAddress(generalName.rawBytes)
        is DirectoryName -> X509GeneralName.Directory(generalName.name.asn1.toRepresentation())
        is RegisteredIDName -> X509GeneralName.RegisteredId(generalName.value)
        is OtherName -> encodeOtherName(generalName)
        is EDIPartyName -> Signum.Der.encodeToTlv(EDIPartyName.Asn1Representation.serializer(), EDIPartyName.Asn1Representation(
            generalName.nameAssigner?.let { ExplicitlyTagged(Asn1String.UTF8(it)) },
            ExplicitlyTagged(Asn1String.UTF8(generalName.partyName)),
        )).asSequence().let { X509GeneralName.EdiParty(it) }
        is X400AddressName -> generalName.x400Address
        else -> null
    }

}


/**
 * Decodes a value whose format the calling provider has recognised. A malformed payload never yields `null` (which
 * would read as "not mine"); it throws [UnsupportedCryptoException] with the parser failure as cause. The registry
 * treats that as a decline, so that another provider can recover the value, and otherwise the enclosing structure
 * keeps it as an unknown value with its original encoding.
 */
internal inline fun <T> declineMalformed(what: String, decode: () -> T): T = try {
    decode()
} catch (e: Asn1Exception) {
    throw UnsupportedCryptoException("Malformed $what: ${e.message}", e)
} catch (e: IllegalArgumentException) {
    throw UnsupportedCryptoException("Malformed $what: ${e.message}", e)
}

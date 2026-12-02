package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.*
import at.asitplus.awesn1.crypto.pki.X509GeneralName
import at.asitplus.signum.Signum
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.declineOnMalformedPublicEncoding
import at.asitplus.signum.indispensable.SignumEncodingHelpers.encodeWith
import at.asitplus.signum.indispensable.pki.x500.*

/**
 * ASN.1 adapters for the open OtherName family, selected by its inner OID. Return `null` for an unrecognised OID; throw
 * [at.asitplus.signum.MalformedEncodingException] for a recognised OID with a malformed payload. If every adapter
 * declines, the name decodes to [OtherName.Unknown] with its original encoding.
 */
interface OtherNameAsn1Provider {
    fun decodeFromAsn1(value: X509GeneralName.Other): OtherName?
    fun encodeToAsn1(value: OtherName): X509GeneralName.Other?
}

internal fun decodeOtherName(source: X509GeneralName.Other): OtherName =
    ServiceLoader.load<OtherNameAsn1Provider>().get(source, OtherNameAsn1Provider::decodeFromAsn1)

internal fun encodeOtherName(source: OtherName): X509GeneralName.Other =
    source.encodeWith(OtherNameAsn1Provider::encodeToAsn1)

@OptIn(SignumInternals::class)
internal object BuiltinOtherNames : OtherNameAsn1Provider {
    override fun decodeFromAsn1(value: X509GeneralName.Other): OtherName? {
        val raw = value.value as? X509GeneralName.Other.SemanticValue.Generic ?: return null
        return when (raw.oid) {
            HardwareModuleName.OID -> declineOnMalformedPublicEncoding("HardwareModuleName") {
                Signum.Der.decodeFromTlv(HardwareModuleName.Asn1Representation.serializer(), raw.value).let {
                    HardwareModuleName(it.hardwareType, it.serial)
                }
            }
            SmtpUtf8Mailbox.OID -> declineOnMalformedPublicEncoding("SmtpUtf8Mailbox") {
                SmtpUtf8Mailbox(Signum.Der.decodeFromTlv(Asn1String.UTF8.serializer(), raw.value).value)
            }
            MacAddressName.OID -> declineOnMalformedPublicEncoding("MacAddressName") {
                MacAddressName(Signum.Der.decodeFromTlv(kotlinx.serialization.builtins.ByteArraySerializer(), raw.value))
            }
            else -> null
        }
    }

    override fun encodeToAsn1(value: OtherName): X509GeneralName.Other? {
        val payload = when (value) {
            is HardwareModuleName -> Signum.Der.encodeToTlv(HardwareModuleName.Asn1Representation.serializer(), HardwareModuleName.Asn1Representation(value.hardwareType, value.serial))
            is SmtpUtf8Mailbox -> Signum.Der.encodeToTlv(Asn1String.UTF8.serializer(), Asn1String.UTF8(value.address))
            is MacAddressName -> Signum.Der.encodeToTlv(kotlinx.serialization.builtins.ByteArraySerializer(), value.address)
            else -> return null
        }
        return X509GeneralName.Other(X509GeneralName.Other.SemanticValue.Generic(value.oid, payload))
    }
}

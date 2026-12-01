package at.asitplus.signum.indispensable.josef.io

import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.io.ByteArrayBase64Serializer
import at.asitplus.signum.indispensable.io.TransformingSerializerTemplate
import at.asitplus.signum.indispensable.pki.Certificate

/** Serializes a [Certificate] as base64-encoded DER. */
object JwsCertificateSerializer : TransformingSerializerTemplate<Certificate, ByteArray>(
    parent = ByteArrayBase64Serializer,
    encodeAs = { it.asn1.toDer() },
    decodeAs = { Certificate.fromAsn1(it) } //workaround iOS compilation bug KT-71498
)

package at.asitplus.signum.indispensable.pki.nameprep

import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Name
import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x500.style.RFC4519Style
import javax.security.auth.x500.X500Principal

/** One implementation of DN parsing and matching. A parse failure is an exception. */
internal sealed class NameImpl(val id: String) {
    abstract fun parse(der: ByteArray): Any
    open fun matches(a: Any, b: Any): Boolean = a == b
    /** Parses an RFC 4514 string and returns the DER it produces. */
    abstract fun parseString(dn: String): ByteArray

    fun tryParse(der: ByteArray): Result<Any> = runCatching { parse(der) }

    object Reference : NameImpl("reference") {
        override fun parse(der: ByteArray) = ReferenceName.parse(der)
        override fun parseString(dn: String) = error("the reference has no string parser")
    }

    object Signum : NameImpl("signum") {
        override fun parse(der: ByteArray) = Name.fromAsn1(der)
        override fun parseString(dn: String) = Name.fromString(dn).asn1.toDer()
        fun toString(der: ByteArray) = Name.fromAsn1(der).toRfc2253String()
    }

    /**
     * Matching uses BC's default style (BCStyle). Strings use RFC4519Style: BCStyle reads and writes RDNs in ASN.1
     * order, not in the RFC 4514 order, and would turn every multi-RDN string around.
     */
    object BouncyCastle : NameImpl("bc") {
        override fun parse(der: ByteArray): X500Name = X500Name(BCStyle.INSTANCE, X500Name.getInstance(ASN1Primitive.fromByteArray(der)))
        override fun parseString(dn: String): ByteArray = X500Name(RFC4519Style.INSTANCE, dn).getEncoded(ASN1Encoding.DER)
        fun toString(der: ByteArray): String = X500Name(RFC4519Style.INSTANCE, X500Name.getInstance(ASN1Primitive.fromByteArray(der))).toString()
    }

    object Jca : NameImpl("jca") {
        override fun parse(der: ByteArray) = X500Principal(der)
        override fun parseString(dn: String): ByteArray = X500Principal(dn).encoded
    }

    override fun toString() = id

    companion object {
        val implementations = listOf(Signum, BouncyCastle, Jca)
    }
}

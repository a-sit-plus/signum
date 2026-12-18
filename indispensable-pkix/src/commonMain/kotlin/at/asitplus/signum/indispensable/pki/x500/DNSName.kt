package at.asitplus.signum.indispensable.pki.x500

import at.asitplus.cidre.IpAddress
import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.Asn1String
import at.asitplus.awesn1.crypto.pki.X509GeneralName
import at.asitplus.awesn1.runRethrowing
import at.asitplus.catchingUnwrapped

/**
 * RFC 5280 `dNSName` GeneralName CHOICE `[2]`.
 *
 * Lengths are checked generously, not against RFC 1034's 253 characters per name and 63 per label: certificates in
 * production exceed those. The caps [MAX_LENGTH] and [MAX_LABEL_LENGTH] only bound the work spent on a name.
 *
 * Names compare case-insensitively ([RFC 5280, Section 7.2](https://www.rfc-editor.org/rfc/rfc5280.html#section-7.2));
 * [value] keeps the case it was created with.
 */
class DNSName(
    val value: String,
    val allowWildcard: Boolean = true,
) : AbstractGeneralName() {
    override val equalityValue get() = value.lowercase()

    init {
        if (!value.all { it.code < 128 } || !validate(value, allowWildcard)) throw Asn1Exception("Invalid DNSName.")
    }

    override fun toString(): String = value

    companion object {
        operator fun invoke(value: Asn1String.IA5, allowWildcard: Boolean = true): DNSName =
            DNSName(value.value, allowWildcard)

        /** The longest name accepted, in characters. */
        const val MAX_LENGTH = 2048

        /** The longest label accepted, in characters. */
        const val MAX_LABEL_LENGTH = 255

        /** The longest dotted-quad IPv4 address; only names this short are probed for being an address. */
        private const val MAX_IPV4_TEXT_LENGTH = 15

        internal fun fromAsn1Model(src: X509GeneralName): DNSName = runRethrowing {
            DNSName((src as X509GeneralName.Dns).value, allowWildcard = true)
        }

        private fun validate(value: String, allowWildcard: Boolean): Boolean {
            if (value.isEmpty() || value.length > MAX_LENGTH) return false
            if (value.contains(' ') || value.startsWith('.') || value.endsWith('.')) return false

            // check if ip address is encoded as DNSName
            if (value.contains(':')) return false
            if (value.length <= MAX_IPV4_TEXT_LENGTH && catchingUnwrapped { IpAddress(value) }.isSuccess) return false

            var startIndex = 0
            while (startIndex < value.length) {
                val endIndex = value.indexOf('.', startIndex).let { if (it == -1) value.length else it }
                if (endIndex - startIndex !in 1..MAX_LABEL_LENGTH) return false

                val firstChar = value[startIndex]

                if (allowWildcard && startIndex == 0 && !firstChar.isLetterOrDigit()) {
                    if (
                        value.length < 3 ||
                        value.indexOf('*') != 0 ||
                        value.getOrNull(startIndex + 1) != '.' ||
                        value.getOrNull(startIndex + 2)?.let { !it.isLetterOrDigit() || it.code >= 128 } == true
                    ) return false
                } else if (!firstChar.isLetterOrDigit()) {
                    return false
                }

                for (i in (startIndex + 1) until endIndex) {
                    val c = value[i]
                    if (!c.isLetterOrDigit() && c != '-') return false
                }

                startIndex = endIndex + 1
            }

            return true
        }
    }
}

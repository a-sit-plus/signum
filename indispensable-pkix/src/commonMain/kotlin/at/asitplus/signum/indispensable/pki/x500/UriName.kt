package at.asitplus.signum.indispensable.pki.x500

import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.crypto.pki.X509GeneralName
import at.asitplus.awesn1.runRethrowing
import com.eygraber.uri.Uri

/**
 * RFC 5280 `uniformResourceIdentifier` GeneralName CHOICE `[6]`. In a name constraint, [value] is a bare host or, with a
 * leading dot, a domain.
 *
 * The host of a URI ends up in [hostDNS] or [hostIP]. A URI without an authority, such as `urn:uuid:…`, has no host, and
 * both are `null`. A path validator must reject such a URI wherever a URI name constraint applies
 * ([RFC 5280, Section 4.2.1.10](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.10)).
 *
 * Scheme and host compare case-insensitively, everything else exactly.
 *
 * @throws Asn1Exception if [value] has an authority without a valid DNS name or IP address, or is no URI at all
 */
class UriName(
    val value: String,
    val allowWildcard: Boolean = false,
) : AbstractGeneralName() {

    @Deprecated("This is the whole URI, not its host", ReplaceWith("value"))
    val host: String get() = value

    val hostDNS: DNSName?
    val hostIP: IPAddressName?

    init {
        val hostStr = Uri.parse(value).host ?: value

        val (tmpHostDNS, tmpHostIP) = when {
            hostStr.startsWith("[") && hostStr.endsWith("]") -> {
                // IPv6 in brackets
                val ipv6Host = hostStr.removePrefix("[").removeSuffix("]")
                null to runCatching { IPAddressName.fromString(ipv6Host) }.getOrNull()
            }

            else -> {
                // Try DNS first
                val normalizedHost = hostStr.removePrefix(".")
                val dns = runCatching { DNSName(normalizedHost, allowWildcard) }.getOrNull()
                val ip = if (dns == null) runCatching { IPAddressName.fromString(hostStr) }.getOrNull() else null
                dns to ip
            }
        }

        hostDNS = tmpHostDNS
        hostIP = tmpHostIP
        if (hostDNS == null && hostIP == null && !URI_WITHOUT_AUTHORITY.matches(value)) {
            throw Asn1Exception("Invalid URI name: $value")
        }
    }

    /** [value] with scheme and host in lower case ([RFC 5280, Section 7.4](https://www.rfc-editor.org/rfc/rfc5280.html#section-7.4)). */
    override val equalityValue: String
        get() {
            if (hostDNS == null && hostIP == null) return value.substringBefore(':').lowercase() + ":" + value.substringAfter(':')
            val slashes = value.indexOf("//")
            if (slashes < 0) return value.lowercase()
            val authority = slashes + 2
            val end = value.indexOfAny(charArrayOf('/', '\\', '?', '#'), authority).let { if (it < 0) value.length else it }
            val host = maxOf(authority, value.lastIndexOf('@', end - 1) + 1)
            return value.substring(0, authority).lowercase() + value.substring(authority, host) +
                    value.substring(host, end).lowercase() + value.substring(end)
        }

    override fun toString(): String = value

    companion object {
        /** RFC 3986: a scheme, followed by a path, which must not start with `//`, and the characters a URI may hold. */
        private val URI_WITHOUT_AUTHORITY = Regex("[A-Za-z][A-Za-z0-9+.-]*:(?!//)[A-Za-z0-9._~:/?#@!\$&'()*+,;=%-]+")

        internal fun fromAsn1Model(src: X509GeneralName): UriName = runRethrowing {
            UriName((src as X509GeneralName.UniformResourceIdentifier).value, allowWildcard = false)
        }
    }
}

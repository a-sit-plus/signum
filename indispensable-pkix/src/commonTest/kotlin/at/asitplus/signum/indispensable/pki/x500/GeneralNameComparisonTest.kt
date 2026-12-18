package at.asitplus.signum.indispensable.pki.x500

import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.crypto.pki.X509GeneralName
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.GeneralName
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf

private class Names(val description: String, val one: GeneralName, val other: GeneralName)

/** RFC 5280 Sections 7.2, 7.4 and 7.5: which parts of a name compare case-insensitively. */
val GeneralNameComparisonTest by matrixSuite {

    "Names that mean the same" - {
        val pairs = listOf(
            Names("DNS names that differ in case", DNSName("Example.COM"), DNSName("example.com")),
            Names("wildcard DNS names that differ in case", DNSName("*.Example.com"), DNSName("*.example.com")),
            Names("email addresses whose host differs in case", RFC822Name("Me@Example.com"), RFC822Name("Me@example.COM")),
            Names("email domains that differ in case", RFC822Name(".Example.com"), RFC822Name(".example.com")),
            Names("URIs whose scheme and host differ in case", UriName("HTTPS://User@Example.com:443/Path"), UriName("https://User@example.COM:443/Path")),
            Names("URIs without a path whose host differs in case", UriName("https://Example.com"), UriName("https://example.com")),
            Names("URI constraints that differ in case", UriName(".Example.com"), UriName(".example.com")),
            Names("IPv6 URIs that differ in case", UriName("https://[2001:DB8::1]/"), UriName("https://[2001:db8::1]/")),
            Names("URIs without a host whose scheme differs in case", UriName("URN:isbn:0451450523"), UriName("urn:isbn:0451450523")),
        )
        pairs.asData(nameFn = { it.description }) - { pair ->
            "are equal" { pair.one shouldBe pair.other }
            "have the same hash code" { pair.one.hashCode() shouldBe pair.other.hashCode() }
        }
    }

    "Names that differ beyond the case of their host" - {
        listOf(
            Names("email addresses whose local part differs in case", RFC822Name("me@example.com"), RFC822Name("Me@example.com")),
            Names("URIs whose path differs in case", UriName("https://example.com/a"), UriName("https://example.com/A")),
            Names("URIs whose query differs in case", UriName("https://example.com?a"), UriName("https://example.com?A")),
            Names("URIs whose user differs in case", UriName("https://a@example.com"), UriName("https://A@example.com")),
            Names("URIs without a host that differ after the scheme", UriName("urn:isbn:a"), UriName("urn:isbn:A")),
        ).asData(nameFn = { it.description }) test { pair -> pair.one shouldNotBe pair.other }
    }

    "A decoded name keeps its case" {
        GeneralName.fromAsn1(DNSName("Example.com").asn1.toDer()).shouldBeInstanceOf<DNSName>().value shouldBe "Example.com"
    }
}

/** RFC 5280 Section 4.2.1.6: a URI needs a scheme and a scheme-specific part, and a host only if it has an authority. */
val UriNameTest by matrixSuite {

    "A URI without an authority" - {
        listOf(
            "urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6", "mailto:me@example.com", "tag:example.com,2005:a", "file:/etc/hosts",
        ).asData(nameFn = { it }) - { uri ->
            "has no host" {
                UriName(uri).let { it.hostDNS.shouldBeNull(); it.hostIP.shouldBeNull() }
            }
            "survives a round trip through DER" {
                GeneralName.fromAsn1(UriName(uri).asn1.toDer()).shouldBeInstanceOf<UriName>().value shouldBe uri
            }
        }
    }

    "A URI with an authority" - {
        "keeps its whole text in value" { UriName("https://example.com:443/path").value shouldBe "https://example.com:443/path" }
        "has a DNS name as its host" { UriName("https://example.com:443/path").hostDNS shouldBe DNSName("example.com") }
        "has an IP address as its host" { UriName("https://192.0.2.1/").hostIP shouldBe IPAddressName.fromString("192.0.2.1") }
    }

    "What is no URI" - {
        val rejected = listOf(
            "an empty string" to "",
            "an authority without a host" to "ldap:///CN=example",
            "an authority whose host is no DNS name" to "https://not_a_host/",
            "a scheme without anything after it" to "urn:",
            "a relative reference" to "path/to/somewhere",
            "a scheme that starts with a digit" to "1a:b",
            "a backslash, which browsers read as a slash" to "https:\\\\example.com",
            "a space" to "urn:a b",
            "a line break" to "urn:a\nb",
        )
        rejected.asData(nameFn = { it.first }) - { (_, text) ->
            "cannot be constructed" { shouldThrow<Asn1Exception> { UriName(text) } }
            "decodes to an unknown name" {
                @OptIn(at.asitplus.signum.SignumInternals::class)
                GeneralName.fromAsn1(X509GeneralName.UniformResourceIdentifier(text)).shouldBeInstanceOf<GeneralName.Unknown>()
            }
        }
    }
}

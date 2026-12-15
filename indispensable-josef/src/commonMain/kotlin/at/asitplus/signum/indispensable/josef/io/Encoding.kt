package at.asitplus.signum.indispensable.josef.io

import kotlinx.serialization.json.Json

/**
 * JSON Serializer, preconfigured with JOSE-compliant settings:
 * ```kotlin
 * prettyPrint = false
 * encodeDefaults = false
 * classDiscriminator = "type"
 * ignoreUnknownKeys = true
 * ```
 *
 * It caps neither the input size nor anything but kotlinx.serialization's nesting depth: cap untrusted input yourself
 * before decoding it (see "Decoding Untrusted Input" in the _Indispensable_ manual,
 * <https://a-sit-plus.github.io/signum/indispensable/#decoding-untrusted-input>).
 */
val joseCompliantSerializer by lazy {
    Json {
        prettyPrint = false
        encodeDefaults = false
        classDiscriminator = "type"
        ignoreUnknownKeys = true
    }
}

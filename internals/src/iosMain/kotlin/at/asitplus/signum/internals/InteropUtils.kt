@file:OptIn(ExperimentalForeignApi::class)

package at.asitplus.signum.internals

import kotlinx.cinterop.*
import platform.CoreFoundation.*
import platform.Foundation.*
import platform.posix.memcpy
import kotlin.experimental.ExperimentalNativeApi
import kotlin.native.ref.createCleaner

fun NSData.toByteArray(): ByteArray {
    if(length>Int.MAX_VALUE.toULong()) throw IndexOutOfBoundsException("length is too large")
    return ByteArray(length.toInt()).apply {
        if (length > 0uL)
            usePinned {
                memcpy(it.addressOf(0), bytes, length)
            }
    }
}

@OptIn(BetaInteropApi::class)
fun ByteArray.toNSData(): NSData = memScoped {
    NSData.create(bytes = allocArrayOf(this@toNSData), length = this@toNSData.size.toULong())
}

fun NSError.toNiceString(): String {
    val sb = StringBuilder("[${if(domain != null) "$domain error, " else ""}code $code] $localizedDescription\n")
    localizedFailureReason?.let { sb.append("Because: $it") }
    localizedRecoverySuggestion?.let { sb.append("Try: $it") }
    localizedRecoveryOptions?.let { sb.append("Try also:\n - ${it.joinToString("\n - ")}\n") }
    return sb.toString()
}

class CoreFoundationException(val nsError: NSError): RuntimeException(nsError.toNiceString())
class corecall private constructor(val error: CPointer<CFErrorRefVar>, @PublishedApi internal val memScope: MemScope) {
    /** Produce a Core Foundation reference whose lifetime is equal to that of the corecall */
    inline fun <reified T: CFTypeRef?> Any?.giveToCF() =
        giveToCFInternal<T>(this, memScope::defer)
    /** Helper for calling Core Foundation functions, and bridging exceptions across.
     *
     * Usage:
     * ```
     * corecall { SomeCoreFoundationFunction(arg1, arg2, ..., error) }
     * ```
     * `error` is provided by the implicit receiver object, and will be mapped to a
     * `CoreFoundationException` if an error occurs.
     */
    companion object {
        @OptIn(BetaInteropApi::class)
        operator fun <T> invoke(call: corecall.()->T?) : T {
            memScoped {
                val errorH = alloc<CFErrorRefVar>()
                val result = corecall(errorH.ptr, this@memScoped).call()
                val error = errorH.value
                when {
                    (result != null) && (error == null) -> return result
                    (result == null) && (error != null) ->
                        throw CoreFoundationException(error.takeFromCF<NSError>())
                    else -> throw IllegalStateException("Invalid state returned by Core Foundation call")
                }
            }
        }
    }
}
class SwiftException(message: String): RuntimeException(message)
class swiftcall private constructor(val error: CPointer<ObjCObjectVar<NSError?>>) {
    /** Helper for calling swift-objc-mapped functions, and bridging exceptions across.
     *
     * Usage:
     * ```
     * swiftcall { SwiftObj.func(arg1, arg2, .., argN, error) }
     * ```
     * `error` is provided by the implicit receiver object, and will be mapped to a
     * `SwiftException` if the swift call throws.
     */
    companion object {
        @OptIn(BetaInteropApi::class)
        operator fun <T> invoke(call: swiftcall.()->T?): T {
            memScoped {
                val errorH = alloc<ObjCObjectVar<NSError?>>()
                val result = swiftcall(errorH.ptr).call()
                val error = errorH.value
                when {
                    (result != null) && (error == null) -> return result
                    (result == null) && (error != null) -> throw SwiftException(error.toNiceString())
                    else -> throw IllegalStateException("Invalid state returned by Swift")
                }
            }
        }
    }
}

/**
 * Holds a Core Foundation reference and releases it when this wrapper is garbage-collected.
 * Create instances using [adopt] (takes over an already-retained reference) or [manage] (retains the reference first).
 */
@OptIn(ExperimentalNativeApi::class)
class OwnedCFValue<T: CFTypeRef?> constructor(val value: T) {
    @Suppress("UNUSED")
    private val cleaner = createCleaner(value,) { if (it != null) CFRelease(it) }
}

@Suppress("NOTHING_TO_INLINE") inline fun <T: CFTypeRef?> T.adopt() = OwnedCFValue(this)
@Suppress("NOTHING_TO_INLINE") inline fun <T: CFTypeRef?> T.manage() = OwnedCFValue(this.also { it?.let(::CFRetain) })

/**
 * Converts [v] to a Core Foundation reference, registering the release of any retained bridge through [defer].
 * `null` stays `null`, [Boolean]s map to `kCFBooleanTrue`/`kCFBooleanFalse`, and [CValuesRef]s are passed through.
 */
inline fun <reified T: CFTypeRef?> giveToCFInternal(v: Any?, defer: (()->Unit)->Unit) = when (v) {
    null -> null
    is Boolean -> if (v) kCFBooleanTrue else kCFBooleanFalse
    is CValuesRef<*> -> v
    else -> CFBridgingRetain(v).also { ref -> defer { CFRelease(ref) } }
} as T

/** Produce a Core Foundation reference whose lifetime is that of the containing [DeferScope] */
context (scope: DeferScope)
inline fun <reified T: CFTypeRef?> Any?.giveToCF() = giveToCFInternal<T>(this, scope::defer)

/** Bridges this Core Foundation reference to [T] and transfers ownership, i.e., it consumes one retain count. */
inline fun <reified T> CFTypeRef?.takeFromCF() = CFBridgingRelease(this) as T

/** Converts this Core Foundation string to a Kotlin [String]. The receiver stays valid. */
fun CFStringRef?.toKotlinString() = CFRetain(this!!).takeFromCF<String>()

/**
 * Creates a mutable Core Foundation dictionary from [pairs]. Keys and values are converted using [giveToCF].
 * The dictionary is released when the containing [DeferScope] ends.
 */
context (scope: DeferScope)
fun cfDictionaryOf(vararg pairs: Pair<*,*>): CFMutableDictionaryRef {
    val dict = CFDictionaryCreateMutable(null, pairs.size.toLong(),
        kCFTypeDictionaryKeyCallBacks.ptr, kCFTypeDictionaryValueCallBacks.ptr)!!
    scope.defer { CFRelease(dict) } // free it after the memscope finishes
    pairs.forEach { (k,v) -> dict[k] = v }
    return dict
}

/** Receiver of [createCFDictionary]: collects key-value pairs using [mapsTo] and [map]. */
class CFDictionaryInitScope private constructor() {
    private val pairs = mutableListOf<Pair<*,*>>()

    fun map(pair: Pair<*,*>) { pairs.add(pair) }
    infix fun Any?.mapsTo(other: Any?) { map(this to other) }

    companion object {
        context (scope: DeferScope)
        fun resolve(fn: CFDictionaryInitScope.()->Unit) =
            cfDictionaryOf(*CFDictionaryInitScope().apply(fn).pairs.toTypedArray())
    }
}
/**
 * Creates a mutable Core Foundation dictionary from the pairs declared in [pairs], e.g., `kSecClass mapsTo kSecClassKey`.
 * The dictionary is released when the containing [DeferScope] ends.
 */
context (scope: DeferScope)
fun createCFDictionary(pairs: CFDictionaryInitScope.()->Unit) =
    CFDictionaryInitScope.resolve(pairs)

/** Looks up [key] and returns the value as an [OwnedCFValue], i.e., retained independently of this dictionary. */
inline fun <reified T: CFTypeRef?> CFDictionaryRef.get(key: Any?): OwnedCFValue<T> = memScoped {
    (CFDictionaryGetValue(this@get, key.giveToCF()) as T).manage()
}
/** Looks up [key] and bridges the value to [T], leaving this dictionary's own reference intact. */
inline fun <reified T> CFDictionaryRef.getAndTake(key: Any?): T = memScoped {
    CFDictionaryGetValue(this@getAndTake, key.giveToCF())?.also(::CFRetain).takeFromCF<T>()
}


@Suppress("NOTHING_TO_INLINE")
inline operator fun CFMutableDictionaryRef.set(key: Any?, value: Any?) = memScoped {
    CFDictionarySetValue(this@set, key.giveToCF(), value.giveToCF())
}

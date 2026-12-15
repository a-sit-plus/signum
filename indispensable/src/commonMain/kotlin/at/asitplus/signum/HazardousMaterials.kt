package at.asitplus.signum

@RequiresOptIn(message = "Access to potentially hazardous cryptographic functions requires explicit opt-in. Specify @OptIn(HazardousMaterials::class). These accessors are unstable and may change without warning.")
/**
 * This is dangerous. It is exposed if you know what you are doing. You very likely don't actually need it.
 *
 * It marks insecure primitives (unauthenticated or ECB modes, PKCS#1 v1.5 and unpadded RSA encryption, manual nonces)
 * and every declaration that hands one out, such as the `innerCipher` of an encrypt-then-MAC algorithm or a lookup
 * over all RSA encryption paddings. The marker gates naming such a declaration, not holding a value obtained from it.
 */
@Repeatable
annotation class HazardousMaterials(val message: String="")

/** Opt-in marker for declarations that are public for language reasons only. [message] is an optional additional note. */
@RequiresOptIn(message = "This is internal to Signum and only publicly visible for language reasons. There are no guarantees as to its stability.")
@Repeatable
annotation class SignumInternals(val message: String="")

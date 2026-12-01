package at.asitplus.signum.indispensable.sign

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.Signature
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlin.jvm.JvmInline

open class UserInitiatedCancellation(message: String?, cause: Throwable?): Throwable(message, cause)
class UnlockFailed(message: String? = null, cause: Throwable? = null) : UserInitiatedCancellation(message, cause)

sealed interface SignatureResult<out T: Signature> {
    /** The signature succeeded. A signature is contained. */
    @JvmInline value class Success<T: Signature>(val signature: T): SignatureResult<T>
    /** The signature failed for expected reasons. Typically, this is because the user cancelled the operation. */
    @JvmInline value class Failure(val problem: UserInitiatedCancellation): SignatureResult<Nothing>

    companion object {
        /**
         * Runs [fn] and wraps its outcome: a returned signature becomes [Success], a thrown
         * [UserInitiatedCancellation] becomes [Failure]. Any other exception is rethrown.
         *
         * Coroutine cancellation is never wrapped: if the calling coroutine is cancelled before or while [fn] runs,
         * this throws `CancellationException` instead of returning a result.
         */
        suspend inline fun <SigT: Signature> make(fn: ()->SigT): SignatureResult<SigT> {
            currentCoroutineContext().ensureActive()
            return catchingUnwrapped(fn).fold(
                onSuccess = {
                    currentCoroutineContext().ensureActive()
                    Success(it)
                },
                onFailure = {
                    currentCoroutineContext().ensureActive()
                    if (it is UserInitiatedCancellation) Failure(it) else throw it
                }
            )
        }
    }
}
/** Retrieves the contained signature, asserting it exists. If it does not exist, throws the contained problem. */
val <T: Signature> SignatureResult<T>.signature: T get() = when (this) {
    is SignatureResult.Success -> this.signature
    is SignatureResult.Failure -> throw this.problem
}

/** Modifies the contained [Signature], usually in order to reinterpret it as a more narrow type. */
inline fun <T: Signature, S: Signature> SignatureResult<T>.map(block: (T)->S) =
    when (this) {
        is SignatureResult.Success -> SignatureResult.Success(block(this.signature))
        is SignatureResult.Failure -> this
    }

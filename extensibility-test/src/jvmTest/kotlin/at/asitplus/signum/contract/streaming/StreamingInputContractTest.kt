package at.asitplus.signum.contract.streaming

import at.asitplus.signum.test.isolatedScenario
import at.asitplus.testballoon.matrix.matrixSuite

// Every scenario runs through isolatedScenario (fresh provider registry), see StreamingScenarios.kt.

private fun scenario(method: String, vararg arguments: String) =
    isolatedScenario(StreamingScenarios::class.java, method, *arguments)

private val ops = listOf(DIGEST, MAC)
private val inputs = listOf(ONE_SHOT, REITERABLE)
private val algorithms = listOf("SHA-256", "SHA-384", "SHA-512")

private fun describeEarly(how: String) = when (how) {
    NOT_OFFERED -> "returns null without contacting the HSM"
    INIT_UNSUPPORTED -> "the HSM answers 'unsupported' when the session is opened"
    INIT_UNSUPPORTED_THROWS -> "the provider throws UnsupportedCryptoException when the session is opened"
    INIT_REFUSED -> "the connection is refused when the session is opened"
    INIT_HTTP_503 -> "the HSM answers 503 when the session is opened"
    else -> how
}

private fun describeLate(how: String) = when (how) {
    FINAL_UNSUPPORTED -> "answers 'unsupported' after the full upload (null)"
    FINAL_UNSUPPORTED_THROWS -> "throws UnsupportedCryptoException after the full upload"
    PEEK_NULL -> "obtains the iterator, reads nothing and returns null"
    PEEK_THROWS -> "obtains the iterator, reads nothing and throws UnsupportedCryptoException"
    REFUSED -> "loses the connection at the third chunk"
    else -> how
}

private fun describePosition(position: String) = when (position) {
    FINAL -> "after all $CHUNKS chunks, at the final request"
    COLLECTED -> "after collecting the whole input into one request"
    else -> "at chunk $position of $CHUNKS"
}

val StreamingDeclineBeforeIteratorTest by matrixSuite {
    for (op in ops) for (input in inputs) {
        for (how in listOf(NOT_OFFERED, INIT_UNSUPPORTED, INIT_UNSUPPORTED_THROWS, INIT_REFUSED, INIT_HTTP_503)) {
            test("$op, $input input: newer HSM declines before obtaining the iterator (${describeEarly(how)}); older HSM receives the complete input") {
                scenario("earlyDecline", op, input, how)
            }
        }
    }
}

val StreamingDeclineAfterIteratorTest by matrixSuite {
    for (op in ops) for (input in inputs) {
        for (how in listOf(FINAL_UNSUPPORTED, FINAL_UNSUPPORTED_THROWS)) {
            test("$op, $input input: newer HSM ${describeLate(how)} fails with IllegalStateException without trying the older HSM") {
                scenario("lateDecline", op, input, how)
            }
        }
        for (how in listOf(PEEK_NULL, PEEK_THROWS)) {
            test("$op, $input input: a provider that ${describeLate(how)} fails with IllegalStateException without trying the older HSM") {
                scenario("peekDecline", op, input, how)
            }
        }
    }
}

val StreamingFailureAfterIteratorTest by matrixSuite {
    for (op in ops) for (input in inputs) {
        for (position in listOf("1", "3", "$CHUNKS", FINAL, COLLECTED)) {
            test("$op, $input input: connection refused ${describePosition(position)} ends the operation with that failure without trying the older HSM") {
                scenario("outage", op, input, position, REFUSED)
            }
        }
        for (kind in listOf(HTTP_503, MALFORMED)) {
            test("$op, $input input: $kind at chunk 3 of $CHUNKS ends the operation with that failure without trying the older HSM") {
                scenario("outage", op, input, "3", kind)
            }
        }
    }
}

val StreamingOneShotInputStaysWithAttemptTest by matrixSuite {
    for (op in ops) for (outcome in listOf(FINAL_UNSUPPORTED, FINAL_UNSUPPORTED_THROWS, PEEK_NULL, PEEK_THROWS, REFUSED)) {
        test("$op, one-shot input: when the newer provider ${describeLate(outcome)}, the stream is iterated once, the older HSM sees nothing and the unread rest stays unread") {
            scenario("oneShotStays", op, outcome)
        }
    }
}

val BuiltInHmacNestedDigestLookupTest by matrixSuite {
    for (input in inputs) {
        for (how in listOf(NOT_OFFERED, INIT_UNSUPPORTED, INIT_UNSUPPORTED_THROWS, INIT_REFUSED)) {
            test("built-in HMAC, $input input: inner digest lookup exhausts before the message iterator is obtained (${describeEarly(how)}); older MAC provider computes the tag over the full message") {
                scenario("nestedEarly", input, how)
            }
        }
        for (position in listOf("1", "3", "$CHUNKS", FINAL)) {
            test("built-in HMAC, $input input: inner digest connection refused at message ${describePosition(position)} ends the MAC operation; neither the older digest nor the older MAC provider is tried") {
                scenario("nestedLate", input, position, REFUSED)
            }
        }
        for (kind in listOf(FINAL_UNSUPPORTED, FINAL_UNSUPPORTED_THROWS)) {
            test("built-in HMAC, $input input: inner digest ${describeLate(kind)} fails the MAC with IllegalStateException; neither the older digest nor the older MAC provider is tried") {
                scenario("nestedLate", input, FINAL, kind)
            }
        }
    }
}

/**
 * The inner digest provider has obtained its own iterator (key pad + message) and fails on the key-pad chunk, before
 * the built-in HMAC has read any message chunk. The MAC lookup then falls through to an older MAC provider.
 * This follows from MAC providers being able to decline until they obtain the (message) iterator.
 */
val BuiltInHmacFallsBackToOlderMacWhenInnerDigestFailsOnKeyPadTest by matrixSuite {
    for (input in inputs) {
        test("built-in HMAC, $input input: inner digest connection refused while uploading the key pad, before any message chunk is read; older MAC provider computes the tag over the full message") {
            scenario("nestedKeyPadFailure", input)
        }
    }
}

val StreamingResultMatchesJcaTest by matrixSuite {
    for (op in ops) for (input in inputs) for (alg in algorithms) for (streaming in listOf(true, false)) {
        test("$op $alg, $input input, ${if (streaming) "uploaded chunk by chunk" else "uploaded in one request"}: remote result equals the JCA result") {
            scenario("success", op, input, alg, streaming.toString())
        }
    }
    for (input in inputs) for (alg in algorithms) {
        test("built-in HMAC $alg over the remote streaming digest, $input input: tag equals the JCA HMAC") {
            scenario("nestedSuccess", input, alg)
        }
    }
}

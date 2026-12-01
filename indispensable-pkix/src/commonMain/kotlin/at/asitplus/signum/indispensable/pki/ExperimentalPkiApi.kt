package at.asitplus.signum.indispensable.pki

/**
 * Marks elements of the certificate validation (PKI) API as experimental and subject to change.
 * This includes all certificate path validation logic, constraint processing (e.g., NameConstraints),
 * and any general name comparison or restriction checks.
 *
 * Declared in `indispensable-pkix`. It currently gates the validators and policy-tree types in
 * [at.asitplus.signum.indispensable.pki.validate].
 */
@RequiresOptIn(
    message = "This API is part of the experimental certificate validation feature. " +
            "It may not yet handle everything according to spec, could contain vulnerabilities, may change without notice, or eat your cat. " +
            "Specify @OptIn(ExperimentalPkiApi::class)"
)
annotation class ExperimentalPkiApi(val message: String = "")

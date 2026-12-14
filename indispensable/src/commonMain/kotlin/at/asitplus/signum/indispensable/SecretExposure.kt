package at.asitplus.signum.indispensable

@RequiresOptIn(message = "Access to secret and private key material requires explicit opt-in. Specify @OptIn(SecretExposure::class). Make sure that you actually want to externalise a secret. Check yourself, before you really, really, wreck yourself!")
/**
 * This guards a secret. Do not expose it lightly!
 *
 * It marks every declaration through which secret or private key material leaves a key object: raw key bytes and
 * components (such as `SymmetricKey.secretKey`, `EcdsaPrivateKey.privateKey`, `RsaPrivateKey.prime1`), encodings that
 * contain the secret (PKCS#8, PKCS#1, SEC1, a symmetric JWK or COSE key) and private key export from signers.
 *
 * The marker gates naming such a declaration, not holding a key: passing a key to an operation, or converting it into
 * a platform key object, needs no opt-in. It is a guard against accidental exposure, not a security boundary.
 */
annotation class SecretExposure

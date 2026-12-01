package at.asitplus.signum.dsl

/** Configure hardware-backed storage (Keymaster/StrongBox) for this key. Unset by default. */
val AndroidSigningKeyConfiguration.hardware get() =
    childOrNull("HARDWARE", ::AndroidKeymasterConfiguration)

/** Configure the biometric prompt shown when this signer needs to unlock its key. */
val AndroidSignerConfiguration.unlockPrompt get() =
    childOrDefault("UNLOCK_PROMPT", ::AndroidUnlockPromptConfiguration)

/** Configure the biometric prompt shown for this signing operation. */
val AndroidSignerSigningConfiguration.unlockPrompt get() =
    childOrDefault("UNLOCK_PROMPT", ::AndroidUnlockPromptConfiguration)

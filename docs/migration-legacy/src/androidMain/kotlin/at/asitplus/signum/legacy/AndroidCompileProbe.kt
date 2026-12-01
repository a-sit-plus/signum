package at.asitplus.signum.legacy

import at.asitplus.signum.supreme.os.AndroidKeyStoreProvider

/** Compile-only probe: the Android-specific legacy API resolves. */
internal fun androidProbe() = AndroidKeyStoreProvider

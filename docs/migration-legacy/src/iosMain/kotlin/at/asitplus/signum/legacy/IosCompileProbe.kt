package at.asitplus.signum.legacy

import at.asitplus.signum.supreme.os.IosKeychainProvider

/** Compile-only probe: the iOS-specific legacy API resolves. */
internal fun iosProbe() = IosKeychainProvider

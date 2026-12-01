package at.asitplus.signum

internal actual fun Throwable.isPlatformFatal(): Boolean =
    this is VirtualMachineError || this is ThreadDeath || this is InterruptedException || this is LinkageError

package at.asitplus.signum.indispensable.pki.x500

import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.pki.GeneralName

/** Base class for [GeneralName]s that are equal if they are of the same class and their [equalityValue] is equal (arrays are compared by content). */
abstract class AbstractGeneralName : GeneralName {
    override val sourceRepresentation = SourceRepresentationStorage()
    protected abstract val equalityValue: Any

    override fun equals(other: Any?): Boolean =
        other is AbstractGeneralName && this::class == other::class &&
                (equalityValue contentEqualsIfArray other.equalityValue)

    override fun hashCode(): Int = 31 * this::class.hashCode() + equalityValue.contentHashCodeIfArray()
}

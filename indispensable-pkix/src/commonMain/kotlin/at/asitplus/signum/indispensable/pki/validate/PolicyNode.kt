package at.asitplus.signum.indispensable.pki.validate

import at.asitplus.signum.indispensable.pki.ExperimentalPkiApi
import at.asitplus.awesn1.*
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.signum.HazardousMaterials
import at.asitplus.signum.indispensable.pki.extn.PolicyQualifierInfo

/** A node of the valid policy tree used by certificate policy processing ([RFC 5280, Section 6.1](https://www.rfc-editor.org/rfc/rfc5280.html#section-6.1)). Experimental, as flagged by [HazardousMaterials]. */
@HazardousMaterials("Experimental, subject to change, will eat your cat!")
class PolicyNode(
    val parent: PolicyNode?,
    val validPolicy: ObjectIdentifier,
    qualifierSet: Set<PolicyQualifierInfo> = emptySet(),
    val criticalityIndicator: Boolean,
    expectedPolicySet: Set<ObjectIdentifier> = emptySet(),
    generatedByPolicyMapping: Boolean
) {
    val children = mutableSetOf<PolicyNode>()
    val qualifierSet: MutableSet<PolicyQualifierInfo> = qualifierSet.toMutableSet()
    val expectedPolicySet: MutableSet<ObjectIdentifier> = expectedPolicySet.toMutableSet()
    private var originalExpectedPolicySet = !generatedByPolicyMapping
    private val depth: Int = (parent?.depth ?: -1) + 1
    var isImmutable: Boolean = false
        private set

    init {
        parent?.addChild(this)
    }

    private fun addChild(child: PolicyNode) {
        children += child
    }

    constructor(parent: PolicyNode?, node: PolicyNode) : this(
        parent = parent,
        validPolicy = node.validPolicy,
        qualifierSet = node.qualifierSet,
        criticalityIndicator = node.criticalityIndicator,
        expectedPolicySet = node.expectedPolicySet,
        generatedByPolicyMapping = false
    )

    fun addExpectedPolicy(expectedPolicy: ObjectIdentifier) {
        check(!isImmutable) { "PolicyNode is immutable" }
        if (originalExpectedPolicySet) {
            expectedPolicySet.clear()
            originalExpectedPolicySet = false
        }
        expectedPolicySet += expectedPolicy
    }

    @ExperimentalPkiApi
    fun prune(minDepth: Int) {
        check(!isImmutable) { "PolicyNode is immutable" }

        if (children.isEmpty()) return

        val it = children.iterator()
        while (it.hasNext()) {
            val node = it.next()
            node.prune(minDepth)
            if (node.children.isEmpty() && minDepth > this.depth + 1) {
                it.remove()
            }
        }
    }

    fun deleteChild(child: PolicyNode) {
        check(!isImmutable) { "PolicyNode is immutable" }
        children -= child
    }

    fun copyTree(): PolicyNode = copyTreeInternal(null)

    // The constructor attaches the copy to its parent, so recursive calls may ignore the returned node.
    @IgnorableReturnValue
    private fun copyTreeInternal(parent: PolicyNode?): PolicyNode =
        PolicyNode(parent, this).also { newNode ->
            children.forEach { it.copyTreeInternal(newNode) }
        }

    fun getPolicyNodes(targetDepth: Int): Set<PolicyNode> =
        buildSet { getPolicyNodes(targetDepth, this) }

    private fun getPolicyNodes(targetDepth: Int, acc: MutableSet<PolicyNode>) {
        if (depth == targetDepth) {
            acc += this
        } else {
            children.forEach { it.getPolicyNodes(targetDepth, acc) }
        }
    }

    fun getPolicyNodesExpected(
        depth: Int,
        expectedOID: ObjectIdentifier,
        matchAny: Boolean
    ): Set<PolicyNode> = if (expectedOID == KnownOIDs.anyPolicy) {
        getPolicyNodes(depth)
    } else {
        buildSet { getPolicyNodesExpected(depth, expectedOID, matchAny, this) }
    }

    /** Collects into [acc], so that every node is visited once and no set is built per level. */
    private fun getPolicyNodesExpected(
        depth: Int,
        expectedOID: ObjectIdentifier,
        matchAny: Boolean,
        acc: MutableSet<PolicyNode>,
    ) {
        if (this.depth < depth) {
            children.forEach { it.getPolicyNodesExpected(depth, expectedOID, matchAny, acc) }
        } else if (
            (matchAny && KnownOIDs.anyPolicy in expectedPolicySet) ||
            (!matchAny && expectedOID in expectedPolicySet)
        ) {
            acc += this
        }
    }

    fun getPolicyNodesValid(depth: Int, validOID: ObjectIdentifier): Set<PolicyNode> =
        buildSet { getPolicyNodesValid(depth, validOID, this) }

    /** Collects into [acc], so that every node is visited once and no set is built per level. */
    private fun getPolicyNodesValid(depth: Int, validOID: ObjectIdentifier, acc: MutableSet<PolicyNode>) {
        if (this.depth < depth) {
            children.forEach { it.getPolicyNodesValid(depth, validOID, acc) }
        } else if (validPolicy == validOID) {
            acc += this
        }
    }

    fun getAllSubtreeQualifiers(): Set<PolicyQualifierInfo> {
        val result = mutableSetOf<PolicyQualifierInfo>()
        fun traverse(node: PolicyNode) {
            result += node.qualifierSet
            node.children.forEach { traverse(it) }
        }
        traverse(this)
        return result
    }

    override fun toString(): String {
        return "PolicyNode(" +
                "parent=${parent?.validPolicy}, " +
                "validPolicy=$validPolicy, " +
                "criticalityIndicator=$criticalityIndicator, " +
                "children=$children, " +
                "qualifierSet=$qualifierSet, " +
                "expectedPolicySet=$expectedPolicySet, " +
                "originalExpectedPolicySet=$originalExpectedPolicySet, " +
                "depth=$depth, " +
                "isImmutable=$isImmutable" +
                ")"
    }
}

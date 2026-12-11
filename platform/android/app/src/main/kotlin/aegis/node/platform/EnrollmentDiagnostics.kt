package aegis.node.platform

/** Closed diagnostic labels only; never expose provider messages, paths, IDs or credentials.
 * These stages do not change recovery, enrollment, or key authority. */
internal enum class EnrollmentStage(val code: Int) {
    NODE_ID(-101), SLOT_ACCESS(-102), SLOT_PRECONDITION(-103),
    MARKER_PUBLISH(-104), KEYSTORE_OPEN(-105), SEAL_KEY(-106),
    SIGNING_KEY(-107), EXISTING_KEY(-108), NATIVE_ENROLL(-109),
    AGENT_REDEEM(-110), AGENT_SEAL(-111), METADATA(-112),
    BROWSER_REQUEST(-113), BROWSER_RETURN(-114), KEY_CLEANUP(-115),
    INTENT_PUBLISH(-116), NODE_SEAL(-117), NATIVE_PROOF(-118),
    NODE_TRANSPORT(-119), SDK_UNSUPPORTED(-120)
}
internal class EnrollmentFailure(val stage: EnrollmentStage) : IllegalStateException(stage.name)
internal inline fun <T> enrollmentStage(stage: EnrollmentStage, block: () -> T): T =
    try { block() }
    catch (e: EnrollmentFailure) { throw e }
    catch (_: Exception) { throw EnrollmentFailure(stage) }
internal fun enrollmentFailureMessage(stage: EnrollmentStage): String =
    "Enrollment refused or failed [${stage.code} ${stage.name}]; reconcile before retry"

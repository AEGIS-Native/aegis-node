package aegis.node.platform

fun main() {
    val stages = EnrollmentStage.values()
    check(stages.map { it.code }.distinct().size == stages.size)
    for (stage in stages) {
        val failure = runCatching { enrollmentStage(stage) { error("PRIVATE_PROVIDER_MESSAGE") } }.exceptionOrNull()
        check(failure is EnrollmentFailure && failure.stage == stage)
        check(enrollmentFailureMessage(stage).contains(stage.code.toString()))
        check(!enrollmentFailureMessage(stage).contains("PRIVATE_PROVIDER_MESSAGE"))
        val nested = runCatching { enrollmentStage(EnrollmentStage.SLOT_ACCESS) { enrollmentStage(stage) { error("private") } } }.exceptionOrNull()
        check(nested is EnrollmentFailure && nested.stage == stage)
    }
    check(enrollmentStage(EnrollmentStage.NODE_ID) { 42 } == 42)
    for (stage in listOf(EnrollmentStage.INTENT_PUBLISH, EnrollmentStage.NATIVE_PROOF,
        EnrollmentStage.NODE_TRANSPORT, EnrollmentStage.NODE_SEAL)) {
        val negative = runCatching { requireNativeEnrollment({ stage }) { -1 } }.exceptionOrNull()
        check(negative is EnrollmentFailure && negative.stage == stage)
        val thrown = runCatching { requireNativeEnrollment({ stage }) { error("PRIVATE_PROVIDER_MESSAGE") } }.exceptionOrNull()
        check(thrown is EnrollmentFailure && thrown.stage == stage)
    }
    val unknown = runCatching { requireNativeEnrollment({ null }) { -1 } }.exceptionOrNull()
    check(unknown is EnrollmentFailure && unknown.stage == EnrollmentStage.NATIVE_ENROLL)
    requireNativeEnrollment({ null }) { 0 }
    println("ENROLLMENT_DIAGNOSTICS_PASS stages=" + stages.size + " JNI_CALLBACK_CASES=10")
}

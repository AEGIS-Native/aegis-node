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
    println("ENROLLMENT_DIAGNOSTICS_PASS stages=" + stages.size)
}

package aegis.node.platform
internal object TurnDiagnostics {
    private val stages=mapOf(
        -10 to "Request validation", -11 to "Local safety / consent",
        -12 to "Enrollment recovery", -13 to "Resource ledger open",
        -14 to "Original submission receipt recovery", -15 to "Resource allocation reconciliation",
        -16 to "Original claim / worker recovery", -17 to "Mission discovery",
        -18 to "Worker qualification", -19 to "Claim admission / receipt",
        -20 to "Worker execution / stop proof", -21 to "Measured CPU settlement",
        -22 to "Submission / receipt")
    private val callbacks=setOf("device key","sealed node record","Hub node status transport",
        "agent credential or Connect transport","device clock","local callback")
    fun failure(rc:Int,callback:String?):String {
        val stage=stages[rc] ?: "Native turn unavailable"
        val detail=callback?.takeIf{it in callbacks}?.let{" ($it)"} ?: ""
        return "$stage$detail; existing data preserved"
    }
}

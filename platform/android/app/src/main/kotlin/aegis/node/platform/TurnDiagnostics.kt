package aegis.node.platform
internal object TurnDiagnostics {
    private val stages=mapOf(
        -10 to "Request validation", -11 to "Local safety / consent",
        -12 to "Enrollment recovery", -13 to "Resource ledger open",
        -14 to "Original submission receipt recovery", -15 to "Resource allocation reconciliation",
        -16 to "Original claim / worker recovery", -17 to "Mission discovery",
        -18 to "Worker qualification", -19 to "Claim admission / receipt",
        -20 to "Worker execution / stop proof", -21 to "Measured CPU settlement",
        -22 to "Submission / receipt", -23 to "Resource ledger Busy (holder unknown)",
        -24 to "Resource ledger Missing", -25 to "Resource ledger Decode",
        -26 to "Resource ledger Profile", -27 to "Resource ledger IO",
        -28 to "Resource ledger Unsafe permissions",
        -29 to "Resource ledger Busy (own process lock observed)",
        -30 to "Resource ledger IO (permission denied)", -31 to "Resource ledger IO (locking unsupported)",
        -32 to "Resource ledger IO (interrupted)", -33 to "Resource ledger IO (invalid argument/data)",
        -34 to "Resource ledger IO (ENOLCK)", -35 to "Resource ledger IO (EBADF)", -36 to "CPU availability report")
    private val callbacks=setOf("device key","sealed node record","Hub node status transport",
        "agent credential or Connect transport","device clock","local callback","node capacity report")
    fun failure(rc:Int,callback:String?):String {
        val stage=stages[rc] ?: "Native turn unavailable"
        val detail=callback?.takeIf{it in callbacks}?.let{" ($it)"} ?: ""
        return "$stage$detail; existing data preserved"
    }
}

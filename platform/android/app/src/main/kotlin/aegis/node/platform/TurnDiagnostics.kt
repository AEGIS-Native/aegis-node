package aegis.node.platform

/** Closed native diagnostic codes, never remote/exception text. */
internal data class WorkerQualificationDiagnostic(val reason:String,val uncertain:Boolean,
    val phase:Int=0,val waitKind:Int=0,val waitValue:Int=0,val stopCheck:Int=0) {
    companion object {
        private val reasons=listOf("unknown","not extracted / missing worker","unsafe worker path or mode",
            "exec denied","exec format unsupported","process limit / parent protection",
            "child exit or workload mismatch","timeout","CPU or memory measurement",
            "stop proof failed","worker identity / evidence changed","local safety",
            "clock / observation expired","diagnostic budget","child outcome uncertain",
            "resident memory limit exceeded","resident memory measurement unavailable",
            "the first check gave a wrong answer","the worker no longer listened")
        private val stops=listOf("","the phone clock moved back","the time for this job ended","the last safety reading is too old",
            "the phone or its owner's limits do not allow work right now","the permission for this job ended","the CPU check is too old")
        fun parse(code:Int,uncertainty:Int,phase:Int=0,waitKind:Int=0,waitValue:Int=0,stopCheck:Int=0):WorkerQualificationDiagnostic? =
            if(code in 1..reasons.size && uncertainty in 0..1 && phase in 0..4 && stopCheck in stops.indices &&
                ((waitKind==0 && waitValue==0) ||
                 ((phase in 1..2 || phase==4) && waitKind==1 && waitValue in 0..255) ||
                 ((phase in 1..2 || phase==4) && waitKind==2 && waitValue in 1..127)))
                WorkerQualificationDiagnostic(reasons[code-1],uncertainty==1 || code==15,phase,waitKind,waitValue,stopCheck)
            else null
    }
    fun text():String {
        if(phase==4) return "The job stopped early: "+(if(stopCheck!=0) stops[stopCheck] else reason+
            when(waitKind){1->" (exit $waitValue)";2->" (signal $waitValue)";else->""})
        val phaseText=when(phase){1->" [completion probe]";2->" [stop/reap probe]";3->" [evidence check]";else->""}
        val waitText=when(waitKind){1->"; child exit $waitValue";2->"; child signal $waitValue";else->""}
        return "Worker qualification: $reason$phaseText$waitText"+if(uncertain)"; reconciliation required" else ""
    }
}
/** Before the native entry: Stop, heat, the battery or another limit. Nothing began. */
internal class NotPermittedNow : IllegalStateException("Paused or stopped")
internal object TurnDiagnostics {
    /** The native side stopped at the limits, before any worker. */
    const val LIMITS = -11
    // TODO(3209): a Hub-side revoke reaches the app as -39 (ExecuteAuthority: verified status invalidated, connect_adapter/src/device_authority.rs invalidate_status), but -39 is also consent expiry and local stop, so no "disconnected in AEGIS Hub" sentence is shown. Add it when the native side returns a distinct rc.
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
        -34 to "Resource ledger IO (ENOLCK)", -35 to "Resource ledger IO (EBADF)", -36 to "CPU availability report",
        -37 to "Original lease expired; keep app paused",
        -38 to "Original claim or local hold mismatch; reconciliation required",
        -39 to "This phone is not allowed to run work right now; check it in AEGIS Hub",
        -40 to "Worker or resource evidence unavailable",
        -41 to "Execution binding transport unavailable",
        -42 to "Execution binding receipt invalid or mismatched",
        -43 to "Execution admission denied",
        -44 to "Durable ledger begin failed",
        -45 to "Execution settlement failed; reconciliation required",
        -46 to "Worker outcome uncertain; reconciliation required",
        -47 to "Other execution failure")
    private val callbacks=setOf("device key","sealed node record","Hub node status transport",
        "agent credential or Connect transport","device clock","local callback","node capacity report")
    fun failure(rc:Int,callback:String?):String {
        val stage=stages[rc] ?: "Native turn unavailable"
        val detail=callback?.takeIf{it in callbacks}?.let{" ($it)"} ?: ""
        return "$stage$detail. Your existing data was kept. (code $rc)"
    }
    /** Ends that leave nothing running and nothing half done on this phone: the network, the Hub's answer, a ledger that is busy
     * for a moment. The next turn begins with what is still open, so looking again is safe, and a phone does not stand still until
     * somebody opens the app. Every other end stops the runner: a worker may not be proven over, or the store needs a person. */
    private val again=setOf(-12,-14,-15,-17,-19,-22,-23,-29,-36,-37,-39,-40,-41,-42,-43)
    fun looksAgain(rc:Int)=rc in again
    /** The pause before look number [nth] (from 1) after such an end: 1, 2, 5, 15, then 30 minutes. */
    fun pauseMs(nth:Int):Long=listOf(1L,2L,5L,15L,30L)[(nth-1).coerceIn(0,4)]*60_000L
    /** The code of a stored reason, kept small beside the sentence for a person. */
    fun code(reason:String?):Int? = reason?.let{Regex("""\(code (-\d{1,3})\)""").find(it)}?.groupValues?.get(1)?.toIntOrNull()
}

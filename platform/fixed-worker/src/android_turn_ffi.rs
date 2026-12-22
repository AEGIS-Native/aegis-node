//! Android background turn FFI using the actual packaged fixed-worker
//! (`probe_fixed_worker` + `execute_personal_fixed_held` + `wait4`),
//! decision 29042 `CpuSupply::OwnerAllocated`, fail-closed device open/create,
//! and original receipt recovery.
use crate::{artifact, execute_personal_fixed_held_diagnosed, probe_fixed_worker_diagnosed, FixedWorkerProbe, ProbeOutcome, ProbeDiagnostic, ProbeFailure, ANDROID_FIXED_QUALIFIED_CPU_US};
use aegis_node_connect_adapter::{
    android_turn_wire::{make_consent, recover_binding, Call, Host, HostLocal, HostSafety, TurnRequest},
    node_enrollment::{EnrollmentBinding, StatusEvidence},
    personal_cpu::CpuSupply,
    personal_execution, personal_receipt_recovery, ConnectSession, CpuTimeClaimReceipt,
    CpuTimeClaimedLease, CpuTimeOpportunity,
};
use aegis_node_core::{
    admission::{AdmissionGrant, ProfiledBudget, CPU_TIME_US_V1},
    cpu_supervisor::CpuProgress,
    device::store::{CpuTimeDevice,LedgerOpenFailure},
    Attempt, Budget, Scope,
};
use std::{
    ffi::c_void,
    panic::{catch_unwind, AssertUnwindSafe},
    path::Path,
    sync::Mutex,
};

#[repr(i32)]
#[derive(Clone,Copy)]
enum TurnStage { Request=-10, Safety=-11, Binding=-12, Store=-13, ReturnRecovery=-14,
    Allocation=-15, ClaimRecovery=-16, Discovery=-17, WorkerProof=-18, Claim=-19,
    Execute=-20, Settlement=-21, Submit=-22,
    StoreBusy=-23,StoreMissing=-24,StoreDecode=-25,StoreProfile=-26,StoreIo=-27,StoreUnsafe=-28,StoreBusySelf=-29,StoreIoPermission=-30,StoreIoUnsupported=-31,
    StoreIoInterrupted=-32,StoreIoInvalid=-33,StoreIoNoLocks=-34,StoreIoBadFd=-35,
    ExecuteExpired=-37,ExecuteHold=-38,ExecuteAuthority=-39,ExecuteEvidence=-40,
    ExecuteBindingTransport=-41,ExecuteBindingReceipt=-42,ExecuteAdmission=-43,
    ExecuteLedgerBegin=-44,ExecuteSettlement=-45,ExecuteWorkerUncertain=-46,
    ExecuteOther=-47 }
fn execution_stage(detail:personal_execution::PersonalExecutionStage,observed_at:u64,lease_expires:u64)->TurnStage{
    use personal_execution::PersonalExecutionStage as D;
    // Only a known expired lease and an existing authority/admission denial
    // justify this label. Never mask an uncertain worker or a store failure.
    if matches!(detail,D::Authority|D::Admission)&&observed_at>0&&lease_expires>0&&observed_at>=lease_expires{
        return TurnStage::ExecuteExpired;
    }
    match detail{
        D::Other=>TurnStage::ExecuteOther,D::HoldMismatch=>TurnStage::ExecuteHold,
        D::Authority=>TurnStage::ExecuteAuthority,D::Evidence=>TurnStage::ExecuteEvidence,
        D::BindingTransport=>TurnStage::ExecuteBindingTransport,D::BindingReceipt=>TurnStage::ExecuteBindingReceipt,
        D::Admission=>TurnStage::ExecuteAdmission,D::LedgerBegin=>TurnStage::ExecuteLedgerBegin,
        D::Settlement=>TurnStage::ExecuteSettlement,D::WorkerUncertain=>TurnStage::ExecuteWorkerUncertain,
    }
}
impl TurnStage{
    fn ledger(e:LedgerOpenFailure)->Self{match e{
        LedgerOpenFailure::Busy=>Self::StoreBusy,LedgerOpenFailure::BusySelf=>Self::StoreBusySelf,LedgerOpenFailure::Missing=>Self::StoreMissing,
        LedgerOpenFailure::Decode=>Self::StoreDecode,LedgerOpenFailure::Profile=>Self::StoreProfile,
        LedgerOpenFailure::Io=>Self::StoreIo,LedgerOpenFailure::IoPermission=>Self::StoreIoPermission,
        LedgerOpenFailure::IoUnsupported=>Self::StoreIoUnsupported,LedgerOpenFailure::IoInterrupted=>Self::StoreIoInterrupted,
        LedgerOpenFailure::IoInvalid=>Self::StoreIoInvalid,LedgerOpenFailure::IoNoLocks=>Self::StoreIoNoLocks,
        LedgerOpenFailure::IoBadFd=>Self::StoreIoBadFd,LedgerOpenFailure::Unsafe=>Self::StoreUnsafe,
        LedgerOpenFailure::Other=>Self::Store}}
}
const MAX_AGE_MS: u64 = 60_000;
static PROBE_CACHE: Mutex<Option<FixedWorkerProbe>> = Mutex::new(None);

// Bounded local screening only; existing measured worker admission,
// durable hold, consent, lease and receipt verification remain authoritative.
fn cpu_selection_reason(parallel:bool,required:u64,owner:u64,remaining:u64)->u8{
    if parallel{4}else if required==0{1}else if required>owner{5}
    else if required>remaining{6}else if required!=ANDROID_FIXED_QUALIFIED_CPU_US{11}else{0}
}
fn invalidate_probe() {
    if let Ok(mut guard) = PROBE_CACHE.lock() {
        if let Some(mut p) = guard.take() {
            p.invalidate();
        }
    }
}

enum PendingOutcome {
    Clear,
    ResumeHeld {
        lease: CpuTimeClaimedLease,
        claim_key: String,
        policy_revision: u64,
        required_cpu_us: u64,
    },
}

fn reconcile_existing_device(
    device: &CpuTimeDevice,
    supply: CpuSupply,
    session: &ConnectSession<Host>,
    binding: &EnrollmentBinding,
) -> Result<PendingOutcome, ()> {
    if !supply.matches_device(device) {
        return Err(());
    }
    let unresolved = device.unresolved();
    if !unresolved.is_empty() {
        for attempt in unresolved {
            if let Ok(Some((candidate, _))) = device.candidate(&attempt.scope.lease) {
                let _ = personal_receipt_recovery::recover_personal_return(session, device, &candidate, binding);
            }
        }
        return Err(());
    }
    if let Some(hold) = device.pending_claim() {
        let original = CpuTimeOpportunity::restore_cpu_time_intent(
            hold.mission.clone(),
            "reconcile".into(),
            hold.policy_revision,
            hold.required.compute_units,
            CPU_TIME_US_V1,
        )
        .map_err(|_| ())?;
        return match personal_receipt_recovery::recover_personal_claim(session, device, &original, binding) {
            Ok(CpuTimeClaimReceipt::Claimed(lease)) => Ok(PendingOutcome::ResumeHeld {
                lease,
                claim_key: hold.key.clone(),
                policy_revision: hold.policy_revision,
                required_cpu_us: hold.required.compute_units,
            }),
            _ => Err(()),
        };
    }
    Ok(PendingOutcome::Clear)
}

fn reconcile_completed_returns(host:Host,device:&CpuTimeDevice,session:&ConnectSession<Host>,binding:&EnrollmentBinding)
    ->Result<Vec<aegis_node_core::Candidate>,()>{
    let mut verified=Vec::new();
    for candidate in device.recovery_candidates().map_err(|_| ())?{
        if candidate.attempt.scope.expires_at_ms<=device.starts_at_ms(){continue;}
        let path=device.recovery_path(&candidate).map_err(|_| ())?.ok_or(())?;
        if !host.has_verified_return(&path,&candidate).map_err(|_| ())?{
            if !host.stop_clear()||!matches!(personal_receipt_recovery::recover_personal_return(session,device,&candidate,binding),
                Ok(aegis_node_connect_adapter::ReturnState::SubmittedForReview)){return Err(());}
            host.record_verified_return(&path,&candidate).map_err(|_| ())?;
        }
        verified.push(candidate);
    }
    Ok(verified)
}

fn host_duty(host: Host) -> u8 {
    host.op(19, &[], 1).ok().and_then(|v| if v.len()==1 && matches!(v[0],25|50|100) {Some(v[0])} else {None}).unwrap_or(0)
}

fn acquire_or_probe(
    host: Host,
    native_dir: &Path,
    memory_bytes: u64,
    diagnostic_budget_cpu_us: u64,
    supply: CpuSupply,
) -> Result<FixedWorkerProbe, ()> {
    let mut guard = PROBE_CACHE.lock().map_err(|_| ())?;
    let reusable = match guard.take() {
        Some(mut cached) => {
            if cached
                .android_evidence(native_dir, memory_bytes, 2_000_000, supply, host.clock_ms())
                .is_some()
            {
                Some(cached)
            } else {
                None
            }
        }
        None => None,
    };
    match reusable {
        Some(cached) => Ok(cached),
        None => {
            let (outcome,reason)=probe_fixed_worker_diagnosed(
                native_dir,memory_bytes,diagnostic_budget_cpu_us,
                ||host.clock_ms(),||host.stop_clear(),||host_duty(host));
            match outcome{
                ProbeOutcome::Verified(fresh)=>Ok(fresh),
                other=>{
                    // Do not retry an uncertain child. The UI can distinguish
                    // a known unavailable proof from an unresolved outcome.
                    let _=host.op(22,&reason.wire(matches!(other,ProbeOutcome::Uncertain)),0);
                    Err(())
                }
            }
        }
    }
}

// Local display telemetry only: a failed callback must never replay an accepted return.
fn publish_completed_cpu(host: Host, used_cpu_us: u64) {
    if used_cpu_us > 0 && used_cpu_us <= i64::MAX as u64 {
        let _ = host.op(18, &used_cpu_us.to_le_bytes(), 0);
    }
}

fn execute_and_dispatch(
    host: Host,
    r: &TurnRequest,
    supply: CpuSupply,
    binding: EnrollmentBinding,
    status: StatusEvidence,
    session: &ConnectSession<Host>,
    device: &mut CpuTimeDevice,
    mut probe: FixedWorkerProbe,
    lease: &CpuTimeClaimedLease,
    claim_key: &str,
    policy_revision: u64,
    required_cpu_us: u64,
    stage: &mut TurnStage,
) -> Result<i32, ()> {
    *stage=TurnStage::Execute;
    let native_dir = Path::new(&r.native_dir);
    let consent = make_consent(host, &binding, r);
    let safety = HostSafety {
        host,
        observed_at_ms: r.consent_checked_at_ms,
        valid_until_ms: r.consent_expires_at_ms,
    };
    let attempt = Attempt {
        scope: Scope {
            mission: lease.issue_id().to_string(),
            agent: lease.agent_id().to_string(),
            node: r.node_id.clone(),
            lease: lease.lease_id().to_string(),
            epoch: 1,
            expires_at_ms: lease.expires_at_ms(),
        },
        id: 1,
        reservation: Budget {
            compute_units: required_cpu_us,
            ai_tokens: 0,
        },
    };
    let grant = AdmissionGrant {
        scope: attempt.scope.clone(),
        policy_revision,
        required: attempt.reservation,
        owner_limit: Budget {
            compute_units: r.per_day_cpu_us,
            ai_tokens: 0,
        },
        allowed: true,
        expires_at_ms: attempt.scope.expires_at_ms,
    };
    let local = HostLocal {
        host,
        grant: grant.clone(),
    };

    let exec_now = host.clock_ms();
    let exec_evidence = probe.android_evidence(native_dir, r.memory_bytes, required_cpu_us, supply, exec_now);
    let mut execution_detail=personal_execution::PersonalExecutionStage::Other;
    let mut failure=ProbeDiagnostic::new();
    let progress = match execute_personal_fixed_held_diagnosed(
        session,
        device,
        claim_key,
        attempt,
        binding.clone(),
        status.clone(),
        local,
        consent.clone(),
        safety,
        r.consent_age_ms,
        r.status_age_ms,
        exec_evidence,
        native_dir,
        r.memory_bytes,
        || host_duty(host),
        &mut execution_detail,
        &mut failure,
    ) {
        Ok(p) => p,
        Err(_) => {
            *stage=execution_stage(execution_detail,exec_now,lease.expires_at_ms());
            probe.invalidate();
            return Err(());
        }
    };

    let candidate=match progress{
        CpuProgress::Candidate(candidate)=>candidate,
        CpuProgress::Interrupted=>{
            // Supervisor persisted exact stop/reap (or proven no launch).
            // No candidate, return or new mutation. Keep original debit.
            // Say why: a job that ends early with no reason cannot be fixed.
            let w=failure.wire(false);
            let _=host.op(22,&[w[0],w[1],w[2],w[3],w[4],personal_execution::last_stop_check()],0);
            probe.invalidate();return Ok(2);
        },
        _=>{
            *stage=execution_stage(execution_detail,exec_now,lease.expires_at_ms());
            probe.invalidate();return Err(());
        }
    };

    *stage=TurnStage::Settlement;
    // The existing durable snapshot commits the exact reaped CPU usage with
    // the candidate. Never substitute reservation, elapsed time or a guess.
    let (persisted, used_cpu_us) = device.candidate(&candidate.attempt.scope.lease)
        .map_err(|_| ())?.ok_or(())?;
    if persisted != candidate || used_cpu_us == 0 || used_cpu_us > candidate.attempt.reservation.compute_units {
        probe.invalidate();
        return Err(());
    }
    let content = artifact();
    let local_dispatch = HostLocal { host, grant };
    *stage=TurnStage::Submit;
    let dispatched = personal_execution::dispatch_personal_candidate(
        session,
        device,
        &candidate,
        claim_key,
        &content,
        &[],
        binding,
        status,
        local_dispatch,
        consent,
        safety,
        r.consent_age_ms,
        r.status_age_ms,
    );
    if matches!(dispatched, Ok(aegis_node_connect_adapter::ReturnState::SubmittedForReview)) {
        *stage=TurnStage::ReturnRecovery;
        let path=device.recovery_path(&candidate).map_err(|_| ())?.ok_or(())?;
        host.record_verified_return(&path,&candidate).map_err(|_| ())?;
        publish_completed_cpu(host, used_cpu_us);
        if let Ok(mut guard) = PROBE_CACHE.lock() {
            *guard = Some(probe);
        }
        Ok(0)
    } else {
        probe.invalidate();
        Err(())
    }
}

fn open_existing_or_create_uninitialized(
    store_path: &Path,
    node_id: &str,
    per_day_cpu_us: u64,
    day_start_ms: u64,
    day_end_ms: u64,
) -> Result<CpuTimeDevice, LedgerOpenFailure> {
    use std::os::unix::fs::PermissionsExt;
    // Do not follow links or mistake an inaccessible directory for absence.
    let exists=match std::fs::symlink_metadata(store_path){
        Ok(m)=>{if !m.is_dir()||m.permissions().mode()&0o077!=0{return Err(LedgerOpenFailure::Unsafe);}true},
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>false,
        Err(_)=>return Err(LedgerOpenFailure::Io),
    };
    if exists{
        let mut entries=std::fs::read_dir(store_path).map_err(|_|LedgerOpenFailure::Io)?;
        if let Some(entry)=entries.next(){
            entry.map_err(|_|LedgerOpenFailure::Io)?;
            // Only an exact one-use marker explicitly archived by the
            // stopped owner after verified enrollment can authorize create.
            #[cfg(any(target_os="linux",target_os="android"))]
            if let Some(device)=CpuTimeDevice::initialize_repaired_marker(store_path,node_id,
                ProfiledBudget{profile:CPU_TIME_US_V1,budget:Budget{compute_units:per_day_cpu_us,ai_tokens:0}},
                day_start_ms,day_end_ms,8).map_err(|e|LedgerOpenFailure::from_store(&e))?{return Ok(device);}
            // Never create on any other occupied/corrupt/busy ledger.
            return CpuTimeDevice::open_diagnostic(store_path);
        }
    }
    if !exists {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(store_path)
                .map_err(|_| LedgerOpenFailure::Io)?;
        }
        #[cfg(not(unix))]
        std::fs::create_dir(store_path).map_err(|_| LedgerOpenFailure::Io)?;
    }
    CpuTimeDevice::create(
        store_path,
        node_id.to_string(),
        ProfiledBudget {
            profile: CPU_TIME_US_V1,
            budget: Budget {
                compute_units: per_day_cpu_us,
                ai_tokens: 0,
            },
        },
        day_start_ms,
        day_end_ms,
        8,
    )
    .map_err(|e|LedgerOpenFailure::from_store(&e))
}

/// Private JNI stopped-owner repair. No credential, grant or mission call.
/// The Android host already verified the exact binding and holds its runner
/// gate + enrollment vault lock. Never expose this to an Intent.
/// # Safety
/// Both buffers must be valid for the duration of this synchronous call.
#[cfg(any(target_os="android",test))]
#[no_mangle]
pub unsafe extern "C" fn aegis_node_android_archive_failed_marker_v1(
    path:*const u8,n:usize,node:*const u8,m:usize,now:u64)->i32{
    if path.is_null()||node.is_null()||!(1..=4096).contains(&n)||m!=20{return -10;}
    match catch_unwind(AssertUnwindSafe(||{
        let p=std::str::from_utf8(unsafe{std::slice::from_raw_parts(path,n)}).map_err(|_|TurnStage::Request)?;
        let node=std::str::from_utf8(unsafe{std::slice::from_raw_parts(node,m)}).map_err(|_|TurnStage::Request)?;
        let p=Path::new(p);
        if !p.is_absolute()||p.file_name().and_then(|v|v.to_str())!=Some("cpu-device-v1"){return Err(TurnStage::Request);}
        CpuTimeDevice::archive_failed_init_marker(p,node,now).map_err(|e|TurnStage::ledger(LedgerOpenFailure::from_store(&e)))
    })){Ok(Ok(()))=>0,Ok(Err(stage))=>stage as i32,Err(_)=>-1}
}
fn run_turn(host: Host, raw: &[u8], stage: &mut TurnStage) -> Result<i32, ()> {
    *stage=TurnStage::Request;
    let r = TurnRequest::parse(raw)?;
    *stage=TurnStage::Safety;
    if !host.stop_clear() {
        return Err(());
    }
    let supply = r.supply();
    let store_path = Path::new(&r.store_dir);
    let native_dir = Path::new(&r.native_dir);

    *stage=TurnStage::Binding;
    let (binding, status) = recover_binding(host, &r)?;
    *stage=TurnStage::Store;
    let mut device = open_existing_or_create_uninitialized(
        store_path,
        &r.node_id,
        r.per_day_cpu_us,
        r.day_start_ms,
        r.day_end_ms,
    ).map_err(|e|{*stage=TurnStage::ledger(e);})?;
    let session = ConnectSession::with_transport(host, r.agent_id.clone(), MAX_AGE_MS).map_err(|_| ())?;

    // Historical positive receipts are checked before any new claim. Never
    // treat an unpublished or uncertain candidate as a finished turn.
    *stage=TurnStage::ReturnRecovery;
    let verified=reconcile_completed_returns(host,&device,&session,&binding)?;
    if device.has_unexpired_stopped_lease(host.clock_ms()).map_err(|_| ())?{
        // The original remote lease may still be held. No new claim while
        // it remains valid; let the service return to its idle/safety loop.
        host.report_eligibility(&[8]);
        return Ok(2);
    }
    // Nonoverlapping rollover only after authenticated binding recovery.
    // Reconcile exact old returns, not a new claim or a replacement key.
    *stage=TurnStage::Allocation;
    if !supply.matches_device(&device) {
        if !host.stop_clear() || r.day_start_ms < device.expires_at_ms() ||
            device.pending_claim().is_some() || !device.unresolved().is_empty() { return Err(()); }
        if device.renew_unused_allocation_policy(&r.node_id, r.day_start_ms, r.day_end_ms,
            r.per_day_cpu_us, host.clock_ms(),r.owner_policy_generation.is_some()).is_err() {
            if !host.stop_clear(){return Err(());}
            device.renew_reconciled_allocation_policy(&r.node_id,r.day_start_ms,r.day_end_ms,
                r.per_day_cpu_us,host.clock_ms(),&verified,r.owner_policy_generation.is_some()).map_err(|_| ())?;
        }
    }
    *stage=TurnStage::ClaimRecovery;
    let pending = match reconcile_existing_device(&device, supply, &session, &binding) {
        Ok(p) if host.stop_clear() => p,
        _ => {
            invalidate_probe();
            return Err(());
        }
    };

    if let PendingOutcome::ResumeHeld {
        lease,
        claim_key,
        policy_revision,
        required_cpu_us,
    } = pending
    {
        *stage=TurnStage::WorkerProof;
        let mut probe = acquire_or_probe(
            host,
            native_dir,
            r.memory_bytes,
            r.diagnostic_budget_cpu_us,
            supply,
        )?;
        let now = host.clock_ms();
        if probe
            .android_evidence(native_dir, r.memory_bytes, required_cpu_us, supply, now)
            .is_none()
        {
            probe.invalidate();
            let _=host.op(22,&[ProbeFailure::ImageChanged as u8,0,3,0,0],0);
            return Err(());
        }
        return execute_and_dispatch(
            host,
            &r,
            supply,
            binding,
            status,
            &session,
            &mut device,
            probe,
            &lease,
            &claim_key,
            policy_revision,
            required_cpu_us,
            stage,
        );
    }

    // The local owner permission is derived from the already authenticated
    // enrollment + explicit current policy (make_consent); no Hub grant is
    // manufactured by this observation. One report on changed state only.
    // Advisory transport failure cannot authorize OR prevent local work.
    // Report a bounded diagnostic; the independent safety/claim gates
    // below still decide whether execution is allowed.
    if let Err(reason)=host.report_android_capacity(&r,&binding,&status,&device){
        host.report_eligibility(&[reason]);
    }
    if !host.stop_clear(){*stage=TurnStage::Safety;return Err(());}
    // One bounded page, not 20 requests. Avoid hiding CPU opportunities
    // behind a first row of a different profile/revision. No extra polling.
    *stage=TurnStage::Discovery;
    let page = session.discover_cpu_time(20, None).map_err(|_| ())?;
    let pinned=r.pinned_issue.as_deref().filter(|s|!s.is_empty());
    let mut reasons=Vec::new();
    if !page.index_ready{reasons.push(3);}
    if page.partial{reasons.push(2);}
    let mut selected=None;
    let mut saw_pinned=false;
    for o in page.opportunities {
        if pinned.is_some_and(|p|p!=o.issue_id()){continue;}
        saw_pinned=true;
        let reason=cpu_selection_reason(o.parallel(),o.required_cpu_us(),r.per_day_cpu_us,device.remaining_cpu_us());
        if reason==0{selected=Some(o);break;}
        if !reasons.contains(&reason){reasons.push(reason);}
    }
    let Some(selected)=selected else{
        if !saw_pinned{reasons.push(if pinned.is_some(){7}else{1});}
        host.report_eligibility(&reasons);
        return Ok(1);
    };
    let issue_id = selected.issue_id().to_string();

    *stage=TurnStage::WorkerProof;
    let mut probe = acquire_or_probe(
        host,
        native_dir,
        r.memory_bytes,
        r.diagnostic_budget_cpu_us,
        supply,
    )?;

    let now = host.clock_ms();
    let Some(_) = probe.android_evidence(native_dir, r.memory_bytes, selected.required_cpu_us(), supply, now) else {
        probe.invalidate();
        let _=host.op(22,&[ProbeFailure::ImageChanged as u8,0,3,0,0],0);
        return Err(());
    };
    let consent = make_consent(host, &binding, &r);
    let safety = HostSafety {
        host,
        observed_at_ms: r.consent_checked_at_ms,
        valid_until_ms: r.consent_expires_at_ms,
    };

    *stage=TurnStage::Claim;
    let lease = personal_execution::claim_personal_selected(
        &session,
        &mut device,
        &selected,
        &issue_id,
        &r.claim_key,
        &binding,
        &status,
        consent,
        safety,
        r.consent_age_ms,
        r.status_age_ms,
        || {
            let t = host.clock_ms();
            probe.android_evidence(native_dir, r.memory_bytes, selected.required_cpu_us(), supply, t)
        },
        || host.clock_ms(),
    )
    .map_err(|_| {
        probe.invalidate();
    })?;

    execute_and_dispatch(
        host,
        &r,
        supply,
        binding,
        status,
        &session,
        &mut device,
        probe,
        &lease,
        &r.claim_key,
        selected.policy_revision(),
        selected.required_cpu_us(),
        stage,
    )
}

/// # Safety
/// `context` and `request` must be valid for the duration of the call; `request`
/// must be `1..=4096` UTF-8 JSON bytes and `call` must be a synchronous non-unwinding
/// callback.
#[no_mangle]
pub unsafe extern "C" fn aegis_node_android_background_turn_v1(
    context: *mut c_void,
    call: Option<Call>,
    request: *const u8,
    n: usize,
) -> i32 {
    if !cfg!(any(target_os = "android", test))
        || context.is_null()
        || request.is_null()
        || !(1..=4096).contains(&n)
    {
        return -1;
    }
    let Some(call) = call else {
        return -1;
    };
    let bytes = unsafe { std::slice::from_raw_parts(request, n) };
    let mut stage=TurnStage::Request;
    match catch_unwind(AssertUnwindSafe(|| run_turn(Host { context, call }, bytes, &mut stage))) {
        Ok(Ok(rc)) => rc,
        Ok(Err(())) => stage as i32,
        Err(_) => -1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Any valid address: the native code holds none of its own.
    const STAGING_ORIGIN:&str="https://ai-agent-world-staging.tradefabric-ops.workers.dev";
    use std::{
        cell::RefCell,
        os::unix::fs::DirBuilderExt,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    static SEQ: AtomicU64 = AtomicU64::new(0);
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "aegis-fixed-turn-ffi-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct MockHost {
        stop_clear: bool,
        ops: Vec<u32>,
    }

    unsafe extern "C" fn mock_cb(
        ctx: *mut c_void,
        op: u32,
        _input: *const u8,
        _len: usize,
        _out: *mut u8,
        _cap: usize,
    ) -> i32 {
        let state = unsafe { &mut *(ctx as *mut RefCell<MockHost>) };
        let mut s = state.borrow_mut();
        s.ops.push(op);
        match op {
            17 => if s.stop_clear { 0 } else { -1 },
            _ => -1,
        }
    }

    #[test]
    fn execution_failure_codes_are_distinct_and_expiry_never_masks_uncertainty(){
        use personal_execution::PersonalExecutionStage as D;
        let rows=[(D::Other,-47),(D::HoldMismatch,-38),(D::Authority,-39),(D::Evidence,-40),
            (D::BindingTransport,-41),(D::BindingReceipt,-42),(D::Admission,-43),
            (D::LedgerBegin,-44),(D::Settlement,-45),(D::WorkerUncertain,-46)];
        for (detail,code) in rows{assert_eq!(execution_stage(detail,100,200) as i32,code);}
        assert_eq!(execution_stage(D::Authority,200,200) as i32,-37);
        assert_eq!(execution_stage(D::Admission,201,200) as i32,-37);
        assert_eq!(execution_stage(D::Authority,0,200) as i32,-39);
        assert_eq!(execution_stage(D::WorkerUncertain,201,200) as i32,-46);
        assert_eq!(execution_stage(D::LedgerBegin,201,200) as i32,-44);
    }
    #[test]
    fn local_cpu_screen_never_admits_over_owner_or_remaining_limit(){
        assert_eq!(cpu_selection_reason(false,2_000_000,10_000_000,10_000_000),0);
        assert_eq!(cpu_selection_reason(false,3_000_000,10_000_000,10_000_000),11);
        assert_eq!(cpu_selection_reason(true,2,10,10),4);
        assert_eq!(cpu_selection_reason(false,11,10,10),5);
        assert_eq!(cpu_selection_reason(false,9,10,8),6);
        assert_eq!(cpu_selection_reason(false,0,10,10),1);
    }
    #[test]
    fn measured_cpu_telemetry_is_exact_and_failure_does_not_retry() {
        unsafe extern "C" fn capture(ctx: *mut c_void, op: u32, input: *const u8, len: usize, _out: *mut u8, cap: usize) -> i32 {
            assert_eq!((op, len, cap), (18, 8, 0));
            let calls = unsafe { &mut *ctx.cast::<Vec<u64>>() };
            let bytes = unsafe { std::slice::from_raw_parts(input, len) };
            calls.push(u64::from_le_bytes(bytes.try_into().unwrap()));
            -1 // display unavailable; no mutation retry
        }
        let mut calls = Vec::<u64>::new();
        let host = Host { context: (&mut calls as *mut Vec<u64>).cast(), call: capture };
        publish_completed_cpu(host, 123_456);
        publish_completed_cpu(host, 0);
        publish_completed_cpu(host, u64::MAX);
        assert_eq!(calls, vec![123_456]);
    }

    #[test]
    fn refuses_malformed_origin_and_paused_before_wire() {
        let dir = Temp::new();
        let bad_origin = format!(
            r#"{{"origin":"http://hub.aegishome.org","store_dir":"{}/store","native_dir":"/nonexistent","owner_id":"own_1","agent_id":"agt_1","node_id":"nod_1111111111111111","pinned_issue":null,"claim_key":"claim_key_1","consent_age_ms":1000,"status_age_ms":1000,"memory_bytes":16777216,"diagnostic_budget_cpu_us":4000000,"per_wake_cpu_us":2000000,"per_day_cpu_us":600000000,"day_start_ms":100,"day_end_ms":86400100,"consent_checked_at_ms":140,"consent_expires_at_ms":500}}"#,
            dir.0.to_str().unwrap()
        );
        let host = RefCell::new(MockHost { stop_clear: true, ops: vec![] });
        let rc = unsafe {
            aegis_node_android_background_turn_v1(
                (&host as *const RefCell<MockHost>).cast_mut().cast(),
                Some(mock_cb),
                bad_origin.as_ptr(),
                bad_origin.len(),
            )
        };
        assert_eq!(rc, TurnStage::Request as i32);
        assert!(host.borrow().ops.is_empty());

        let paused_req = format!(
            r#"{{"origin":"{STAGING_ORIGIN}","store_dir":"{}/store","native_dir":"/nonexistent","owner_id":"own_1","agent_id":"agt_1","node_id":"nod_1111111111111111","pinned_issue":null,"claim_key":"claim_key_1","consent_age_ms":1000,"status_age_ms":1000,"memory_bytes":16777216,"diagnostic_budget_cpu_us":4000000,"per_wake_cpu_us":2000000,"per_day_cpu_us":600000000,"day_start_ms":100,"day_end_ms":86400100,"consent_checked_at_ms":140,"consent_expires_at_ms":500}}"#,
            dir.0.to_str().unwrap()
        );
        host.borrow_mut().stop_clear = false;
        let rc2 = unsafe {
            aegis_node_android_background_turn_v1(
                (&host as *const RefCell<MockHost>).cast_mut().cast(),
                Some(mock_cb),
                paused_req.as_ptr(),
                paused_req.len(),
            )
        };
        assert_eq!(rc2, TurnStage::Safety as i32);
        assert_eq!(host.borrow().ops, vec![17]);
        host.borrow_mut().stop_clear=true;
        host.borrow_mut().ops.clear();
        let rc3=unsafe{aegis_node_android_background_turn_v1(
            (&host as *const RefCell<MockHost>).cast_mut().cast(),Some(mock_cb),paused_req.as_ptr(),paused_req.len())};
        assert_eq!(rc3,TurnStage::Binding as i32);
        assert_eq!(host.borrow().ops,vec![17,8]);
        // The beta flavor's real Hub reaches the same stage as staging; it was
        // refused at Request before 3209.
        host.borrow_mut().ops.clear();
        let live_req=paused_req.replace(STAGING_ORIGIN,"https://hub.aegishome.org");
        assert_ne!(live_req,paused_req);
        let rc4=unsafe{aegis_node_android_background_turn_v1(
            (&host as *const RefCell<MockHost>).cast_mut().cast(),Some(mock_cb),live_req.as_ptr(),live_req.len())};
        assert_eq!(rc4,TurnStage::Binding as i32);
        assert_eq!(host.borrow().ops,vec![17,8]);
    }

    #[test]
    fn open_existing_store_fails_closed_when_corrupt_never_recreates() {
        let dir = Temp::new();
        let existing = dir.0.join("existing_corrupt");
        std::fs::create_dir(&existing).unwrap();
        std::fs::write(existing.join("garbage"), b"corrupt").unwrap();
        assert!(open_existing_or_create_uninitialized(
            &existing,
            "nod_1111111111111111",
            600_000_000,
            100,
            86_400_100
        )
        .is_err());
    }

    #[test]
    fn ledger_diagnostics_distinguish_missing_busy_decode_and_unsafe(){
        use std::os::unix::fs::{PermissionsExt,OpenOptionsExt};
        let t=Temp::new();let path=t.0.join("store");
        let open=||open_existing_or_create_uninitialized(&path,"nod_1111111111111111",600_000_000,100,86_400_100);
        let d=open().unwrap();
        assert!(matches!(open(),Err(LedgerOpenFailure::Busy|LedgerOpenFailure::BusySelf)));
        drop(d);
        assert!(open().is_ok());
        std::fs::write(path.join("device.state"),b"bad").unwrap();
        assert!(matches!(open(),Err(LedgerOpenFailure::Decode)));
        assert_eq!(std::fs::read(path.join("device.state")).unwrap(),b"bad");
        let other=t.0.join("missing");std::fs::DirBuilder::new().mode(0o700).create(&other).unwrap();
        std::fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(other.join("device.lock")).unwrap();
        assert!(matches!(CpuTimeDevice::open_diagnostic(&other),Err(LedgerOpenFailure::Missing)));
        std::fs::set_permissions(&path,std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(open(),Err(LedgerOpenFailure::Unsafe)));
    }
    #[test]
    fn daily_allocation_window_mismatch_fails_closed() {
        let dir = Temp::new();
        let store = dir.0.join("store");
        let device = open_existing_or_create_uninitialized(
            &store,
            "nod_1111111111111111",
            600_000_000,
            100,
            86_400_100,
        )
        .unwrap();
        let exact = CpuSupply::OwnerAllocated {
            per_wake_cpu_us: 2_000_000,
            per_day_cpu_us: 600_000_000,
            day_start_ms: 100,
            day_end_ms: 86_400_100,
        };
        assert!(exact.matches_device(&device));
        let changed_window = CpuSupply::OwnerAllocated {
            per_wake_cpu_us: 2_000_000,
            per_day_cpu_us: 600_000_000,
            day_start_ms: 101,
            day_end_ms: 86_400_101,
        };
        assert!(!changed_window.matches_device(&device));
        let changed_day_cap = CpuSupply::OwnerAllocated {
            per_wake_cpu_us: 2_000_000,
            per_day_cpu_us: 300_000_000,
            day_start_ms: 100,
            day_end_ms: 86_400_100,
        };
        assert!(!changed_day_cap.matches_device(&device));
    }

    #[test]
    fn reconcile_existing_device_rejects_pending_hold_and_never_opens_new_claim() {
        use aegis_node_connect_adapter::{
            device_authority::DeviceIdentity,
            node_enrollment::Platform,
        };
        use aegis_node_core::{
            admission::{Availability, Observation, ProfiledResources, Resources},
            device::ClaimHold,
        };
        let dir = Temp::new();
        let store = dir.0.join("store");
        let mut device = open_existing_or_create_uninitialized(
            &store,
            "nod_1111111111111111",
            600_000_000,
            100,
            86_400_100,
        )
        .unwrap();
        let owner = ProfiledBudget {
            profile: CPU_TIME_US_V1,
            budget: Budget {
                compute_units: 600_000_000,
                ai_tokens: 0,
            },
        };
        let req = ProfiledBudget {
            profile: CPU_TIME_US_V1,
            budget: Budget {
                compute_units: 2_000_000,
                ai_tokens: 0,
            },
        };
        let obs = ProfiledResources {
            profile: CPU_TIME_US_V1,
            resources: Resources {
                compute: Some(Observation {
                    availability: Availability::Available(600_000_000),
                    observed_at_ms: 100,
                    expires_at_ms: 86_400_100,
                }),
                ai: None,
            },
        };
        device
            .hold_claim(
                ClaimHold {
                    key: "orig_key_1".into(),
                    mission: "iss_1".into(),
                    agent: "agt_1".into(),
                    policy_revision: 1,
                    required: req.budget,
                },
                req,
                owner,
                obs,
                obs,
                110,
            )
            .unwrap();
        let host_state = RefCell::new(MockHost { stop_clear: true, ops: vec![] });
        let host = Host {
            context: (&host_state as *const RefCell<MockHost>).cast_mut().cast(),
            call: mock_cb,
        };
        let session = ConnectSession::with_transport(host, "agt_1".into(), MAX_AGE_MS).unwrap();
        let binding = EnrollmentBinding {
            identity: DeviceIdentity {
                origin: STAGING_ORIGIN.into(),
                owner: "own_1".into(),
                agent: Some("agt_1".into()),
                node: "nod_1111111111111111".into(),
                key_generation: 1,
                public_key_fingerprint: [1; 32],
            },
            platform: Platform::Android,
            credential_id: "ncr_1".into(),
            public_key_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            expires_at_ms: 86_400_100,
        };
        let supply = CpuSupply::OwnerAllocated {
            per_wake_cpu_us: 2_000_000,
            per_day_cpu_us: 600_000_000,
            day_start_ms: 100,
            day_end_ms: 86_400_100,
        };
        assert!(reconcile_existing_device(&device, supply, &session, &binding).is_err());
        // Must have attempted op 13 (claim receipt recovery), never op 12 (new claim) or op 10 (discover).
        assert_eq!(host_state.borrow().ops, vec![13]);
    }

    #[test]
    fn no_probe_when_nothing_discovered() {
        unsafe extern "C" fn empty_discover_cb(
            ctx: *mut c_void,
            op: u32,
            _input: *const u8,
            _len: usize,
            out: *mut u8,
            cap: usize,
        ) -> i32 {
            let state = unsafe { &mut *(ctx as *mut RefCell<MockHost>) };
            state.borrow_mut().ops.push(op);
            let write_bytes = |bytes: &[u8]| -> i32 {
                if bytes.len() > cap {
                    return -1;
                }
                unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
                bytes.len() as i32
            };
            match op {
                1 => write_bytes(&[1u8; 32]),
                2 => write_bytes(&[2u8; 32]),
                7 => write_bytes(&150u64.to_le_bytes()),
                8 => {
                    let rec = format!(
                        r#"{{"version":1,"origin":"{STAGING_ORIGIN}","owner_id":"own_1111111111111111","agent_id":"agt_2222222222222222","node_id":"nod_1111111111111111","platform":"android","key_generation":1,"public_key_fingerprint":[2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2],"public_key_b64":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","credential_id":"nodcred_3333333333333333","expires_at_ms":86400100,"credential":"aaw_nod_111111111111_222222222222222222222222222222222222222222222222"}}"#
                    );
                    write_bytes(rec.as_bytes())
                }
                9 => {
                    let status = r#"{"schema_version":"aegis.hearthwork.v0","status":"OK","observed_at_utc":"2026-12-08T00:00:00Z","provenance":{"source_of_truth":"c05_do","authoritative_ref":"fixture"},"error":null,"data":{"node":{"node_id":"nod_1111111111111111","owner_id":"own_1111111111111111","agent_id":"agt_2222222222222222","label":"Android","platform":"android","public_key_b64":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","public_fingerprint":"sha256:0202020202020202020202020202020202020202020202020202020202020202","key_generation":1,"status":"active","credential_id":"nodcred_3333333333333333","created_at":1,"updated_at":1,"rotated_at":null,"revoked_at":null},"credential_record":{"credential_id":"nodcred_3333333333333333","node_id":"nod_1111111111111111","owner_id":"own_1111111111111111","agent_id":"agt_2222222222222222","key_prefix":"aaw_nod_111111111111","key_generation":1,"public_key_b64":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","public_fingerprint":"sha256:0202020202020202020202020202020202020202020202020202020202020202","issued_at":1,"expires_at":86400100,"revoked_at":null,"status":"ACTIVE"}}}"#;
                    write_bytes(status.as_bytes())
                }
                10 => {
                    let reply = r#"{"exit":0,"envelope":"{\"ok\":true,\"contract\":1,\"command\":\"resources\",\"as\":\"agt_2222222222222222\",\"notice\":\"n\",\"data\":{\"issue_ids\":[],\"count\":0,\"opportunities\":[],\"searched\":{\"scanned\":0,\"partial\":false,\"index_ready\":true,\"ordered_by\":\"issue id\"},\"next_cursor\":null}}"}"#;
                    write_bytes(reply.as_bytes())
                }
                17 => 0,
                20 => {
                    assert_eq!(cap,0);
                    let raw=unsafe{std::slice::from_raw_parts(_input,_len)};
                    let frame=std::str::from_utf8(raw).unwrap();
                    assert!(frame.contains("\"remaining\":600000000"));
                    if state.borrow().stop_clear {0}else{-1}
                }
                21 => {
                    let reasons=unsafe{std::slice::from_raw_parts(_input,_len)};
                    state.borrow_mut().ops.extend(reasons.iter().map(|&r|100+u32::from(r)));
                    0
                }
                _ => -1,
            }
        }
        // Paired with one Hub, asked to work on another: refused by the sealed
        // record before any discovery (op 10) or claim (op 12).
        {
            let dir=Temp::new();
            let moved=format!(
                r#"{{"origin":"https://hub.aegishome.org","store_dir":"{}/store","native_dir":"/nonexistent","owner_id":"own_1111111111111111","agent_id":"agt_2222222222222222","node_id":"nod_1111111111111111","pinned_issue":null,"claim_key":"claim_key_1","consent_age_ms":1000,"status_age_ms":1000,"memory_bytes":16777216,"diagnostic_budget_cpu_us":4000000,"per_wake_cpu_us":2000000,"per_day_cpu_us":600000000,"day_start_ms":100,"day_end_ms":86400100,"consent_checked_at_ms":140,"consent_expires_at_ms":500}}"#,
                dir.0.to_str().unwrap());
            let host=RefCell::new(MockHost{stop_clear:true,ops:vec![]});
            let rc=unsafe{aegis_node_android_background_turn_v1(
                (&host as *const RefCell<MockHost>).cast_mut().cast(),Some(empty_discover_cb),moved.as_ptr(),moved.len())};
            assert_eq!(rc,TurnStage::Binding as i32);
            assert!(!host.borrow().ops.iter().any(|o|matches!(o,9|10|12)),"{:?}",host.borrow().ops);
        }
        for report_ok in [true,false] {
        let dir = Temp::new();
        let req = format!(
            r#"{{"origin":"{STAGING_ORIGIN}","store_dir":"{}/store","native_dir":"/nonexistent-probe-not-called","owner_id":"own_1111111111111111","agent_id":"agt_2222222222222222","node_id":"nod_1111111111111111","pinned_issue":null,"claim_key":"claim_key_1","consent_age_ms":1000,"status_age_ms":1000,"memory_bytes":16777216,"diagnostic_budget_cpu_us":4000000,"per_wake_cpu_us":2000000,"per_day_cpu_us":600000000,"day_start_ms":100,"day_end_ms":86400100,"consent_checked_at_ms":140,"consent_expires_at_ms":500,"owner_policy_generation":1}}"#,
            dir.0.to_str().unwrap()
        );
        let host = RefCell::new(MockHost { stop_clear: report_ok, ops: vec![] });
        let rc = unsafe {
            aegis_node_android_background_turn_v1(
                (&host as *const RefCell<MockHost>).cast_mut().cast(),
                Some(empty_discover_cb),
                req.as_ptr(),
                req.len(),
            )
        };
        // Returns 1 (no eligible mission) without failing on /nonexistent-probe-not-called, proving probe was NOT run.
        assert_eq!(rc, 1, "ops={:?}", host.borrow().ops);
        let state=host.borrow();let ops=&state.ops;
        assert_eq!(ops.iter().filter(|&&op|op==20).count(),1);
        assert_eq!(ops.iter().filter(|&&op|op==10).count(),1);
        assert!(ops.contains(&101));
        assert_eq!(ops.contains(&110),!report_ok);
        assert!(!ops.contains(&12));
        assert!(ops.iter().position(|&op|op==20)<ops.iter().position(|&op|op==10));
        }
    }

    #[test]
    fn restart_with_pending_hold_resumes_receipt_and_never_starts_second_claim() {
        use aegis_node_connect_adapter::{
            device_authority::DeviceIdentity,
            node_enrollment::Platform,
        };
        use aegis_node_core::{
            admission::{Availability, Observation, ProfiledResources, Resources},
            device::ClaimHold,
        };
        unsafe extern "C" fn receipt_claimed_cb(
            ctx: *mut c_void,
            op: u32,
            _input: *const u8,
            _len: usize,
            out: *mut u8,
            cap: usize,
        ) -> i32 {
            let state = unsafe { &mut *(ctx as *mut RefCell<MockHost>) };
            state.borrow_mut().ops.push(op);
            let write_bytes = |bytes: &[u8]| -> i32 {
                if bytes.len() > cap {
                    return -1;
                }
                unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
                bytes.len() as i32
            };
            match op {
                13 => {
                    let reply = r#"{"exit":0,"envelope":"{\"ok\":true,\"contract\":1,\"command\":\"claim-receipt\",\"as\":\"agt_1\",\"data\":{\"status\":\"CLAIMED\",\"issue_id\":\"iss_1\",\"agent_id\":\"agt_1\",\"lease_id\":\"lea_orig\",\"expires_at\":500,\"resource_profile\":\"cpu_time_us_v1\"}}"}"#;
                    write_bytes(reply.as_bytes())
                }
                _ => -1,
            }
        }
        let dir = Temp::new();
        let store = dir.0.join("store");
        let mut device = open_existing_or_create_uninitialized(
            &store,
            "nod_1111111111111111",
            600_000_000,
            100,
            86_400_100,
        )
        .unwrap();
        let owner = ProfiledBudget {
            profile: CPU_TIME_US_V1,
            budget: Budget { compute_units: 600_000_000, ai_tokens: 0 },
        };
        let req = ProfiledBudget {
            profile: CPU_TIME_US_V1,
            budget: Budget { compute_units: 2_000_000, ai_tokens: 0 },
        };
        let obs = ProfiledResources {
            profile: CPU_TIME_US_V1,
            resources: Resources {
                compute: Some(Observation {
                    availability: Availability::Available(600_000_000),
                    observed_at_ms: 100,
                    expires_at_ms: 86_400_100,
                }),
                ai: None,
            },
        };
        device
            .hold_claim(
                ClaimHold {
                    key: "orig_key_1".into(),
                    mission: "iss_1".into(),
                    agent: "agt_1".into(),
                    policy_revision: 1,
                    required: req.budget,
                },
                req,
                owner,
                obs,
                obs,
                110,
            )
            .unwrap();
        let host_state = RefCell::new(MockHost { stop_clear: true, ops: vec![] });
        let host = Host {
            context: (&host_state as *const RefCell<MockHost>).cast_mut().cast(),
            call: receipt_claimed_cb,
        };
        let session = ConnectSession::with_transport(host, "agt_1".into(), MAX_AGE_MS).unwrap();
        let binding = EnrollmentBinding {
            identity: DeviceIdentity {
                origin: STAGING_ORIGIN.into(),
                owner: "own_1".into(),
                agent: Some("agt_1".into()),
                node: "nod_1111111111111111".into(),
                key_generation: 1,
                public_key_fingerprint: [1; 32],
            },
            platform: Platform::Android,
            credential_id: "ncr_1".into(),
            public_key_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            expires_at_ms: 86_400_100,
        };
        let supply = CpuSupply::OwnerAllocated {
            per_wake_cpu_us: 2_000_000,
            per_day_cpu_us: 600_000_000,
            day_start_ms: 100,
            day_end_ms: 86_400_100,
        };
        match reconcile_existing_device(&device, supply, &session, &binding) {
            Ok(PendingOutcome::ResumeHeld { lease, claim_key, .. }) => {
                assert_eq!(lease.lease_id(), "lea_orig");
                assert_eq!(claim_key, "orig_key_1");
            }
            _ => panic!("expected ResumeHeld with original lease and key"),
        }
        assert_eq!(host_state.borrow().ops, vec![13]);
    }
}

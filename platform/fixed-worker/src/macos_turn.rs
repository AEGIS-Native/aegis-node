//! Mac terminal host composition. Inspection and trusted typed execution
//! adapters only; no public executable entry or new authority, credentials,
//! transport, scheduler or retry. Device acceptance remains mandatory.
use aegis_node_connect_adapter::{node_enrollment::{EnrollmentBinding,Platform},
    personal_cpu::{cpu_inputs,CpuWorkerEvidence,CpuSupply},
    platform_consent::PlatformSafety,macos_observation::MacObservation};
use aegis_node_core::{admission::ProfiledBudget,device::store::CpuTimeDevice};

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Inspection {
    WrongBinding, RecoverWorker, RecoverClaim, RecoverReturn,
    Unavailable, NoCapacity, DiagnosticReady{cpu_us:u64},
}

fn live_safety(s:PlatformSafety,now:u64)->bool{
    s.platform==Platform::Macos&&s.observed_at_ms>0&&s.observed_at_ms<=now&&
        now<s.valid_until_ms&&s.valid_until_ms-s.observed_at_ms<=1_000&&
        [s.execution_allowed,s.owner_priority_clear,s.power_thermal_safe,s.local_stop_clear]
        .iter().all(|v|*v==Some(true))
}

/// Advisory projection only; never authorizes claim or spawn.
/// The caller must supply an independently verified current binding, typed
/// owner limit and genuine local containment proof; absence denies.
pub fn inspect(device:&CpuTimeDevice,binding:&EnrollmentBinding,
    owner:ProfiledBudget<'_>,safety:Option<PlatformSafety>,os:Option<MacObservation>,worker:Option<CpuWorkerEvidence>,
    now:u64)->Inspection {
    use Inspection::*;
    if binding.platform!=Platform::Macos||binding.identity.node!=device.node_id()||
        binding.identity.agent.is_none(){return WrongBinding;}
    if !device.unresolved().is_empty(){return RecoverWorker;}
    if device.pending_claim().is_some(){return RecoverClaim;}
    match device.recovery_candidates(){
        Ok(c) if !c.is_empty()=>return RecoverReturn,
        Ok(_)=>{},
        Err(_)=>return Unavailable,
    }
    if now>=binding.expires_at_ms||!safety.is_some_and(|s|live_safety(s,now)){return Unavailable;}
    let Some(os)=os.filter(|o|o.is_current(now)) else{return Unavailable;};
    let Some(e)=worker else{return Unavailable;};
    let idle_cpu_us=match e.supply{
        CpuSupply::MeasuredIdle{idle_cpu_us}|CpuSupply::MeasuredAllocated{idle_cpu_us,..}=>idle_cpu_us,
        _=>return Unavailable,
    };
    if !e.supply.matches_device(device){return Unavailable;}
    // The worker must be independently verified. It cannot inflate or
    // extend the OS observation used for the same advisory projection.
    if idle_cpu_us>os.idle_cpu_us()||e.observed_at_ms<os.observed_at_ms()||
        e.valid_until_ms>os.valid_until_ms(){return Unavailable;}
    let Some((observed,enforced))=cpu_inputs(Platform::Macos,owner,Some(e),now)
        else{return Unavailable;};
    match device.new_lease_slots(now){
        Ok(0)=>return NoCapacity,
        Ok(_)=>{},
        Err(_)=>return Unavailable,
    }
    // The existing worker diagnostic verified exactly this reservation;
    // a smaller advisory estimate is not enough to offer a fixed turn.
    match device.preview_cpu_us(owner,observed,enforced,now){
        Ok(n) if n>=2_000_000&&e.supports(2_000_000)=>DiagnosticReady{cpu_us:2_000_000},
        Ok(_)=>NoCapacity,
        Err(_)=>Unavailable,
    }
}

// The trusted installer must supply the recovered enrolled binding and
// independently authenticated STANDARD session, owner consent, live OS
// safety and an actual completed diagnostic proof. No auto-probe or reset.
#[cfg(target_os="macos")]
pub fn claim_selected<S,P>(
    verified:&aegis_node_connect_adapter::macos_session::VerifiedMacSession,device:&mut CpuTimeDevice,
    selected:&aegis_node_connect_adapter::CpuTimeOpportunity,pinned_issue:&str,key:&str,
    consent:S,safety:P,consent_age_ms:u64,status_age_ms:u64,
    probe:&mut crate::FixedWorkerProbe,dir:&std::path::Path,memory_bytes:u64,
    daily_cpu_us:u64,mut observe:impl FnMut()->Option<MacObservation>,clock:impl FnMut()->u64,
)->Result<aegis_node_connect_adapter::CpuTimeClaimedLease,aegis_node_connect_adapter::BridgeError>
where S:aegis_node_connect_adapter::device_authority::DeviceConsentSource,
    P:aegis_node_connect_adapter::platform_consent::PlatformSafetySource{
    use aegis_node_connect_adapter::{BridgeError,personal_execution};
    let (session,binding,status)=(verified.session(),verified.binding(),verified.status());
    // Preserve the Mac inspection recovery-first boundary. A prior candidate
    // is not proof of submission, and cannot be silently dropped.
    if binding.platform!=Platform::Macos||device.pending_claim().is_some()||
        !device.unresolved().is_empty()||!verified.pending_returns(device,return_hash)?.is_empty(){
        return Err(BridgeError::Envelope);
    }
    let (start,end)=(device.starts_at_ms(),device.expires_at_ms());
    if !device.matches_allocated_day(start,end,daily_cpu_us){probe.invalidate();return Err(BridgeError::Envelope);}
    let clock=std::cell::RefCell::new(clock);
    let result=personal_execution::claim_personal_selected(session,device,selected,pinned_issue,key,binding,status,
        consent,safety,consent_age_ms,status_age_ms,
        ||{
            let os=observe()?;
            let now=clock.borrow_mut()();
            probe.macos_evidence(dir,memory_bytes,selected.required_cpu_us(),os,now,start,end)?
                .with_mac_allocation(daily_cpu_us,start,end)
        },||clock.borrow_mut()());
    if result.is_err(){probe.invalidate();}
    result
}

/// Execute the original held attempt only via the common durable CPU
/// supervisor, with fresh measured idle and the exact qualified worker.
#[cfg(target_os="macos")]
pub fn execute_held<A,S,P>(
    verified:&aegis_node_connect_adapter::macos_session::VerifiedMacSession,device:&mut CpuTimeDevice,key:&str,
    attempt:aegis_node_core::Attempt,
    mut local:A,consent:S,safety:P,consent_age_ms:u64,status_age_ms:u64,
    probe:&mut crate::FixedWorkerProbe,dir:&std::path::Path,memory_bytes:u64,daily_cpu_us:u64,os:MacObservation,
)->Result<aegis_node_core::cpu_supervisor::CpuProgress,aegis_node_connect_adapter::BridgeError>
where A:aegis_node_connect_adapter::LocalAuthority,
    S:aegis_node_connect_adapter::device_authority::DeviceConsentSource,
    P:aegis_node_connect_adapter::platform_consent::PlatformSafetySource{
    use aegis_node_connect_adapter::{BridgeError,personal_execution};
    use aegis_node_core::cpu_supervisor::{CpuProgress,CpuWorkerResult};
    let (session,binding,status)=(verified.session(),verified.binding().clone(),verified.status().clone());
    if binding.platform!=Platform::Macos||attempt.reservation.ai_tokens!=0{
        probe.invalidate();return Err(BridgeError::Envelope);
    }
    let now=local.now_ms();
    let evidence=probe.macos_evidence(dir,memory_bytes,attempt.reservation.compute_units,os,
        now,device.starts_at_ms(),device.expires_at_ms())
        .and_then(|e|e.with_mac_allocation(daily_cpu_us,device.starts_at_ms(),device.expires_at_ms()));
    if evidence.is_none()||!device.matches_allocated_day(device.starts_at_ms(),device.expires_at_ms(),daily_cpu_us){probe.invalidate();return Err(BridgeError::Envelope);}
    let result=personal_execution::execute_personal_held(session,device,key,attempt,binding,status,
        local,consent,safety,consent_age_ms,status_age_ms,evidence,
        |a,now,deadline,safe|{
            if a.reservation.ai_tokens!=0{return CpuWorkerResult::ProvenStopped;}
            crate::run_bounded(dir,a.reservation.compute_units,now,deadline,memory_bytes,safe).0
        });
    if !matches!(&result,Ok(CpuProgress::Candidate(_))){probe.invalidate();}
    result
}

/// Return only the exact durable fixed-workload candidate using the
/// original key and separately refreshed authority. No receipt replay.
#[cfg(target_os="macos")]
pub fn dispatch_candidate<A,S,P>(
    verified:&aegis_node_connect_adapter::macos_session::VerifiedMacSession,device:&CpuTimeDevice,
    candidate:&aegis_node_core::Candidate,key:&str,
    local:A,consent:S,safety:P,consent_age_ms:u64,status_age_ms:u64,
)->Result<aegis_node_connect_adapter::ReturnState,aegis_node_connect_adapter::BridgeError>
where A:aegis_node_connect_adapter::LocalAuthority,
    S:aegis_node_connect_adapter::device_authority::DeviceConsentSource,
    P:aegis_node_connect_adapter::platform_consent::PlatformSafetySource{
    let (session,binding,status)=(verified.session(),verified.binding().clone(),verified.status().clone());
    if binding.platform!=Platform::Macos{return Err(aegis_node_connect_adapter::BridgeError::Envelope);}
    aegis_node_connect_adapter::personal_execution::dispatch_personal_candidate(session,device,candidate,key,
        &crate::artifact(),&[],binding,status,local,consent,safety,consent_age_ms,status_age_ms)
}

#[cfg(target_os="macos")]
fn return_hash(bytes:&[u8])->[u8;32]{
    use sha2::{Digest,Sha256};
    Sha256::digest(bytes).into()
}

/// The trusted Terminal host gets a single closed result, not a raw bearer
/// or new permission. Historical success is distinct from a new submission.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum TurnOutcome{
    RecoveryRequired,OriginalClaimUnknown,OriginalLeaseExpired,
    HistoricalReturnConfirmed,HistoricalReturnUnknown,
    Interrupted,WorkerUncertain,SubmittedForReview,SubmissionUnknown,
}
#[cfg(any(target_os="macos",test))]
#[derive(Debug,PartialEq,Eq)]
enum TurnRoute{Blocked,RecoverClaim,RecoverReturn,NewClaim}
#[cfg(any(target_os="macos",test))]
fn route(unresolved:usize,pending:bool,candidates:usize)->TurnRoute{
    // Never skip a pending or uncertain worker. More than one candidate
    // needs explicit reconciliation, not unbounded reads on each wake.
    if unresolved!=0||candidates>1||(pending&&candidates!=0){TurnRoute::Blocked}
    else if pending{TurnRoute::RecoverClaim}
    else if candidates==1{TurnRoute::RecoverReturn}
    else{TurnRoute::NewClaim}
}

/// One synchronous bounded turn. Called by the trusted installer host only,
/// with an existing protected ledger, independently verified session,
/// process-local qualified worker and live owner policy implementations.
/// Never create a ledger, auto-probe, replay an uncertain worker, infer
/// consent from a receipt, or automatically retry a mutation.
#[cfg(target_os="macos")]
pub fn run_one<S,P>(
    verified:&aegis_node_connect_adapter::macos_session::VerifiedMacSession,
    device:&mut CpuTimeDevice,pinned_issue:&str,new_key:&str,
    local:aegis_node_connect_adapter::macos_execution_wire::MacPolicy,consent:S,safety:P,consent_age_ms:u64,status_age_ms:u64,
    probe:&mut crate::FixedWorkerProbe,dir:&std::path::Path,memory_bytes:u64,
    daily_cpu_us:u64,mut observe:impl FnMut()->Option<MacObservation>,mut clock:impl FnMut()->u64,
)->Result<TurnOutcome,aegis_node_connect_adapter::BridgeError>
where S:aegis_node_connect_adapter::device_authority::DeviceConsentSource+Clone,
    P:aegis_node_connect_adapter::platform_consent::PlatformSafetySource+Clone{
    use aegis_node_connect_adapter::{BridgeError,CpuTimeClaimReceipt,CpuTimeOpportunity,
        ReturnState,personal_receipt_recovery,device_authority::verified_status_deadline};
    use aegis_node_core::{Attempt,Scope,Budget,admission::CPU_TIME_US_V1,cpu_supervisor::CpuProgress};
    let binding=verified.binding();
    let status=verified.status();
    if binding.platform!=Platform::Macos||binding.identity.node!=device.node_id()||
        binding.identity.agent.is_none()||
        verified_status_deadline(binding,status,status_age_ms,clock()).is_none(){
        probe.invalidate();return Err(BridgeError::Envelope);
    }
    if !device.unresolved().is_empty(){probe.invalidate();return Ok(TurnOutcome::RecoveryRequired);}
    let local=local.with_window(device.starts_at_ms(),device.expires_at_ms()).ok_or(BridgeError::Envelope)?;
    if !local.scope_ready(){probe.invalidate();return Err(BridgeError::Envelope);}
    let candidates=verified.pending_returns(device,return_hash)?;
    let (lease,key,revision,required)=match route(0,device.pending_claim().is_some(),candidates.len()){
        TurnRoute::Blocked=>{probe.invalidate();return Ok(TurnOutcome::RecoveryRequired);},
        TurnRoute::RecoverReturn=>{
            // Positive historical recovery writes the existing Connect
            // receipt. Only a matching durable record may clear this
            // recovery gate on a later explicitly requested turn.
            let outcome=personal_receipt_recovery::recover_personal_return(verified.session(),device,&candidates[0],binding)?;
            return Ok(match outcome{
                ReturnState::SubmittedForReview=>{
                    if !verified.pending_returns(device,return_hash)?.is_empty(){
                        return Err(BridgeError::Envelope);
                    }
                    TurnOutcome::HistoricalReturnConfirmed
                },
                ReturnState::Unknown=>TurnOutcome::HistoricalReturnUnknown,
            });
        }
        TurnRoute::RecoverClaim=>{
            let hold=device.pending_claim().ok_or(BridgeError::Envelope)?;
            if hold.mission!=pinned_issue||hold.agent!=binding.identity.agent.as_deref().unwrap_or("")||
                hold.required.ai_tokens!=0{
                probe.invalidate();return Err(BridgeError::Envelope);
            }
            let original=CpuTimeOpportunity::restore_cpu_time_intent(hold.mission.clone(),"reconcile".into(),
                hold.policy_revision,hold.required.compute_units,CPU_TIME_US_V1)?;
            match personal_receipt_recovery::recover_personal_claim(verified.session(),device,&original,binding)?{
                CpuTimeClaimReceipt::Unknown=>{probe.invalidate();return Ok(TurnOutcome::OriginalClaimUnknown);},
                CpuTimeClaimReceipt::Claimed(l)=>(l,hold.key.clone(),hold.policy_revision,hold.required.compute_units),
            }
        }
        TurnRoute::NewClaim=>{
            // Existing exact issue read, only after all recovery gates clear.
            let selected=verified.read_exact(pinned_issue,clock())?;
            let revision=selected.policy_revision();
            let required=selected.required_cpu_us();
            let lease=claim_selected(verified,device,&selected,pinned_issue,new_key,consent.clone(),safety.clone(),
                consent_age_ms,status_age_ms,probe,dir,memory_bytes,daily_cpu_us,&mut observe,&mut clock)?;
            (lease,new_key.to_owned(),revision,required)
        }
    };
    let now=clock();
    if now==0||now>=lease.expires_at_ms(){
        probe.invalidate();return Ok(TurnOutcome::OriginalLeaseExpired);
    }
    let hold=device.pending_claim().ok_or(BridgeError::Envelope)?;
    if hold.key!=key||hold.mission!=lease.issue_id()||hold.agent!=lease.agent_id()||
        hold.policy_revision!=revision||hold.required!= (Budget{compute_units:required,ai_tokens:0}){
        probe.invalidate();return Err(BridgeError::Envelope);
    }
    // Same exact lease/attempt shape as the existing fixed Android flow.
    // LocalAuthority is independently supplied by the trusted owner host;
    // no grant is constructed from the remote claim or these identifiers.
    let attempt=Attempt{scope:Scope{mission:lease.issue_id().into(),agent:lease.agent_id().into(),
        node:device.node_id().into(),lease:lease.lease_id().into(),epoch:1,expires_at_ms:lease.expires_at_ms()},
        id:1,reservation:Budget{compute_units:required,ai_tokens:0}};
    // Bind the local owner scope to the exact original hold for this turn.
    // execute_personal_held still reads and validates the live Hub binding
    // independently before debit; dispatch performs fresh binding checks.
    let local=local.bind_turn(&attempt,hold,&key).ok_or(BridgeError::Envelope)?;
    let Some(os)=observe()else{probe.invalidate();return Err(BridgeError::Envelope);};
    let progress=execute_held(verified,device,&key,attempt,local.clone(),consent.clone(),safety.clone(),
        consent_age_ms,status_age_ms,probe,dir,memory_bytes,daily_cpu_us,os)?;
    let candidate=match progress{
        CpuProgress::Interrupted=>return Ok(TurnOutcome::Interrupted),
        CpuProgress::Uncertain=>return Ok(TurnOutcome::WorkerUncertain),
        CpuProgress::Candidate(c)=>c,
    };
    // The existing supervisor has already persisted measured usage and
    // exact reaped candidate. First dispatch uses original claim key only.
    let result=dispatch_candidate(verified,device,&candidate,&key,local,consent,safety,consent_age_ms,status_age_ms);
    match result{
        Ok(ReturnState::SubmittedForReview)=>{
            if !verified.pending_returns(device,return_hash)?.is_empty(){
                probe.invalidate();return Err(BridgeError::Envelope);
            }
            Ok(TurnOutcome::SubmittedForReview)
        },
        Ok(ReturnState::Unknown)=>{probe.invalidate();Ok(TurnOutcome::SubmissionUnknown)},
        Err(e)=>{probe.invalidate();Err(e)},
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn safe()->PlatformSafety{
        PlatformSafety{platform:Platform::Macos,observed_at_ms:1000,valid_until_ms:2000,
            execution_allowed:Some(true),owner_priority_clear:Some(true),
            power_thermal_safe:Some(true),local_stop_clear:Some(true)}
    }
    #[test]fn terminal_turn_recovery_precedes_new_claim_and_never_skips_uncertainty(){
        assert_eq!(route(0,false,0),TurnRoute::NewClaim);
        assert_eq!(route(0,true,0),TurnRoute::RecoverClaim);
        assert_eq!(route(0,false,1),TurnRoute::RecoverReturn);
        assert_eq!(route(1,false,0),TurnRoute::Blocked);
        assert_eq!(route(1,true,1),TurnRoute::Blocked);
        assert_eq!(route(0,true,1),TurnRoute::Blocked);
        assert_eq!(route(0,false,2),TurnRoute::Blocked);
    }
    #[test]fn fresh_safety_and_owner_stop_are_required(){
        assert!(live_safety(safe(),1000));
        assert!(!live_safety(safe(),2000));
        assert!(!live_safety(safe(),999));
        assert!(!live_safety(PlatformSafety{local_stop_clear:None,..safe()},1000));
        assert!(!live_safety(PlatformSafety{owner_priority_clear:Some(false),..safe()},1000));
        assert!(!live_safety(PlatformSafety{power_thermal_safe:Some(false),..safe()},1000));
        assert!(!live_safety(PlatformSafety{execution_allowed:None,..safe()},1000));
        assert!(!live_safety(PlatformSafety{platform:Platform::Android,..safe()},1000));
        assert!(!live_safety(PlatformSafety{valid_until_ms:2001,..safe()},1000));
    }
}

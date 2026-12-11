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
    let CpuSupply::MeasuredIdle{idle_cpu_us}=e.supply else{return Unavailable;};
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
pub fn claim_selected<T,S,P>(
    session:&aegis_node_connect_adapter::ConnectSession<T>,device:&mut CpuTimeDevice,
    selected:&aegis_node_connect_adapter::CpuTimeOpportunity,pinned_issue:&str,key:&str,
    binding:&EnrollmentBinding,status:&aegis_node_connect_adapter::node_enrollment::StatusEvidence,
    consent:S,safety:P,consent_age_ms:u64,status_age_ms:u64,
    probe:&mut crate::FixedWorkerProbe,dir:&std::path::Path,memory_bytes:u64,
    mut observe:impl FnMut()->Option<MacObservation>,clock:impl FnMut()->u64,
)->Result<aegis_node_connect_adapter::CpuTimeClaimedLease,aegis_node_connect_adapter::BridgeError>
where T:aegis_node_connect_adapter::session_transport::SessionTransport,
    S:aegis_node_connect_adapter::device_authority::DeviceConsentSource,
    P:aegis_node_connect_adapter::platform_consent::PlatformSafetySource{
    use aegis_node_connect_adapter::{BridgeError,personal_execution};
    // Preserve the Mac inspection recovery-first boundary. A prior candidate
    // is not proof of submission, and cannot be silently dropped.
    if binding.platform!=Platform::Macos||device.pending_claim().is_some()||
        !device.unresolved().is_empty()||!device.recovery_candidates()?.is_empty(){
        return Err(BridgeError::Envelope);
    }
    let (start,end)=(device.starts_at_ms(),device.expires_at_ms());
    let clock=std::cell::RefCell::new(clock);
    let result=personal_execution::claim_personal_selected(session,device,selected,pinned_issue,key,binding,status,
        consent,safety,consent_age_ms,status_age_ms,
        ||{
            let os=observe()?;
            let now=clock.borrow_mut()();
            probe.macos_evidence(dir,memory_bytes,selected.required_cpu_us(),os,now,start,end)
        },||clock.borrow_mut()());
    if result.is_err(){probe.invalidate();}
    result
}

/// Execute the original held attempt only via the common durable CPU
/// supervisor, with fresh measured idle and the exact qualified worker.
#[cfg(target_os="macos")]
pub fn execute_held<T,A,S,P>(
    session:&aegis_node_connect_adapter::ConnectSession<T>,device:&mut CpuTimeDevice,key:&str,
    attempt:aegis_node_core::Attempt,binding:EnrollmentBinding,
    status:aegis_node_connect_adapter::node_enrollment::StatusEvidence,
    mut local:A,consent:S,safety:P,consent_age_ms:u64,status_age_ms:u64,
    probe:&mut crate::FixedWorkerProbe,dir:&std::path::Path,memory_bytes:u64,os:MacObservation,
)->Result<aegis_node_core::cpu_supervisor::CpuProgress,aegis_node_connect_adapter::BridgeError>
where T:aegis_node_connect_adapter::session_transport::SessionTransport,
    A:aegis_node_connect_adapter::LocalAuthority,
    S:aegis_node_connect_adapter::device_authority::DeviceConsentSource,
    P:aegis_node_connect_adapter::platform_consent::PlatformSafetySource{
    use aegis_node_connect_adapter::{BridgeError,personal_execution};
    use aegis_node_core::cpu_supervisor::{CpuProgress,CpuWorkerResult};
    if binding.platform!=Platform::Macos||attempt.reservation.ai_tokens!=0{
        probe.invalidate();return Err(BridgeError::Envelope);
    }
    let now=local.now_ms();
    let evidence=probe.macos_evidence(dir,memory_bytes,attempt.reservation.compute_units,os,
        now,device.starts_at_ms(),device.expires_at_ms());
    if evidence.is_none(){probe.invalidate();return Err(BridgeError::Envelope);}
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
pub fn dispatch_candidate<T,A,S,P>(
    session:&aegis_node_connect_adapter::ConnectSession<T>,device:&CpuTimeDevice,
    candidate:&aegis_node_core::Candidate,key:&str,binding:EnrollmentBinding,
    status:aegis_node_connect_adapter::node_enrollment::StatusEvidence,
    local:A,consent:S,safety:P,consent_age_ms:u64,status_age_ms:u64,
)->Result<aegis_node_connect_adapter::ReturnState,aegis_node_connect_adapter::BridgeError>
where T:aegis_node_connect_adapter::session_transport::SessionTransport,
    A:aegis_node_connect_adapter::LocalAuthority,
    S:aegis_node_connect_adapter::device_authority::DeviceConsentSource,
    P:aegis_node_connect_adapter::platform_consent::PlatformSafetySource{
    if binding.platform!=Platform::Macos{return Err(aegis_node_connect_adapter::BridgeError::Envelope);}
    aegis_node_connect_adapter::personal_execution::dispatch_personal_candidate(session,device,candidate,key,
        &crate::artifact(),&[],binding,status,local,consent,safety,consent_age_ms,status_age_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn safe()->PlatformSafety{
        PlatformSafety{platform:Platform::Macos,observed_at_ms:1000,valid_until_ms:2000,
            execution_allowed:Some(true),owner_priority_clear:Some(true),
            power_thermal_safe:Some(true),local_stop_clear:Some(true)}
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

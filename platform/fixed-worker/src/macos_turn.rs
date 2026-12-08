//! Mac terminal host composition, inspection only until device acceptance.
//! Reuse existing store, platform safety, typed worker evidence and Connect
//! receipt recovery. No new authority, credentials, claim, submit or timer.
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

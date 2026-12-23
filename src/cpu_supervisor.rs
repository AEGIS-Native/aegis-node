//! Typed CPU-time execution on the existing durable device, NOT the legacy
//! unprofiled Supervisor. The caller is the trusted enrolled host and must
//! supply the exact authenticated lease, local grant and measured inputs.
//! No new lease, queue, storage, refund or remote submission.
use crate::{Attempt,admission::{AdmissionGrant,ProfiledBudget,ProfiledResources,CPU_TIME_US_V1},
    device::store::CpuTimeDevice,hub_binding::HubBinding,supervisor::RunError};

pub use crate::worker_contract::{CpuWorkerResult,CpuProgress};
use crate::worker_contract::{cpu_completion_valid,cpu_held_plan};

/// Existing CPU profile needs measured usage, unlike legacy WorkerProvider.
/// Execute only immediately after the SAME held claim is durably charged.
/// Never replay an unresolved attempt after restart.
pub fn execute_held(
    device:&mut CpuTimeDevice,key:&str,a:Attempt,binding:&HubBinding,local:&AdmissionGrant,
    observed:ProfiledResources<'_>,enforced:ProfiledResources<'_>,
    authority_deadline:u64,max_age_ms:u64,clock:impl FnMut()->u64,
    execute:impl FnOnce(&Attempt,u64,u64)->CpuWorkerResult,
)->Result<CpuProgress,RunError>{
    execute_held_accounted(device,key,a,binding,local,observed,enforced,authority_deadline,max_age_ms,false,clock,execute)
}
/// Explicit trusted Android serial allocation settlement; existing callers
/// retain conservative full-reservation accounting.
pub fn execute_held_accounted(
    device:&mut CpuTimeDevice,key:&str,a:Attempt,binding:&HubBinding,local:&AdmissionGrant,
    observed:ProfiledResources<'_>,enforced:ProfiledResources<'_>,
    authority_deadline:u64,max_age_ms:u64,measured_settlement:bool,mut clock:impl FnMut()->u64,
    execute:impl FnOnce(&Attempt,u64,u64)->CpuWorkerResult,
)->Result<CpuProgress,RunError>{
    if device.has_unresolved(){return Err(RunError::RecoveryRequired);}
    let hold=device.pending_claim().ok_or(RunError::RecoveryRequired)?;
    let now=clock();
    let (offer,grant,deadline)=cpu_held_plan(hold,key,&a,device.node_id(),device.expires_at_ms(),
        binding,local,&observed,&enforced,authority_deadline,max_age_ms,now).map_err(RunError::Binding)?;
    let p=|budget|ProfiledBudget{profile:CPU_TIME_US_V1,budget};
    device.begin_held_claim(key,a.clone(),&offer,&grant,p(a.reservation),p(grant.owner_limit),observed,enforced,now)?;
    match execute(&a,now,deadline){
        CpuWorkerResult::Uncertain=>Ok(CpuProgress::Uncertain),
        CpuWorkerResult::ProvenStopped=>{device.confirm_stopped(&a)?;Ok(CpuProgress::Interrupted)}
        CpuWorkerResult::Completed{digest,used_cpu_us}=>{
            let finished=clock();
            if !cpu_completion_valid(&a,digest,used_cpu_us,now,deadline,finished){
                device.confirm_stopped(&a)?;return Ok(CpuProgress::Interrupted);
            }
            let candidate=if measured_settlement{device.finish_after_reap_measured(&a,digest,used_cpu_us,finished)?}
                else{device.finish_after_reap(&a,digest,used_cpu_us,finished)?};
            Ok(CpuProgress::Candidate(candidate))
        }
    }
}

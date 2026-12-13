//! Typed CPU-time execution on the existing durable device, NOT the legacy
//! unprofiled Supervisor. The caller is the trusted enrolled host and must
//! supply the exact authenticated lease, local grant and measured inputs.
//! No new lease, queue, storage, refund or remote submission.
use crate::{Attempt,Candidate,admission::{AdmissionGrant,ProfiledBudget,ProfiledResources,CPU_TIME_US_V1},
    device::store::CpuTimeDevice,hub_binding::HubBinding,supervisor::RunError};

pub use crate::worker_contract::CpuWorkerResult;
#[derive(Debug,PartialEq,Eq)]
pub enum CpuProgress{Interrupted,Candidate(Candidate),Uncertain}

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
    if !device.unresolved().is_empty(){return Err(RunError::RecoveryRequired);}
    let hold=device.pending_claim().ok_or(RunError::RecoveryRequired)?;
    if hold.key!=key||hold.mission!=a.scope.mission||hold.agent!=a.scope.agent||
        hold.required!=a.reservation||hold.policy_revision!=local.policy_revision||
        device.node_id()!=a.scope.node||a.scope!=local.scope||a.reservation!=local.required{
        return Err(RunError::Binding(crate::hub_binding::BindingDeny::LocalPermission));
    }
    let now=clock();
    let (offer,grant)=binding.admission(local,now,max_age_ms).map_err(RunError::Binding)?;
    let deadline=authority_deadline.min(grant.expires_at_ms).min(a.scope.expires_at_ms)
        .min(device.expires_at_ms()).min(binding.checked_at_ms.saturating_add(max_age_ms))
        .min(observed.resources.compute.map_or(0,|v|v.expires_at_ms))
        .min(enforced.resources.compute.map_or(0,|v|v.expires_at_ms));
    if now==0||deadline<=now{return Err(RunError::Binding(crate::hub_binding::BindingDeny::Stale));}
    let p=|budget|ProfiledBudget{profile:CPU_TIME_US_V1,budget};
    device.begin_held_claim(key,a.clone(),&offer,&grant,p(a.reservation),p(grant.owner_limit),observed,enforced,now)?;
    // The durable reservation includes fsync and rename, which can block.
    // Recheck the original deadline AFTER that commit, before invoking any
    // worker. An exact never-started attempt is terminal, not refundable.
    let launch_at=clock();
    if launch_at<now||launch_at>=deadline{
        device.confirm_stopped(&a)?;
        return Ok(CpuProgress::Interrupted);
    }
    match execute(&a,launch_at,deadline){
        CpuWorkerResult::Uncertain=>Ok(CpuProgress::Uncertain),
        CpuWorkerResult::ProvenStopped=>{device.confirm_stopped(&a)?;Ok(CpuProgress::Interrupted)}
        CpuWorkerResult::Completed{digest,used_cpu_us}=>{
            let finished=clock();
            if finished<launch_at||finished>=deadline||used_cpu_us==0||
                used_cpu_us>a.reservation.compute_units||digest==[0;32]{
                device.confirm_stopped(&a)?;return Ok(CpuProgress::Interrupted);
            }
            let candidate=if measured_settlement{device.finish_after_reap_measured(&a,digest,used_cpu_us,finished)?}
                else{device.finish_after_reap(&a,digest,used_cpu_us,finished)?};
            Ok(CpuProgress::Candidate(candidate))
        }
    }
}

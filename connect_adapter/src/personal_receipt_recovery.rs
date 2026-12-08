//! Read-only restart routing for an existing CPU-profile personal device.
//! No credential handling, claim mutation, worker replay, allocation reset,
//! refund or automatic retry. The trusted host supplies the original
//! persisted selection and the independently verified Agent session.
use crate::{BridgeError,ConnectSession,CpuTimeOpportunity,CpuTimeClaimReceipt,ReturnState,
    node_enrollment::{EnrollmentBinding,Platform},session_transport::SessionTransport};
use aegis_node_core::{Candidate,device::store::CpuTimeDevice};

fn exact_device(device:&CpuTimeDevice,binding:&EnrollmentBinding)->bool{
    matches!(binding.platform,Platform::Android|Platform::Macos)&&
        binding.identity.node==device.node_id()&&binding.identity.agent.is_some()
}
/// Reconcile the original uncertain claim, not a replacement discovery.
/// A positive historical receipt is not permission to run a worker.
pub fn recover_personal_claim<T:SessionTransport>(session:&ConnectSession<T>,device:&CpuTimeDevice,
    original:&CpuTimeOpportunity,binding:&EnrollmentBinding)->Result<CpuTimeClaimReceipt,BridgeError>{
    let deny=||BridgeError::Envelope;
    if !exact_device(device,binding)||!device.unresolved().is_empty(){return Err(deny());}
    let hold=device.pending_claim().ok_or_else(deny)?;
    let agent=binding.identity.agent.as_deref().ok_or_else(deny)?;
    if hold.agent!=agent||hold.mission!=original.issue_id()||
        hold.policy_revision!=original.policy_revision()||hold.required.ai_tokens!=0||
        hold.required.compute_units!=original.required_cpu_us()||original.parallel(){
        return Err(deny());
    }
    session.recover_cpu_time_claim_bound(original,agent,&binding.identity.origin,&hold.key)
}
/// Only the exact durable candidate is eligible for historical recovery.
/// No fresh consent is synthesized; historical evidence is not a grant.
/// No submission or replacement candidate if the receipt is missing.
pub fn recover_personal_return<T:SessionTransport>(session:&ConnectSession<T>,device:&CpuTimeDevice,
    candidate:&Candidate,binding:&EnrollmentBinding)->Result<ReturnState,BridgeError>{
    if !exact_device(device,binding)||!device.unresolved().is_empty()||
        candidate.attempt.scope.node!=device.node_id()||
        binding.identity.agent.as_deref()!=Some(candidate.attempt.scope.agent.as_str()){
        return Err(BridgeError::Envelope);
    }
    let (exact,_)=device.candidate(&candidate.attempt.scope.lease)?.ok_or(BridgeError::Envelope)?;
    if &exact!=candidate{return Err(BridgeError::Envelope);}
    session.recover_cpu_time_persisted_bound(device,candidate,&binding.identity.origin)
}

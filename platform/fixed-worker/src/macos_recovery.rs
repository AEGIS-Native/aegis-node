//! Mac Terminal host restart routing; read-only historical Connect receipt
//! lookup through the existing authenticated session. No executable entry,
//! credential acquisition, new claim, submit, replay or budget modification.
use aegis_node_connect_adapter::{BridgeError,ConnectSession,CpuTimeOpportunity,CpuTimeClaimReceipt,ReturnState,
    node_enrollment::{EnrollmentBinding,Platform},personal_receipt_recovery,
    session_transport::SessionTransport};
use aegis_node_core::device::store::CpuTimeDevice;

pub enum ReceiptTarget<'a>{OriginalClaim(&'a CpuTimeOpportunity),ExactCandidateLease(&'a str)}
pub enum HistoricalOutcome{Claim(CpuTimeClaimReceipt),Return(ReturnState)}
/// The trusted host supplies an already verified binding and matching
/// existing STANDARD session, and chooses one original target. A receipt
/// is historical evidence only, never authority to resume an old worker.
pub fn reconcile_one<T:SessionTransport>(session:&ConnectSession<T>,device:&CpuTimeDevice,
    binding:&EnrollmentBinding,target:ReceiptTarget<'_>)->Result<HistoricalOutcome,BridgeError>{
    if binding.platform!=Platform::Macos||binding.identity.node!=device.node_id()||
        binding.identity.agent.is_none()||!device.unresolved().is_empty(){
        return Err(BridgeError::Envelope);
    }
    match target{
        ReceiptTarget::OriginalClaim(original)=>{
            if device.pending_claim().is_none(){return Err(BridgeError::Envelope);}
            Ok(HistoricalOutcome::Claim(personal_receipt_recovery::recover_personal_claim(session,device,original,binding)?))
        }
        ReceiptTarget::ExactCandidateLease(lease)=>{
            if device.pending_claim().is_some(){return Err(BridgeError::Envelope);}
            let (candidate,_)=device.candidate(lease)?.ok_or(BridgeError::Envelope)?;
            Ok(HistoricalOutcome::Return(personal_receipt_recovery::recover_personal_return(session,device,&candidate,binding)?))
        }
    }
}

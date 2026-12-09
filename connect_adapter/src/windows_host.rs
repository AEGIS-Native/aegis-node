//! Source-only Windows installer/host composition. No service, daemon,
//! scheduled task, public signer, remote claim or worker activation.
//! The caller is the trusted owner application; paths/slot/hash/selection
//! must originate in an independently verified installation, not a mission.
use crate::{windows_browser::{self,Selection},personal_enrollment::EnrollError,
    node_enrollment::{EnrollmentBinding,StatusEvidence},
    device_authority::verified_status_deadline};
use aegis_node_core::device::windows_runtime::{inspect_installed_worker,WorkerInspection,
    inspect_installation_roots,InstallationGuard};
use std::path::PathBuf;
pub use crate::windows_cancel::PairCancellation;
pub use crate::exact_cpu_contract::ExactCpuSelection;

pub struct WindowsInstallation{
    pub key_dir:PathBuf,
    pub receipt_dir:PathBuf,
    pub ledger_dir:PathBuf,
    pub worker_dir:PathBuf,
    pub slot_tag:[u8;32],
    pub worker_release_sha256:[u8;32],
    pub owner:String,
    pub agent:String,
    pub label:String,
}
#[derive(Debug,PartialEq,Eq)]
pub enum HostError{Configuration,Cancelled,PairingUnverified,StatusUnverified,InitialLedgerUnverified}
#[derive(Debug)]
pub struct HostInspection{
    pub binding:EnrollmentBinding,
    pub node_status:StatusEvidence,
    pub agent_credential_id:String,
    pub agent_expires_at_ms:u64,
    pub worker:WorkerInspection,
    pub selected:Option<ExactCpuSelection>,
}
impl HostInspection{
    // No capability publication or worker launch until Hub accepts the
    // bounded CPU semantics and independent installation/runtime gates pass.
    pub const fn execution_enabled(&self)->bool{false}
}
/// Explicit installer-selected initial allocation, never a default or
/// a value inferred from host capacity, mission requirements or Hub data.
pub struct InitialCpuAllocation{pub cpu_us:u64,pub expires_at_ms:u64,pub max_leases:usize}
pub struct WindowsHost{installation:WindowsInstallation,_guard:InstallationGuard,
    fresh_pairing:Option<EnrollmentBinding>}
impl WindowsHost{
    pub fn open_installation(installation:WindowsInstallation)->Result<Self,HostError>{
        let dirs=[&installation.key_dir,&installation.receipt_dir,&installation.ledger_dir,&installation.worker_dir];
        for (i,p) in dirs.iter().enumerate(){
            if !p.is_absolute()||dirs.iter().skip(i+1).any(|q|p==q||p.starts_with(q)||q.starts_with(p)){
                return Err(HostError::Configuration);
            }
        }
        if installation.slot_tag==[0;32]||installation.worker_release_sha256==[0;32]||
            !crate::node_enrollment::id(&installation.owner,"own_")||
            !crate::node_enrollment::id(&installation.agent,"agt_")||
            installation.label.trim().is_empty()||installation.label.encode_utf16().count()>80||
            installation.label.chars().any(|c|c.is_control()||matches!(c,'<'|'>')){
            return Err(HostError::Configuration);
        }
        // All four roots must already exist. Fail before any OAuth or Hub
        // call on a physical alias, unsafe ACL, reparse or wrong image hash.
        let guard=inspect_installation_roots(&installation.key_dir,&installation.receipt_dir,
            &installation.ledger_dir,&installation.worker_dir,installation.worker_release_sha256)
            .ok_or(HostError::Configuration)?;
        Ok(Self{installation,_guard:guard,fresh_pairing:None})
    }
    fn selection(&self)->Selection<'_>{Selection{owner:&self.installation.owner,
        agent:&self.installation.agent,label:&self.installation.label}}
    /// Explicit interactive owner action on a host worker thread, not UI
    /// event-loop thread. HWND must be the app's own top-level window.
    /// Do not retry on failure: uncertain OAuth mutations require reconciliation.
    /// This method never initializes or replaces an existing key or ledger.
    pub fn pair_once(&mut self,window:usize,clock:impl FnMut()->u64)->Result<EnrollmentBinding,HostError>{
        self.pair_cancellable(window,clock,&PairCancellation::new())
    }
    pub fn pair_cancellable(&mut self,window:usize,clock:impl FnMut()->u64,
        cancel:&PairCancellation)->Result<EnrollmentBinding,HostError>{
        if cancel.cancelled(){return Err(HostError::Cancelled);}
        // Do not carry a prior fresh-install ticket into another attempt.
        self.fresh_pairing=None;
        let i=&self.installation;
        let receipt=windows_browser::pair_native(self.selection(),&i.receipt_dir,&i.key_dir,
            &i.slot_tag,window as *mut std::ffi::c_void,clock,cancel)
            .map_err(|_|if cancel.cancelled(){HostError::Cancelled}else{HostError::PairingUnverified})?;
        self.fresh_pairing=Some(receipt.binding.clone());
        Ok(receipt.binding)
    }
    /// Same-process one-shot first-install continuation after successful
    /// pairing. Recovered/previous receipts cannot create a replacement
    /// ledger. The owner explicitly supplies the allocation; no activation.
    /// Consume the fresh ticket even on failure; reconcile, do not retry.
    pub fn initialize_after_fresh_pairing(&mut self,allocation:InitialCpuAllocation,
        mut clock:impl FnMut()->u64)->Result<(),HostError>{
        let original=self.fresh_pairing.take().ok_or(HostError::InitialLedgerUnverified)?;
        let i=&self.installation;
        let (r,e)=windows_browser::recover_native(self.selection(),&i.receipt_dir,&i.key_dir,
            &i.slot_tag,&mut clock).map_err(|_|HostError::StatusUnverified)?;
        let now=clock();
        if original.identity!=r.binding.identity||original.platform!=r.binding.platform||
            original.credential_id!=r.binding.credential_id||
            original.public_key_b64!=r.binding.public_key_b64||original.expires_at_ms!=r.binding.expires_at_ms||
            verified_status_deadline(&r.binding,&e,20_000,now).is_none()||
            allocation.expires_at_ms<=now||allocation.expires_at_ms>r.binding.expires_at_ms||
            allocation.expires_at_ms>r.agent_expires_at_ms||
            !self._guard.initialize_fresh_ledger(&r.binding.identity.node,allocation.cpu_us,now,
                allocation.expires_at_ms,allocation.max_leases){
            return Err(HostError::InitialLedgerUnverified);
        }
        Ok(())
    }
    /// Fresh sealed receipt + exact remote node status, then inspect the
    /// original CPU ledger and pinned Worker package. No implicit pairing,
    /// claim, candidate submission, new allocation or recovery mutation.
    /// A previous result must not be used as cached authority.
    pub fn recover_and_inspect(&mut self,clock:impl FnMut()->u64,
        status_max_age_ms:u64)->Result<HostInspection,HostError>{
        self.inspect_selected(None,clock,status_max_age_ms)
    }
    /// One owner-pinned read-only mission selection. No claim or execution.
    pub fn inspect_selected(&mut self,issue:Option<&str>,mut clock:impl FnMut()->u64,
        status_max_age_ms:u64)->Result<HostInspection,HostError>{
        let i=&self.installation;
        let (r,e,selected)=windows_browser::recover_selected(self.selection(),&i.receipt_dir,&i.key_dir,
            &i.slot_tag,&mut clock,issue).map_err(|_|HostError::StatusUnverified)?;
        let now=clock();
        if verified_status_deadline(&r.binding,&e,status_max_age_ms,now).is_none()||
            now>=r.agent_expires_at_ms{return Err(HostError::StatusUnverified);}
        let worker=inspect_installed_worker(&i.ledger_dir,&i.worker_dir,&i.worker_release_sha256,
            &r.binding.identity.node,now);
        // Local inspection can block. Recheck original status evidence
        // against the current clock before returning even diagnostics.
        let finished=clock();
        if finished<now||verified_status_deadline(&r.binding,&e,status_max_age_ms,finished).is_none()||
            finished>=r.agent_expires_at_ms{return Err(HostError::StatusUnverified);}
        Ok(HostInspection{binding:r.binding,node_status:e,agent_credential_id:r.agent_credential_id,
            agent_expires_at_ms:r.agent_expires_at_ms,worker,selected})
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    fn fixture()->WindowsInstallation{
        let r=std::env::temp_dir().join("aegis-host-missing-fixture");
        WindowsInstallation{key_dir:r.join("key"),receipt_dir:r.join("receipt"),ledger_dir:r.join("ledger"),
            worker_dir:r.join("worker"),slot_tag:[1;32],worker_release_sha256:[2;32],
            owner:"own_1111111111111111".into(),agent:"agt_2222222222222222".into(),label:"Windows test".into()}
    }
    #[test]fn invalid_installation_has_no_side_effects(){
        let mut i=fixture();i.ledger_dir=i.receipt_dir.clone();
        assert!(matches!(WindowsHost::open_installation(i),Err(HostError::Configuration)));
        let mut i=fixture();i.worker_dir=i.key_dir.join("child");
        assert!(matches!(WindowsHost::open_installation(i),Err(HostError::Configuration)));
        let mut i=fixture();i.slot_tag=[0;32];
        assert!(matches!(WindowsHost::open_installation(i),Err(HostError::Configuration)));
    }
    #[test]fn missing_installation_denies_before_any_remote_call(){
        assert!(matches!(WindowsHost::open_installation(fixture()),Err(HostError::Configuration)));
    }
}

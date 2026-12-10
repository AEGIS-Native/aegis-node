//! Explicit first-install and installed worker / original ledger inspection.
//! No capacity advertising, permission to execute, automatic repair,
//! reset or clearing of unresolved attempts.
use super::{windows_cpu_device::WindowsCpuDevice,windows_fixed_image::PinnedFixedImage,
    snapshot::StoreError};
use crate::admission::JSON_SAFE_MAX;
use std::{path::{Path,PathBuf},fs::File};

/// Explicit first-install roots, under an already verified private NTFS
/// parent. No existing ACL changes, credentials, network or activation.
pub struct FreshRuntimeRoots{
    pub device:PathBuf,
    pub receipt:PathBuf,
    pub ledger:PathBuf,
}
pub fn create_fresh_runtime_roots(parent:&Path)->Option<FreshRuntimeRoots>{
    let (_parent,volume)=super::windows_snapshot::directory_chain(parent).ok()?;
    let roots=FreshRuntimeRoots{device:parent.join("device"),receipt:parent.join("receipt"),
        ledger:parent.join("ledger")};
    let dirs=[&roots.device,&roots.receipt,&roots.ledger];
    if dirs.iter().any(|dir|!super::windows_snapshot::absent(dir).unwrap_or(false)){return None;}
    for dir in dirs{
        super::windows_acl::create_private_directory(dir).ok()?;
        let (_verified,actual)=super::windows_snapshot::directory_chain(dir).ok()?;
        if actual!=volume{return None;}
    }
    // Partial failure is preserved; never delete or automatically retry.
    Some(roots)
}


/// Holds validated owner-private roots and the expected Worker image.
/// This is inspection, not signed package provenance or launch authority.
pub struct InstallationGuard{
    _roots:Vec<Vec<File>>,
    _image:PinnedFixedImage,
    ledger:std::path::PathBuf,
    device:PathBuf,
    receipt:PathBuf,
}
pub fn inspect_installation_roots(key:&Path,receipt:&Path,ledger:&Path,package:&Path,
    release_sha256:[u8;32])->Option<InstallationGuard>{
    let roots=super::windows_snapshot::distinct_private_roots(&[key,receipt,ledger,package]).ok()?;
    let image=PinnedFixedImage::open(package,release_sha256).ok()?;
    Some(InstallationGuard{_roots:roots,_image:image,ledger:ledger.to_owned(),
        device:key.to_owned(),receipt:receipt.to_owned()})
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum InstallStage{
    Fresh,DeviceOnly,ReceiptPresent,LedgerPresent,ReconciliationRequired,
}
impl InstallationGuard{
    /// Local diagnostic only. Empty roots are not proof against external
    /// deletion/rollback. The owner must independently confirm first
    /// installation before explicitly continuing. Never export key bytes.
    pub fn install_stage(&self,slot_tag:&[u8;32])->InstallStage{
        use InstallStage::*;
        let empty=|dir:&Path|std::fs::read_dir(dir).ok().map(|mut it|it.next().is_none());
        let (Some(k),Some(r),Some(l))=(empty(&self.device),empty(&self.receipt),empty(&self.ledger))
            else{return ReconciliationRequired;};
        if *slot_tag==[0;32]{return ReconciliationRequired;}
        if k{return if r&&l{Fresh}else{ReconciliationRequired};}
        let Ok(vault)=super::windows_key::DeviceKeyVault::reopen(&self.device,slot_tag)
            else{return ReconciliationRequired;};
        if !vault.public_key().is_ok_and(|p|p!=[0;32]){return ReconciliationRequired;}
        if r{return if l{DeviceOnly}else{ReconciliationRequired};}
        // A present receipt is NOT a verified sealed record. Staged or
        // interrupted exchange is fenced; normal authenticated recovery
        // must verify the sealed record and the original binding.
        use super::windows_snapshot::absent;
        if !matches!(absent(&self.receipt.join("enrollment.intent")),Ok(false))||
            !matches!(absent(&self.receipt.join("enrollment.sealed")),Ok(false))||
            !matches!(absent(&self.receipt.join("enrollment.next")),Ok(true)){
            return ReconciliationRequired;
        }
        if l{ReceiptPresent}else{LedgerPresent}
    }
    pub fn existing_unpaired_public(&self,slot_tag:&[u8;32])->Option<[u8;32]>{
        if self.install_stage(slot_tag)!=InstallStage::DeviceOnly{return None;}
        let vault=super::windows_key::DeviceKeyVault::reopen(&self.device,slot_tag).ok()?;
        let public=vault.public_key().ok()?;
        (public!=[0;32]).then_some(public)
    }
    /// Fresh installation only, using the existing DPAPI provider.
    /// The three private data roots must be empty. The provider persists
    /// its permanent intent before generating a seed. Never retry or
    /// delete any record on failure.
    pub fn initialize_fresh_device(&self,slot_tag:&[u8;32])->Option<[u8;32]>{
        if *slot_tag==[0;32]||[&self.device,&self.receipt,&self.ledger].iter()
            .any(|dir|!std::fs::read_dir(dir).is_ok_and(|mut it|it.next().is_none())){
            return None;
        }
        let vault=super::windows_key::DeviceKeyVault::initialize(&self.device,slot_tag).ok()?;
        let public=vault.public_key().ok()?;
        (public!=[0;32]).then_some(public)
    }
    /// Explicit first-install operation only. The owner application must
    /// independently authorize the allocation and freshly paired node.
    /// Never invoke on reopen failure. The original create-new lock and
    /// snapshot codec refuse existing or interrupted installations.
    /// Allocation is a local ceiling, NOT a capacity report or work grant.
    pub fn initialize_fresh_ledger(&self,node:&str,cpu_us:u64,starts:u64,
        expires:u64,max_leases:usize)->bool{
        if node.is_empty()||node.len()>256||cpu_us==0||cpu_us>JSON_SAFE_MAX||
            starts==0||expires<=starts||expires>JSON_SAFE_MAX||max_leases==0{
            return false;
        }
        // A first-install ledger root must be completely empty. Keep the
        // existing native permanent marker as the authoritative exclusion.
        // No deletion, repair, fallback or retry after any error.
        if !std::fs::read_dir(&self.ledger).is_ok_and(|mut entries|entries.next().is_none()){
            return false;
        }
        let allocation=crate::admission::ProfiledBudget{
            profile:crate::admission::CPU_TIME_US_V1,
            budget:crate::Budget{compute_units:cpu_us,ai_tokens:0}};
        match WindowsCpuDevice::create(&self.ledger,node.to_owned(),allocation,starts,expires,max_leases){
            Ok(device)=>matches!(device.inspect_existing(node,starts),
                WorkerInspection::InspectedDisabled{remaining_cpu_us,expires_at_ms}
                if remaining_cpu_us==cpu_us&&expires_at_ms==expires),
            Err(_)=>false,
        }
    }
}
/// Counts from the same authenticated node's original locked snapshot.
/// No retry keys, token, result bytes, work grant, or recovery mutation.
#[derive(Debug,PartialEq,Eq)]
pub struct RecoveryInspection{
    pub pending_claim:bool,
    pub active_attempts:usize,
    pub candidates:usize,
}
impl InstallationGuard{
    /// Run one read-only historical lookup against the original hold under
    /// the exclusive device lock. No mutation, retry, charge or refund.
    /// The callback is the trusted native Connect adapter.
    pub fn with_original_claim<R>(&self,node:&str,agent:&str,
        read:impl FnOnce(&super::ClaimHold)->R)->Option<R>{
        if node.is_empty()||agent.is_empty(){return None;}
        let files=super::windows_snapshot::SnapshotFiles::acquire_private_installer_directory(&self.ledger,false).ok()?;
        let (window,usage)=files.inspect_recovery(true).ok()?;
        if window.node_id()!=node||window.leases.values().any(|c|
            c.active.is_some()||c.scope.agent!=agent||c.scope.node!=node){
            return None;
        }
        // Historical completed candidates remain in the ledger. Only
        // an unverified return, not an exact positive durable receipt,
        // prevents recovery of the next original claim.
        for candidate in super::snapshot::cpu_recovery_candidates(&window,&usage).ok()?{
            if !files.has_verified_return(&candidate).ok()?{return None;}
        }
        let hold=window.pending_claim()?;
        if hold.agent!=agent||hold.required.ai_tokens!=0||hold.required.compute_units==0{return None;}
        Some(read(hold))
    }
    /// Existing exact candidate and its original private send intent only.
    /// None inside Some means no original intent; no synthetic submission.
    pub fn with_original_return<R>(&self,node:&str,agent:&str,lease:&str,
        read:impl FnOnce(&crate::Candidate,&[u8],&[u8])->R)->Option<Option<R>>{
        let files=super::windows_snapshot::SnapshotFiles::acquire_private_installer_directory(&self.ledger,false).ok()?;
        let (window,usage)=files.inspect_recovery(true).ok()?;
        if window.node_id()!=node||window.pending_claim().is_some()||window.leases.values().any(|c|
            c.active.is_some()||c.scope.agent!=agent||c.scope.node!=node){return None;}
        let candidates=super::snapshot::cpu_recovery_candidates(&window,&usage).ok()?;
        let c=candidates.iter().find(|c|c.attempt.scope.lease==lease)?;
        files.with_return_spool(c,|raw,intent|read(c,raw,intent)).ok()
    }
    /// Trusted native adapter only: called after a positive authenticated
    /// historical receipt, never from the command arguments or mission.
    /// Re-lock the original ledger, prove candidate and both bytes unchanged,
    /// then publish the canonical receipt without changing any budget.
    pub fn record_verified_return(&self,node:&str,agent:&str,expected:&crate::Candidate,
        raw_sha:[u8;32],intent_sha:[u8;32])->bool{
        let result=(||{
            let files=super::windows_snapshot::SnapshotFiles::acquire_private_installer_directory(&self.ledger,false).ok()?;
            let (window,usage)=files.inspect_recovery(true).ok()?;
            if window.node_id()!=node||window.pending_claim().is_some()||
                window.leases.values().any(|c|c.active.is_some()||c.scope.agent!=agent||c.scope.node!=node){return None;}
            let candidates=super::snapshot::cpu_recovery_candidates(&window,&usage).ok()?;
            let c=candidates.iter().find(|c|*c==expected)?;
            files.with_return_spool(c,|raw,intent|{
                if super::ed25519_seed::sha256(raw)!=raw_sha||super::ed25519_seed::sha256(intent)!=intent_sha{
                    return None;
                }
                let name=super::return_journal::return_name(c).ok()?;
                let bytes=super::return_journal::encode_verified_receipt(c,raw_sha).ok()?;
                files.publish_return_record(&format!("{name}.receipt"),bytes.as_bytes()).ok()
            }).ok().flatten().flatten()
        })();
        result.is_some()
    }
    /// Explicit local allocation renewal only. Trusted owner host verifies
    /// fresh consent and sealed node/agent status before calling. Reopen the
    /// original locked ledger, never initialize or repair on failure.
    /// No capacity report, lease, launch permission or remote mutation.
    pub fn renew_original_allocation(&self,node:&str,agent:&str,cpu_us:u64,
        expires:u64,new_slots:usize,authority_deadline:u64,mut clock:impl FnMut()->u64)->bool{
        let Ok(mut device)=WindowsCpuDevice::open(&self.ledger)else{return false;};
        let now=clock();
        if now==0||now>=authority_deadline||expires<=now{return false;}
        device.renew_reconciled_allocation(node,agent,now,expires,cpu_us,new_slots,now).is_ok()
    }
    pub fn inspect_original_recovery(&self,node:&str,agent:&str)->Option<RecoveryInspection>{
        if node.is_empty()||agent.is_empty(){return None;}
        let files=super::windows_snapshot::SnapshotFiles::acquire_private_installer_directory(&self.ledger,false).ok()?;
        let (window,usage)=files.inspect_recovery(true).ok()?;
        if window.node_id()!=node||window.claim_hold.as_ref().is_some_and(|h|h.agent!=agent)||
            window.leases.values().any(|c|c.scope.agent!=agent||c.scope.node!=node){
            return None;
        }
        let candidates=super::snapshot::cpu_recovery_candidates(&window,&usage).ok()?;
        Some(RecoveryInspection{pending_claim:window.claim_hold.is_some(),
            active_attempts:window.leases.values().filter(|c|c.active.is_some()).count(),
            candidates:candidates.len()})
    }
}
#[derive(Debug,PartialEq,Eq)]
pub enum WorkerInspection{
    UnverifiedInstallation,RecoveryRequired,WrongNode,ClosedWindow,
    CandidatePending,NoCapacity,ImageUnverified,
    // NOT a capability. Actual signed provenance, measured CPU envelope,
    // independent gates, Hub compatibility and live local grants still apply.
    InspectedDisabled{remaining_cpu_us:u64,expires_at_ms:u64},
}
pub fn inspect_installed_worker(ledger:&Path,package:&Path,release_sha256:&[u8;32],
    expected_node:&str,now:u64)->WorkerInspection{
    use WorkerInspection::*;
    if expected_node.is_empty()||expected_node.len()>256||now==0||now>JSON_SAFE_MAX||
        ledger==package||ledger.starts_with(package)||package.starts_with(ledger){
        return UnverifiedInstallation;
    }
    let d=match WindowsCpuDevice::open(ledger){
        Ok(v)=>v,
        Err(StoreError::RecoveryRequired)=>return RecoveryRequired,
        Err(_)=>return UnverifiedInstallation
    };
    let status=d.inspect_existing(expected_node,now);
    if !matches!(status,InspectedDisabled{..}){return status;}
    // Retain both exclusive ledger lock and pinned image while inspecting.
    // Neither guard nor an executable path leaves this function.
    let _image=match PinnedFixedImage::open(package,*release_sha256){
        Ok(v)=>v,Err(_)=>return ImageUnverified,
    };
    status
}

//! Read-only Windows installed worker / original ledger inspection.
//! No capacity advertising or permission to execute; never opens a new
//! ledger, resets pending state, or clears an unresolved attempt.
use super::{windows_cpu_device::WindowsCpuDevice,windows_fixed_image::PinnedFixedImage,
    snapshot::StoreError};
use crate::admission::JSON_SAFE_MAX;
use std::{path::Path,fs::File};

/// Holds validated owner-private roots and the expected Worker image.
/// This is inspection, not signed package provenance or launch authority.
pub struct InstallationGuard{
    _roots:Vec<Vec<File>>,
    _image:PinnedFixedImage,
    ledger:std::path::PathBuf,
}
pub fn inspect_installation_roots(key:&Path,receipt:&Path,ledger:&Path,package:&Path,
    release_sha256:[u8;32])->Option<InstallationGuard>{
    let roots=super::windows_snapshot::distinct_private_roots(&[key,receipt,ledger,package]).ok()?;
    let image=PinnedFixedImage::open(package,release_sha256).ok()?;
    Some(InstallationGuard{_roots:roots,_image:image,ledger:ledger.to_owned()})
}
impl InstallationGuard{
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

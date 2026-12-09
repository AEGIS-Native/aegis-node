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
}
pub fn inspect_installation_roots(key:&Path,receipt:&Path,ledger:&Path,package:&Path,
    release_sha256:[u8;32])->Option<InstallationGuard>{
    let roots=super::windows_snapshot::distinct_private_roots(&[key,receipt,ledger,package]).ok()?;
    let image=PinnedFixedImage::open(package,release_sha256).ok()?;
    Some(InstallationGuard{_roots:roots,_image:image})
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

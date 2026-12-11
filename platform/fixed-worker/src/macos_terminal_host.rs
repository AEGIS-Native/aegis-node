//! Protected native Terminal execution host. Holds the original exclusive
//! CPU ledger and a genuine process-local FixedWorkerProbe across explicit
//! owner turns. No implicit ledger/probe creation, grants, scheduler or
//! retry; Swift/installer must supply existing live authority sources.
use aegis_node_connect_adapter::{BridgeError,LocalAuthority,device_authority::{DeviceIdentity,DeviceConsentSource},
    platform_consent::PlatformSafetySource,macos_observation::MacObservation,
    macos_session::{VerifiedMacSession,ProtectedDirectoryIdentity,open_protected_ledger}};
use aegis_node_core::device::store::CpuTimeDevice;
use std::path::{Path,PathBuf};
#[cfg(test)]
use std::fs;
use crate::{FixedWorkerProbe,macos_turn::{self,TurnOutcome}};

fn protected_directory(path:&Path)->Option<ProtectedDirectoryIdentity>{
    aegis_node_connect_adapter::macos_session::protected_directory(path,unsafe{libc::geteuid()})
}
fn open_existing(path:&Path,node:&str)->Result<(CpuTimeDevice,ProtectedDirectoryIdentity),BridgeError>{
    open_protected_ledger(path,node,unsafe{libc::geteuid()})
}

/// Trusted installer entry, not a command line grant issuer. The probe can
/// only come from the existing actual qualification provider. No fake
/// evidence struct can be substituted. The original device lock is retained
/// until this host is dropped, including while submitting an exact result.
pub struct MacTerminalHost{
    store:PathBuf,store_identity:ProtectedDirectoryIdentity,identity:DeviceIdentity,
    device:CpuTimeDevice,probe:FixedWorkerProbe,
    native_dir:PathBuf,memory_bytes:u64,daily_cpu_us:u64,
}
impl MacTerminalHost{
    pub fn attach(verified:&VerifiedMacSession,store:&Path,native_dir:&Path,
        memory_bytes:u64,daily_cpu_us:u64,probe:FixedWorkerProbe)->Result<Self,BridgeError>{
        let binding=verified.binding();
        if binding.identity.agent.is_none()||memory_bytes==0||memory_bytes!=probe.memory_bytes(){
            return Err(BridgeError::Envelope);
        }
        let (device,store_identity)=open_existing(store,&binding.identity.node)?;
        if !device.matches_allocated_day(device.starts_at_ms(),device.expires_at_ms(),daily_cpu_us){
            return Err(BridgeError::Envelope);
        }
        Ok(Self{store:store.into(),store_identity,identity:binding.identity.clone(),device,probe,
            native_dir:native_dir.into(),memory_bytes,daily_cpu_us})
    }
    /// Invoke once with a freshly verified session for the same owner/node/
    /// agent/key and current independent installer policy sources. Never
    /// select a replacement mission or claim key on a recovery outcome.
    pub fn run_once<A,S,P>(&mut self,verified:&VerifiedMacSession,pinned_issue:&str,original_key:&str,
        local:A,consent:S,safety:P,consent_age_ms:u64,status_age_ms:u64,
        observe:impl FnMut()->Option<MacObservation>,clock:impl FnMut()->u64)
        ->Result<TurnOutcome,BridgeError>
    where A:LocalAuthority+Clone,S:DeviceConsentSource+Clone,P:PlatformSafetySource+Clone{
        if verified.binding().identity!=self.identity||
            protected_directory(&self.store)!=Some(self.store_identity){
            self.probe.invalidate();return Err(BridgeError::Envelope);
        }
        let result=macos_turn::run_one(verified,&mut self.device,pinned_issue,original_key,
            local,consent,safety,consent_age_ms,status_age_ms,&mut self.probe,&self.native_dir,
            self.memory_bytes,self.daily_cpu_us,observe,clock);
        // Never reinterpret an uncertain turn as reusable qualification.
        if !matches!(&result,Ok(TurnOutcome::SubmittedForReview|TurnOutcome::HistoricalReturnConfirmed)){
            self.probe.invalidate();
        }
        result
    }
    pub fn pause(&mut self){self.probe.invalidate();}
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn mac_terminal_host_never_creates_missing_or_replaced_ledger(){
        use std::os::unix::fs::{DirBuilderExt,symlink};
        use std::sync::atomic::{AtomicU64,Ordering};
        static NEXT:AtomicU64=AtomicU64::new(0);
        let home=PathBuf::from(std::env::var_os("HOME").unwrap()).canonicalize().unwrap();
        let dir=home.join(format!(".aegis-terminal-host-test-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
        let _cleanup=Cleanup(dir.clone());
        let missing=dir.join("missing");
        assert!(open_existing(&missing,"node").is_err());assert!(!missing.exists());
        let ledger=dir.join("ledger");fs::DirBuilder::new().mode(0o700).create(&ledger).unwrap();
        assert!(open_existing(&ledger,"node").is_err());assert!(!ledger.join("device.lock").exists());
        let alias=dir.join("alias");symlink(&ledger,&alias).unwrap();
        assert!(protected_directory(&alias).is_none());
        let before=protected_directory(&ledger).unwrap();
        fs::rename(&ledger,dir.join("previous")).unwrap();
        fs::DirBuilder::new().mode(0o700).create(&ledger).unwrap();
        assert_ne!(protected_directory(&ledger),Some(before));
    }
}

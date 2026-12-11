//! Protected native Terminal execution host. Holds the original exclusive
//! CPU ledger and a genuine process-local FixedWorkerProbe across explicit
//! owner turns. No implicit ledger/probe creation, grants, scheduler or
//! retry; Swift/installer must supply existing live authority sources.
use aegis_node_connect_adapter::{BridgeError,LocalAuthority,device_authority::{DeviceIdentity,DeviceConsentSource},
    platform_consent::PlatformSafetySource,macos_observation::MacObservation,
    macos_session::{VerifiedMacSession,ProtectedDirectoryIdentity,open_protected_ledger}};
use aegis_node_core::device::store::CpuTimeDevice;
use std::{path::{Path,PathBuf},fs,io::Write,os::unix::fs::OpenOptionsExt,
    ffi::c_void,panic::{catch_unwind,AssertUnwindSafe}};
use aegis_node_connect_adapter::{android_turn_wire::{Host,Call},
    macos_execution_wire::{InstallRequest,Selection,MacPolicy},device_authority::verified_status_deadline};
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

/// Preserve one separately approved diagnostic reservation before spawning
/// either qualification child. The exclusive original ledger lock covers
/// this write. A crash, uncertain result or existing marker denies retry.
/// The marker deliberately remains on success too: a new process needs
/// an explicit independently reconciled diagnostic reservation, not reset.
fn reserve_diagnostic(store:&Path,start:u64,end:u64,generation:u64,cpu:u64)->std::io::Result<()>{
    if start==0||end<=start||generation==0||cpu!=4_000_000{
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    }
    let path=store.join("mac-worker-qualification.intent");
    let mut file=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    writeln!(file,"v1 {start} {end} {generation} {cpu}")?;
    file.sync_all()?;fs::File::open(store)?.sync_all()
}
struct Execution{terminal:MacTerminalHost,request:InstallRequest}
fn qualify(s:&VerifiedMacSession,h:Host,r:InstallRequest)->Option<Execution>{
    use sha2::{Digest,Sha256};
    let binding=s.binding();
    let policy=MacPolicy::new(h,binding.identity.clone(),&r);
    let live=||policy.ready()&&verified_status_deadline(binding,s.status(),r.status_age_ms,policy.now()).is_some();
    if !live(){return None;}
    let (device,store_identity)=open_existing(&r.store_dir,&binding.identity.node).ok()?;
    let (start,end)=(device.starts_at_ms(),device.expires_at_ms());
    if !device.matches_allocated_day(start,end,r.daily_cpu_us)||device.pending_claim().is_some()||
        !device.unresolved().is_empty()||!s.pending_returns(&device,|b|Sha256::digest(b).into()).ok()?.is_empty()||
        policy.now()<start||policy.now()>=end||device.remaining_cpu_us()<2_000_000||
        device.new_lease_slots(policy.now()).ok()?==0{return None;}
    // Explicit separate approval, independently observed OS safety/idle,
    // then durable intent under the original lock. No diagnostic work if
    // an earlier result is uncertain or the reservation already exists.
    if !policy.diagnostic_approved(start,end,r.diagnostic_cpu_us)||
        policy.observation()?.idle_cpu_us()<2_000_000||!live()||
        protected_directory(&r.store_dir)!=Some(store_identity){return None;}
    reserve_diagnostic(&r.store_dir,start,end,r.owner_policy_generation,r.diagnostic_cpu_us).ok()?;
    let crate::ProbeOutcome::Verified(probe)=crate::probe_fixed_worker(&r.native_dir,r.memory_bytes,
        r.diagnostic_cpu_us,||policy.now(),||live()&&policy.now()<end&&
            protected_directory(&r.store_dir)==Some(store_identity))else{return None;};
    if !live()||policy.now()>=end{return None;}
    // Retain the original lock; never reopen/reset the store after proof.
    let terminal=MacTerminalHost{store:r.store_dir.clone(),store_identity,identity:binding.identity.clone(),
        device,probe,native_dir:r.native_dir.clone(),memory_bytes:r.memory_bytes,daily_cpu_us:r.daily_cpu_us};
    Some(Execution{terminal,request:r})
}
fn outcome_code(outcome:TurnOutcome)->i32{
    match outcome{
        TurnOutcome::SubmittedForReview=>0,TurnOutcome::HistoricalReturnConfirmed=>1,
        TurnOutcome::RecoveryRequired=>2,TurnOutcome::OriginalClaimUnknown=>3,
        TurnOutcome::OriginalLeaseExpired=>4,TurnOutcome::HistoricalReturnUnknown=>5,
        TurnOutcome::Interrupted=>6,TurnOutcome::WorkerUncertain=>7,TurnOutcome::SubmissionUnknown=>8,
    }
}
/// Explicit qualification only, never auto-called from status or run.
/// Safety: a valid exclusive VerifiedMacSession pointer and trusted live
/// installer callbacks. Returned handle is owned and serialized; no
/// callback or session pointer retained in it. Null is fail closed.
#[no_mangle]
pub unsafe extern "C" fn aegis_node_macos_terminal_qualify_v1(session:*mut c_void,context:*mut c_void,
    call:Option<Call>,request:*const u8,n:usize)->*mut c_void{
    if session.is_null()||context.is_null()||request.is_null()||!(1..=4096).contains(&n){return std::ptr::null_mut();}
    let Some(call)=call else{return std::ptr::null_mut();};
    let raw=unsafe{std::slice::from_raw_parts(request,n)};
    let Some(r)=InstallRequest::decode(raw)else{return std::ptr::null_mut();};
    let s=unsafe{&*session.cast::<VerifiedMacSession>()};
    match catch_unwind(AssertUnwindSafe(||qualify(s,Host{context,call},r))){
        Ok(Some(e))=>Box::into_raw(Box::new(e)).cast(),_=>std::ptr::null_mut()
    }
}
/// Actual single turn through the existing durable CPU supervisor.
/// Safety: live exclusive handles, no concurrent close/use; synchronous
/// trusted installer callbacks only. Local stop is independent of this call.
#[no_mangle]
pub unsafe extern "C" fn aegis_node_macos_terminal_run_v1(execution:*mut c_void,session:*mut c_void,
    context:*mut c_void,call:Option<Call>,request:*const u8,n:usize)->i32{
    if execution.is_null()||session.is_null()||context.is_null()||request.is_null()||
        !(1..=4096).contains(&n){return -1;}
    let Some(call)=call else{return -1;};
    let raw=unsafe{std::slice::from_raw_parts(request,n)};
    let Some(selection)=Selection::decode(raw)else{return -1;};
    let e=unsafe{&mut *execution.cast::<Execution>()};
    let s=unsafe{&*session.cast::<VerifiedMacSession>()};
    let result=catch_unwind(AssertUnwindSafe(||{
        let policy=MacPolicy::new(Host{context,call},s.binding().identity.clone(),&e.request);
        if !policy.ready(){return Err(BridgeError::Envelope);}
        e.terminal.run_once(s,&selection.issue,&selection.key,policy.clone(),policy.clone(),policy.clone(),
            e.request.consent_age_ms,e.request.status_age_ms,||policy.observation(),||policy.now())
    }));
    match result{
        Ok(Ok(outcome))=>outcome_code(outcome),
        _=>{e.terminal.pause();-1}
    }
}
/// Safety: serialized exclusive owned handle; live handles only.
#[no_mangle]
pub unsafe extern "C" fn aegis_node_macos_terminal_pause_v1(execution:*mut c_void){
    if !execution.is_null(){unsafe{&mut *execution.cast::<Execution>()}.terminal.pause();}
}
#[no_mangle]
pub unsafe extern "C" fn aegis_node_macos_terminal_close_v1(execution:*mut c_void){
    if !execution.is_null(){drop(unsafe{Box::from_raw(execution.cast::<Execution>())});}
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn mac_terminal_qualification_intent_is_single_use_and_null_abi_denies(){
        use std::os::unix::fs::{DirBuilderExt,MetadataExt};
        let dir=std::env::temp_dir().join(format!("aegis-mac-qualification-{}",std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
        let _cleanup=Cleanup(dir.clone());
        assert!(reserve_diagnostic(&dir,100,200,1,2_000_000).is_err());
        let path=dir.join("mac-worker-qualification.intent");
        assert!(!path.exists());
        reserve_diagnostic(&dir,100,200,1,4_000_000).unwrap();
        let bytes=fs::read(&path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode()&0o077,0);
        assert!(reserve_diagnostic(&dir,200,300,2,4_000_000).is_err());
        assert_eq!(fs::read(path).unwrap(),bytes);
        unsafe{
            assert!(aegis_node_macos_terminal_qualify_v1(std::ptr::null_mut(),std::ptr::null_mut(),
                None,std::ptr::null(),0).is_null());
            assert_eq!(aegis_node_macos_terminal_run_v1(std::ptr::null_mut(),std::ptr::null_mut(),
                std::ptr::null_mut(),None,std::ptr::null(),0),-1);
        }
    }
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

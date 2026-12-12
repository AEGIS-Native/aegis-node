//! Protected native Terminal execution host. Holds the original exclusive
//! CPU ledger and a genuine process-local FixedWorkerProbe across explicit
//! owner turns. No implicit ledger/probe creation, grants, scheduler or
//! retry; Swift/installer must supply existing live authority sources.
use aegis_node_connect_adapter::{BridgeError,LocalAuthority,device_authority::{DeviceIdentity,DeviceConsentSource},
    platform_consent::PlatformSafetySource,macos_observation::MacObservation,
    macos_session::{VerifiedMacSession,ProtectedDirectoryIdentity,open_protected_ledger}};
use aegis_node_core::device::store::CpuTimeDevice;
use std::{path::{Path,PathBuf},fs,io::{Read,Write},os::unix::fs::{OpenOptionsExt,MetadataExt},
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
    pub fn run_once<S,P>(&mut self,verified:&VerifiedMacSession,pinned_issue:&str,original_key:&str,
        local:MacPolicy,consent:S,safety:P,consent_age_ms:u64,status_age_ms:u64,
        observe:impl FnMut()->Option<MacObservation>,clock:impl FnMut()->u64)
        ->Result<TurnOutcome,BridgeError>
    where S:DeviceConsentSource+Clone,P:PlatformSafetySource+Clone{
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

// Each diagnostic has a separately approved sequence and an immutable
// intent. Only the genuine successful completion+stop/reap provider may
// publish a positive receipt. Never recover a process-local proof from it.
fn qualification_path(store:&Path,sequence:u64,suffix:&str)->PathBuf{
    if sequence==1{store.join(format!("mac-worker-qualification.{suffix}"))}
    else{store.join(format!("mac-worker-qualification-{sequence}.{suffix}"))}
}
fn qualification_intent(start:u64,end:u64,generation:u64,cpu:u64,sequence:u64)->String{
    format!("v2 {start} {end} {generation} {cpu} {sequence}\n")
}
fn qualification_denied()->std::io::Error{std::io::Error::from(std::io::ErrorKind::InvalidData)}
fn read_qualification(path:&Path)->std::io::Result<Vec<u8>>{
    let m=fs::symlink_metadata(path)?;
    if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o077!=0||m.nlink()!=1||m.len()>256{
        return Err(qualification_denied());
    }
    let file=fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path)?;
    let actual=file.metadata()?;
    if (actual.dev(),actual.ino(),actual.len(),actual.uid(),actual.mode(),actual.nlink())!=
        (m.dev(),m.ino(),m.len(),m.uid(),m.mode(),m.nlink()){return Err(qualification_denied());}
    let mut bytes=Vec::new();file.take(257).read_to_end(&mut bytes)?;
    if bytes.len()!=m.len() as usize{return Err(qualification_denied());}Ok(bytes)
}
fn publish_qualification(store:&Path,path:&Path,bytes:&[u8])->std::io::Result<()>{
    let mut file=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    file.write_all(bytes)?;file.sync_all()?;fs::File::open(store)?.sync_all()
}
fn qualification_receipt(intent:&str,verified_at:u64,measured:u64)->String{
    format!("{intent}verified {verified_at} {measured}\n")
}
fn positive_qualification(store:&Path,start:u64,end:u64,generation:u64,cpu:u64,sequence:u64,now:u64)->std::io::Result<()>{
    let expected=qualification_intent(start,end,generation,cpu,sequence);
    if read_qualification(&qualification_path(store,sequence,"intent"))?!=expected.as_bytes(){
        return Err(qualification_denied());
    }
    let raw=read_qualification(&qualification_path(store,sequence,"receipt"))?;
    let text=std::str::from_utf8(&raw).map_err(|_|qualification_denied())?;
    let tail=text.strip_prefix(&expected).and_then(|s|s.strip_prefix("verified ")).ok_or_else(qualification_denied)?;
    let mut fields=tail.split_whitespace();
    let at:u64=fields.next().and_then(|v|v.parse().ok()).ok_or_else(qualification_denied)?;
    let used:u64=fields.next().and_then(|v|v.parse().ok()).ok_or_else(qualification_denied)?;
    if fields.next().is_some()||at<start||at>=end||at>now||used==0||used>2_000_000||
        text!=qualification_receipt(&expected,at,used){return Err(qualification_denied());}
    Ok(())
}
/// The original ledger lock covers these checks and the append. No skipped
/// or unknown diagnostic may be bypassed by choosing a higher sequence.
/// An old v1 intent without positive proof also remains blocked.
fn reserve_diagnostic(store:&Path,start:u64,end:u64,generation:u64,cpu:u64,sequence:u64,now:u64)->std::io::Result<()>{
    if start==0||end<=start||now<start||now>=end||generation==0||cpu!=4_000_000||!(1..=16).contains(&sequence){
        return Err(qualification_denied());
    }
    for prior in 1..sequence{positive_qualification(store,start,end,generation,cpu,prior,now)?;}
    // An orphan receipt is a conflict, not permission to overwrite it.
    match fs::symlink_metadata(qualification_path(store,sequence,"receipt")){
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
        _=>return Err(qualification_denied()),
    }
    publish_qualification(store,&qualification_path(store,sequence,"intent"),
        qualification_intent(start,end,generation,cpu,sequence).as_bytes())
}
fn confirm_diagnostic(store:&Path,start:u64,end:u64,generation:u64,cpu:u64,sequence:u64,
    verified_at:u64,measured:u64)->std::io::Result<()>{
    let intent=qualification_intent(start,end,generation,cpu,sequence);
    if verified_at<start||verified_at>=end||measured==0||measured>2_000_000||
        read_qualification(&qualification_path(store,sequence,"intent"))?!=intent.as_bytes(){
        return Err(qualification_denied());
    }
    publish_qualification(store,&qualification_path(store,sequence,"receipt"),
        qualification_receipt(&intent,verified_at,measured).as_bytes())
}
// The observation can expire during the independent authority and store
// rechecks. Fence the durable intent with the actual reservation clock.
fn reserve_observed_diagnostic(r:&InstallRequest,start:u64,end:u64,
    observation:MacObservation,now:u64)->Result<(),&'static str>{
    if !observation.is_current(now){return Err("OBSERVATION_EXPIRED_BEFORE_RESERVATION");}
    if observation.idle_cpu_us()<2_000_000{return Err("OBSERVATION_INSUFFICIENT");}
    reserve_diagnostic(&r.store_dir,start,end,r.owner_policy_generation,r.diagnostic_cpu_us,
        r.diagnostic_sequence,now).map_err(|_|"RESERVATION")
}
struct Execution{terminal:MacTerminalHost,request:InstallRequest}
// Closed debug-only reasons: never emit raw policy, paths, quantities or errors.
// The feature is opt-in for the already isolated beta static archive.
fn qualify_denied<T>(reason:&'static str)->Option<T>{
    #[cfg(all(feature="mac-beta-diagnostics",debug_assertions))]
    println!("BETA_DIAG_QUALIFY_{reason}");
    #[cfg(not(all(feature="mac-beta-diagnostics",debug_assertions)))]
    let _=reason;
    None
}
fn qualify(s:&VerifiedMacSession,h:Host,r:InstallRequest)->Option<Execution>{
    use sha2::{Digest,Sha256};
    let binding=s.binding();
    let policy=MacPolicy::new(h,binding.identity.clone(),&r);
    let live=||policy.ready()&&verified_status_deadline(binding,s.status(),r.status_age_ms,policy.now()).is_some();
    if !live(){return qualify_denied("INITIAL_AUTHORITY_OR_STATUS");}
    let (device,store_identity)=open_existing(&r.store_dir,&binding.identity.node).ok()
        .or_else(||qualify_denied("LEDGER_OPEN"))?;
    let (start,end)=(device.starts_at_ms(),device.expires_at_ms());
    if !device.matches_allocated_day(start,end,r.daily_cpu_us){return qualify_denied("LEDGER_ALLOCATION");}
    if device.pending_claim().is_some()||!device.unresolved().is_empty(){return qualify_denied("LEDGER_PENDING");}
    if !s.pending_returns(&device,|b|Sha256::digest(b).into()).ok()
        .or_else(||qualify_denied("RETURN_READ"))?.is_empty(){return qualify_denied("RETURN_PENDING");}
    if policy.now()<start||policy.now()>=end{return qualify_denied("ALLOCATION_WINDOW");}
    if device.remaining_cpu_us()<2_000_000{return qualify_denied("ALLOCATION_CPU");}
    if device.new_lease_slots(policy.now()).ok().or_else(||qualify_denied("LEASE_SLOT_READ"))?==0{
        return qualify_denied("LEASE_SLOTS");}
    if !policy.clone().with_window(start,end).or_else(||qualify_denied("SCOPE_WINDOW"))?.scope_ready(){
        return qualify_denied("SCOPE");}
    // Preserve original ordering and all checks before any durable intent.
    if !policy.diagnostic_approved(start,end,r.diagnostic_cpu_us){return qualify_denied("DIAGNOSTIC_APPROVAL");}
    let observation=match policy.observation_checked(){
        Ok(o)=>o,
        Err(aegis_node_connect_adapter::macos_execution_wire::ObservationDenied::Wire)=>return qualify_denied("OBSERVATION_WIRE"),
        Err(aegis_node_connect_adapter::macos_execution_wire::ObservationDenied::Safety)=>return qualify_denied("OBSERVATION_SAFETY"),
        Err(aegis_node_connect_adapter::macos_execution_wire::ObservationDenied::Projection)=>return qualify_denied("OBSERVATION_PROJECTION"),
    };
    if observation.idle_cpu_us()<2_000_000{return qualify_denied("OBSERVATION_INSUFFICIENT");}
    if !live(){return qualify_denied("AUTHORITY_AFTER_OBSERVATION");}
    if protected_directory(&r.store_dir)!=Some(store_identity){return qualify_denied("STORE_CHANGED");}
    if let Err(reason)=reserve_observed_diagnostic(&r,start,end,observation,policy.now()){
        return qualify_denied(reason);
    }
    let probe=match crate::probe_fixed_worker(&r.native_dir,r.memory_bytes,
        r.diagnostic_cpu_us,||policy.now(),||live()&&policy.now()<end&&
            policy.diagnostic_approved(start,end,r.diagnostic_cpu_us)&&
            protected_directory(&r.store_dir)==Some(store_identity)){
        crate::ProbeOutcome::Verified(p)=>p,
        crate::ProbeOutcome::Unavailable=>return qualify_denied("WORKER_UNAVAILABLE"),
        crate::ProbeOutcome::Uncertain=>return qualify_denied("WORKER_UNCERTAIN"),
    };
    if protected_directory(&r.store_dir)!=Some(store_identity){return qualify_denied("STORE_AFTER_PROBE");}
    confirm_diagnostic(&r.store_dir,start,end,r.owner_policy_generation,r.diagnostic_cpu_us,
        r.diagnostic_sequence,probe.diagnostic_verified_at_ms(),probe.measured_cpu_us()).ok()
        .or_else(||qualify_denied("RECEIPT"))?;
    if !live()||policy.now()>=end{return qualify_denied("FINAL_AUTHORITY_OR_WINDOW");}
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
        assert!(reserve_diagnostic(&dir,100,200,1,2_000_000,1,110).is_err());
        let path=dir.join("mac-worker-qualification.intent");
        assert!(!path.exists());
        assert!(reserve_diagnostic(&dir,100,200,1,4_000_000,2,110).is_err());
        use aegis_node_connect_adapter::{node_enrollment::Platform,platform_consent::PlatformSafety};
        let request=InstallRequest{store_dir:dir.clone(),native_dir:dir.clone(),memory_bytes:4096,
            daily_cpu_us:10_000_000,diagnostic_cpu_us:4_000_000,diagnostic_sequence:1,
            owner_policy_generation:1,consent_age_ms:1000,status_age_ms:1000,min_free_bytes:4096};
        let safety=PlatformSafety{platform:Platform::Macos,observed_at_ms:100,valid_until_ms:150,
            execution_allowed:Some(true),owner_priority_clear:Some(true),power_thermal_safe:Some(true),local_stop_clear:Some(true)};
        let sample=MacObservation::checked(2_500_000,100,150,8192,4096,safety,110).unwrap();
        for now in [0,99,150,151]{
            assert_eq!(reserve_observed_diagnostic(&request,100,200,sample,now),
                Err("OBSERVATION_EXPIRED_BEFORE_RESERVATION"));
            assert!(!path.exists());
        }
        let insufficient=MacObservation::checked(1_999_999,100,150,8192,4096,safety,110).unwrap();
        assert_eq!(reserve_observed_diagnostic(&request,100,200,insufficient,110),Err("OBSERVATION_INSUFFICIENT"));
        assert!(!path.exists());
        reserve_observed_diagnostic(&request,100,200,sample,110).unwrap();
        let bytes=fs::read(&path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode()&0o077,0);
        assert!(reserve_diagnostic(&dir,100,200,1,4_000_000,1,111).is_err());
        assert!(reserve_diagnostic(&dir,100,200,1,4_000_000,2,111).is_err());
        assert!(confirm_diagnostic(&dir,100,200,1,4_000_000,1,112,0).is_err());
        confirm_diagnostic(&dir,100,200,1,4_000_000,1,112,1000).unwrap();
        assert!(reserve_diagnostic(&dir,100,200,2,4_000_000,2,113).is_err());
        assert!(reserve_diagnostic(&dir,100,200,1,4_000_000,3,113).is_err());
        reserve_diagnostic(&dir,100,200,1,4_000_000,2,113).unwrap();
        assert!(reserve_diagnostic(&dir,100,200,1,4_000_000,3,114).is_err());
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

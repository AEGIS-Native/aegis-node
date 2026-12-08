//! Trusted fixed workload only. Same sha256-zero-16m-v1 as Linux resident.
//! No external executable, mission-specified algorithm, shell, network,
//! credentials, or child process. Never use this for arbitrary WASM/code.
#![cfg(any(target_os="linux",target_os="android"))]
use aegis_node_core::{Attempt,admission::{AdmissionGrant,ProfiledResources,JSON_SAFE_MAX},
    device::store::CpuTimeDevice,hub_binding::HubBinding,
    supervisor::RunError,cpu_supervisor::{self,CpuWorkerResult,CpuProgress}};
use sha2::{Digest,Sha256};
use std::{path::Path,os::unix::fs::MetadataExt,process::{Command,Stdio},time::{Duration,Instant}};
pub mod host_idle;
pub const WORKLOAD:&str="sha256-zero-16m-v1";
const EXPECTED:&str="080acf35a507ac9849cfcba47dc2ad83e01b75663a516279c8b9d243b719643e";
const WORKER:&str="libaegis_node_cpu_worker.so";
pub fn artifact()->String{format!("{WORKLOAD} SHA256={EXPECTED}")}
fn hex(b:&[u8])->String{b.iter().map(|v|format!("{v:02x}")).collect::<String>()}
fn guard_us(reserved:u64)->Option<u32>{
    if reserved>JSON_SAFE_MAX{return None;}
    // Same whole-second guard and >=1-second margin as Linux.
    u32::try_from(reserved.checked_sub(1_000_000)?/1_000_000).ok().filter(|v|*v>0)
}
fn clock_us(t:libc::timeval)->Option<u64>{
    let s=u64::try_from(t.tv_sec).ok()?;let u=u64::try_from(t.tv_usec).ok()?;
    if u>=1_000_000{return None;}s.checked_mul(1_000_000)?.checked_add(u)
}
pub fn compute(deadline:Instant)->bool{
    let mut h=Sha256::new();let block=[0u8;65536];
    for _ in 0..256{
        if Instant::now()>=deadline{return false;}
        h.update(std::hint::black_box(&block));
    }
    Instant::now()<deadline&&hex(&h.finalize())==EXPECTED
}
pub fn child(parent:u32,guard:u32,memory:u64,wall_ms:u64)->i32{
    if parent<2||guard==0||memory==0||wall_ms==0||wall_ms>60_000||
        unsafe{libc::geteuid()}==0{return 21;}
    // No workload before verifying parent lifetime and hard process limits.
    if unsafe{libc::prctl(libc::PR_SET_PDEATHSIG,libc::SIGKILL,0,0,0)}!=0||
        unsafe{libc::getppid()}!=parent as libc::pid_t||
        unsafe{libc::prctl(libc::PR_SET_NO_NEW_PRIVS,1,0,0,0)}!=0{return 22;}
    macro_rules! limit{($resource:expr,$value:expr)=>{{
        let Ok(v)=libc::rlim_t::try_from($value)else{return 23;};
        if v==libc::RLIM_INFINITY{return 23;}
        let wanted=libc::rlimit{rlim_cur:v,rlim_max:v};
        let mut actual=libc::rlimit{rlim_cur:0,rlim_max:0};
        if unsafe{libc::setrlimit($resource,&wanted)}!=0||
            unsafe{libc::getrlimit($resource,&mut actual)}!=0||
            actual.rlim_cur!=v||actual.rlim_max!=v{return 23;}
    }};}
    limit!(libc::RLIMIT_CORE,0u64);
    limit!(libc::RLIMIT_CPU,u64::from(guard));
    limit!(libc::RLIMIT_AS,memory);
    if compute(Instant::now()+Duration::from_millis(wall_ms)){0}else{24}
}
/// Only the package manager's trusted nativeLibraryDir; reject paths that
/// are symlinks or writable by the application uid. No copied executable
/// in app data, no PATH search, no mission input.
fn trusted_worker(dir:&Path)->Option<std::path::PathBuf>{
    if !dir.is_absolute(){return None;}
    let dm=std::fs::symlink_metadata(dir).ok()?;
    let p=dir.join(WORKER);let m=std::fs::symlink_metadata(&p).ok()?;
    let uid=unsafe{libc::geteuid()};
    if uid==0||!dm.is_dir()||dm.uid()==uid||dm.mode()&0o022!=0||
        !m.is_file()||m.uid()==uid||m.mode()&0o022!=0||m.mode()&0o111==0{return None;}
    Some(p)
}
/// Synchronous parent owns exact unreaped child, no other waiter. The fixed
/// executable sets/reads limits before work; wait4 measures the actual child.
/// If Android denies exec, limits, or wait semantics, do NOT claim capacity.
fn run_fixed(dir:&Path,a:&Attempt,now:u64,deadline:u64,memory:u64,
    mut safe:impl FnMut()->bool)->CpuWorkerResult{
    use CpuWorkerResult::*;
    let Some(guard)=guard_us(a.reservation.compute_units)else{return ProvenStopped;};
    let wall=deadline.saturating_sub(now).min(60_000);
    let Some(path)=trusted_worker(dir)else{return ProvenStopped;};
    if a.reservation.ai_tokens!=0||wall==0||memory==0||!safe(){return ProvenStopped;}
    let end=Instant::now()+Duration::from_millis(wall);
    let Ok(child)=Command::new(path)
        .args([std::process::id().to_string(),guard.to_string(),memory.to_string(),wall.to_string()])
        .env_clear().stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()
        else{return Uncertain;};
    let pid=child.id() as libc::pid_t;
    // Child handle is retained; only this function waits on its PID.
    let mut killed=false;let mut stop_by=None;
    loop{
        let mut status=0;
        let mut usage=std::mem::MaybeUninit::<libc::rusage>::zeroed();
        let rc=unsafe{libc::wait4(pid,&mut status,libc::WNOHANG,usage.as_mut_ptr())};
        if rc==pid{
            let usage=unsafe{usage.assume_init()};
            let used=clock_us(usage.ru_utime).and_then(|u|u.checked_add(clock_us(usage.ru_stime)?));
            let rss=u64::try_from(usage.ru_maxrss).ok().and_then(|v|v.checked_mul(1024));
            drop(child);
            if !killed&&Instant::now()<end&&safe()&&libc::WIFEXITED(status)&&libc::WEXITSTATUS(status)==0&&
                used.is_some_and(|u|u>0&&u<=a.reservation.compute_units)&&rss.is_some_and(|v|v>0&&v<=memory){
                return Completed{digest:Sha256::digest(artifact().as_bytes()).into(),used_cpu_us:used.unwrap()};
            }
            return ProvenStopped;
        }
        if rc<0{
            if std::io::Error::last_os_error().raw_os_error()!=Some(libc::EINTR){return Uncertain;}
        }else if rc==0&&!killed&&(Instant::now()>=end||!safe()){
            // Exact child is still unreaped; never signal a recovered bare PID.
            if unsafe{libc::kill(pid,libc::SIGKILL)}!=0{
                // It may have exited in the interim; only wait for reap.
                if std::io::Error::last_os_error().raw_os_error()!=Some(libc::ESRCH){return Uncertain;}
            }
            killed=true;stop_by=Some(Instant::now()+Duration::from_secs(2));
        }
        if stop_by.is_some_and(|t|Instant::now()>=t){return Uncertain;}
        std::thread::sleep(Duration::from_millis(10));
    }
}
/// Trusted owner composition only. Call from existing profiled claim flow
/// with exact enrolled local authority and separately verified capacity.
/// No direct JNI launch endpoint, no alternate allocation. Runtime must
/// establish actual Android containment/measurement before supplying inputs.
pub fn execute_fixed_held(
    device:&mut CpuTimeDevice,key:&str,a:Attempt,binding:&HubBinding,grant:&AdmissionGrant,
    observed:ProfiledResources<'_>,enforced:ProfiledResources<'_>,authority_deadline:u64,
    native_dir:&Path,memory_bytes:u64,clock:impl FnMut()->u64,safe:impl FnMut()->bool
)->Result<CpuProgress,RunError>{
    if guard_us(a.reservation.compute_units).is_none()||memory_bytes==0||
        trusted_worker(native_dir).is_none(){return Err(RunError::NotStarted);}
    cpu_supervisor::execute_held(device,key,a,binding,grant,observed,enforced,
        authority_deadline,30_000,clock,
        |attempt,now,deadline|run_fixed(native_dir,attempt,now,deadline,memory_bytes,safe))
}
/// Fixed provider for a personal-device wake with an already held claim.
/// The common adapter establishes current authenticated scope, typed local
/// consent and provider evidence BEFORE invoking the fixed worker.
/// No app entry, automatic claim, network transport or new authority.
pub fn execute_personal_fixed_held<T,A,S,P>(
    session:&aegis_node_connect_adapter::ConnectSession<T>,
    device:&mut CpuTimeDevice,key:&str,a:Attempt,
    binding:aegis_node_connect_adapter::node_enrollment::EnrollmentBinding,
    status:aegis_node_connect_adapter::node_enrollment::StatusEvidence,
    local:A,consent:S,safety:P,consent_age_ms:u64,status_age_ms:u64,
    evidence:Option<aegis_node_connect_adapter::personal_cpu::CpuWorkerEvidence>,
    native_dir:&Path,memory_bytes:u64,
)->Result<CpuProgress,aegis_node_connect_adapter::BridgeError>
where T:aegis_node_connect_adapter::session_transport::SessionTransport,
    A:aegis_node_connect_adapter::LocalAuthority,
    S:aegis_node_connect_adapter::device_authority::DeviceConsentSource,
    P:aegis_node_connect_adapter::platform_consent::PlatformSafetySource{
    if guard_us(a.reservation.compute_units).is_none()||memory_bytes==0||
        trusted_worker(native_dir).is_none(){return Err(RunError::NotStarted.into());}
    aegis_node_connect_adapter::personal_execution::execute_personal_held(
        session,device,key,a,binding,status,local,consent,safety,
        consent_age_ms,status_age_ms,evidence,
        |attempt,now,deadline,safe|run_fixed(native_dir,attempt,now,deadline,memory_bytes,safe))
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn same_fixed_digest_as_linux(){assert!(compute(Instant::now()+Duration::from_secs(10)));}
    #[test]fn guard_and_timeout(){
        assert_eq!(guard_us(1_999_999),None);assert_eq!(guard_us(2_000_000),Some(1));
        assert_eq!(guard_us(JSON_SAFE_MAX+1),None);assert!(!compute(Instant::now()));
    }
}

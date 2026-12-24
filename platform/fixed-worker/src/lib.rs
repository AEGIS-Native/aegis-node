//! Trusted fixed workload only. Same sha256-zero-16m-v1 as Linux resident.
//! No external executable, mission-specified algorithm, shell, network,
//! credentials, or child process. Never use this for arbitrary WASM/code.
#![cfg(any(target_os="linux",target_os="android",target_os="macos"))]
use aegis_node_core::{Attempt,admission::{AdmissionGrant,ProfiledResources,JSON_SAFE_MAX},
    device::store::CpuTimeDevice,hub_binding::HubBinding,
    supervisor::RunError,cpu_supervisor::{self,CpuWorkerResult,CpuProgress}};
use sha2::{Digest,Sha256};
use std::{path::Path,os::unix::fs::MetadataExt,process::{Command,Stdio},time::{Duration,Instant}};
#[cfg(any(target_os="linux",target_os="android"))]
pub mod host_idle;
#[cfg(target_os="macos")]
mod macos_worker;
#[cfg(any(target_os="macos",test))]
pub mod macos_recovery;
#[cfg(any(target_os="macos",test))]
pub mod macos_turn;
// Android FFI uses the Linux/Android worker implementation. Keep its
// host-side tests on Linux; never compile that path on macOS, even in tests.
#[cfg(any(target_os="android", all(test, target_os="linux")))]
pub mod android_turn_ffi;

#[used]
static _REEXPORT_ENROLL_FFI: (
    unsafe extern "C" fn(*mut std::ffi::c_void, Option<unsafe extern "C" fn(*mut std::ffi::c_void, u32, *const u8, usize, *mut u8, usize) -> i32>, *const u8, usize) -> i32,
    unsafe extern "C" fn(*mut std::ffi::c_void, Option<unsafe extern "C" fn(*mut std::ffi::c_void, u32, *const u8, usize, *mut u8, usize) -> i32>, *const u8, usize) -> i32,
    unsafe extern "C" fn(u32, *mut std::ffi::c_void, Option<unsafe extern "C" fn(*mut std::ffi::c_void, u32, *const u8, usize, *mut u8, usize) -> i32>, *const u8, usize, *mut u8, usize) -> i32,
) = (
    aegis_node_connect_adapter::android_enrollment_ffi::aegis_node_android_enroll_v1,
    aegis_node_connect_adapter::android_enrollment_ffi::aegis_node_android_recover_v1,
    aegis_node_connect_adapter::native_ffi::aegis_node_native_enrollment_proof_v1,
);
// Keep the exchange proof available to the existing Android JNI linker.
#[used]
static _REEXPORT_EXCHANGE_FFI: unsafe extern "C" fn(u32, *mut std::ffi::c_void, Option<unsafe extern "C" fn(*mut std::ffi::c_void, u32, *const u8, usize, *mut u8, usize) -> i32>, *const u8, usize, *mut u8, usize) -> i32 =
    aegis_node_connect_adapter::native_ffi::aegis_node_native_device_exchange_proof_v1;
#[cfg(target_os="android")]
#[used]
static _REEXPORT_UPDATE_FFI: unsafe extern "C" fn(*const u8, usize, *mut u8, usize) -> i32 =
    aegis_node_connect_adapter::android_update::aegis_node_android_update_v1;
pub const ANDROID_FIXED_QUALIFIED_CPU_US:u64=2_000_000;
#[cfg(any(target_os="android",all(target_os="linux",target_arch="x86_64")))]
pub mod slot_check;
#[cfg(any(target_os="android",all(target_os="linux",target_arch="x86_64")))]
pub mod compare;
mod workload;
pub use workload::{WORKLOAD,artifact,compute};
use workload::compute_checked;
#[cfg(all(target_os="linux",target_arch="x86_64"))]
use workload::hex;
#[cfg(not(target_os="macos"))]
const WORKER:&str="libaegis_node_cpu_worker.so";
#[cfg(target_os="macos")]
const WORKER:&str="aegis-node-cpu-worker";
const SLOT_MODE:&str="slot-v1";
const COMPARE_MODE:&str="compare-v1";
fn guard_us(reserved:u64)->Option<u32>{
    if reserved>JSON_SAFE_MAX{return None;}
    // Same whole-second guard and >=1-second margin as Linux.
    u32::try_from(reserved.checked_sub(1_000_000)?/1_000_000).ok().filter(|v|*v>0)
}
fn clock_us(t:libc::timeval)->Option<u64>{
    let s=u64::try_from(t.tv_sec).ok()?;let u=u64::try_from(t.tv_usec).ok()?;
    if u>=1_000_000{return None;}s.checked_mul(1_000_000)?.checked_add(u)
}
pub fn child(parent:u32,guard:u32,memory:u64,wall_ms:u64)->i32{
    child_inner(parent,guard,memory,wall_ms,false)
}
// Fixed, inherited control pipe only; no workload input or external command.
#[cfg(any(target_os="linux",target_os="android"))]
pub fn child_controlled(parent:u32,guard:u32,memory:u64,wall_ms:u64)->i32{
    child_inner(parent,guard,memory,wall_ms,true)
}
fn valid_duty(d:u8)->bool{matches!(d,25|50|100)}
fn duty_allows(d:u8,elapsed_ms:u128)->bool{valid_duty(d)&&elapsed_ms%100<u128::from(d)}
#[cfg(any(target_os="linux",target_os="android"))]
fn set_nonblocking(fd:libc::c_int)->bool{
    let flags=unsafe{libc::fcntl(fd,libc::F_GETFL)};
    flags>=0&&unsafe{libc::fcntl(fd,libc::F_SETFL,flags|libc::O_NONBLOCK)}==0
}
#[cfg(any(target_os="linux",target_os="android"))]
fn controlled_compute(parent:u32,deadline:Instant)->bool{
    if !set_nonblocking(libc::STDIN_FILENO){return false;}
    let started=Instant::now();let mut duty=0;
    compute_checked(deadline,||loop{
        if Instant::now()>=deadline||unsafe{libc::getppid()}!=parent as libc::pid_t{return false;}
        let mut bytes=[0u8;64];
        let n=unsafe{libc::read(libc::STDIN_FILENO,bytes.as_mut_ptr().cast(),bytes.len())};
        if n==0{return false;}
        if n>0{
            for &d in &bytes[..n as usize]{if !valid_duty(d){return false;}duty=d;}
        }else{
            let err=std::io::Error::last_os_error().raw_os_error();
            if err==Some(libc::EINTR){continue;}
            if err!=Some(libc::EAGAIN){return false;}
        }
        if duty_allows(duty,started.elapsed().as_millis()){return true;}
        std::thread::sleep(Duration::from_millis(5));
    })
}
// Android's allocator reserves virtual address space independently of RSS.
// Only this fixed, non-extensible workload uses the Android RSS supervisor.
fn uses_address_space_limit(android:bool)->bool{!android}
fn child_inner(parent:u32,guard:u32,memory:u64,wall_ms:u64,controlled:bool)->i32{
    let rc=child_limits(parent,guard,memory,wall_ms);
    if rc!=0{return rc;}
    #[cfg(target_os="android")]
    if !controlled{return 23;} // no unsupervised Android workload
    #[cfg(target_os="macos")]
    let done=compute_checked(Instant::now()+Duration::from_millis(wall_ms),||macos_worker::parent_live(parent));
    #[cfg(not(target_os="macos"))]
    let done=if controlled{controlled_compute(parent,Instant::now()+Duration::from_millis(wall_ms))}
        else{compute(Instant::now()+Duration::from_millis(wall_ms))};
    #[cfg(target_os="macos")]
    if controlled{return 24;}
    if done{0}else{24}
}
#[cfg(all(target_os="linux",target_arch="x86_64"))]
mod linux_confine;
#[cfg(all(target_os="linux",target_arch="x86_64"))]
mod inventory;
// The one group the program slot uses too (4B, dec 47770).
#[cfg(all(target_os="linux",target_arch="x86_64"))]
#[path="../../linux-slot/src/group.rs"]
#[allow(dead_code)] // GiveWay is the slot's own report
mod group;
#[cfg(all(target_os="linux",target_arch="x86_64"))]
#[path="../../linux-slot/src/owner.rs"]
mod owner_watch;
#[cfg(all(target_os="linux",target_arch="x86_64"))]
mod unit_guard;
#[cfg(all(target_os="linux",target_arch="x86_64"))]
pub use unit_guard::no_worker_lives;
#[cfg(all(target_os="linux",target_arch="x86_64"))]
pub mod linux_qualification;
#[cfg(all(target_os="linux",target_arch="x86_64"))]
pub mod linux_qualify;
#[cfg(all(target_os="linux",target_arch="x86_64"))]
pub use inventory::{inventory_child,owner_cli,INVENTORY,LinuxInventory,LinuxInventoryExit};
fn child_limits(parent:u32,guard:u32,memory:u64,wall_ms:u64)->i32{
    if parent<2||guard==0||memory==0||wall_ms==0||wall_ms>60_000||
        unsafe{libc::geteuid()}==0{return 21;}
    // No workload before verifying parent lifetime and hard process limits.
    #[cfg(any(target_os="linux",target_os="android"))]
    if unsafe{libc::prctl(libc::PR_SET_PDEATHSIG,libc::SIGKILL,0,0,0)}!=0||
        unsafe{libc::getppid()}!=parent as libc::pid_t||
        unsafe{libc::prctl(libc::PR_SET_NO_NEW_PRIVS,1,0,0,0)}!=0{return 22;}
    #[cfg(target_os="macos")]
    if !macos_worker::parent_live(parent){return 22;}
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
    if uses_address_space_limit(cfg!(target_os="android")){limit!(libc::RLIMIT_AS,memory);}
    0
}
/// The most memory this process itself held. Linux counts into a child's ru_maxrss the peak of the process that started
/// it, so an app of 200 MB would make every child of 10 MB look like 200.
#[cfg(any(target_os="linux",target_os="android"))]
fn parse_peak(status:&str)->Option<u64>{
    let kb=status.lines().find_map(|l|l.strip_prefix("VmHWM:"))?.trim().strip_suffix("kB")?.trim().parse::<u64>().ok()?;
    kb.checked_mul(1024).filter(|n|*n>0)
}
const PEAK_EXCEEDED:i32=25;
const PEAK_UNKNOWN:i32=26;
/// The last act of every child on Linux and Android: it judges its own peak, then ends.
#[cfg(any(target_os="linux",target_os="android"))]
pub fn ended(rc:i32,memory:u64)->i32{
    if rc!=0{return rc;}
    match std::fs::read_to_string("/proc/self/status").ok().as_deref().and_then(parse_peak){
        Some(n) if n<=memory=>0,Some(_)=>PEAK_EXCEEDED,None=>PEAK_UNKNOWN,
    }
}
/// Only the package manager's trusted nativeLibraryDir; reject paths that
/// are symlinks or writable by the application uid. No copied executable
/// in app data, no PATH search, no mission input.
fn trusted_worker(dir:&Path)->Option<std::path::PathBuf>{
    trusted_worker_diagnosed(dir).ok()
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
#[repr(u8)]
pub enum ProbeFailure { Unknown=1, Missing=2, UnsafePath=3, ExecDenied=4, ExecFormat=5, Limits=6, ChildExit=7, Timeout=8, Measurement=9, StopProof=10, ImageChanged=11, Safety=12, Clock=13, Budget=14, Uncertain=15, RssExceeded=16, RssUnavailable=17, WrongAnswer=18, ControlLost=19 }
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
enum WorkerWaitStatus { None, Exit(u8), Signal(u8) }
impl WorkerWaitStatus {
    fn from_wait(status:libc::c_int)->Self {
        if libc::WIFEXITED(status){Self::Exit(libc::WEXITSTATUS(status) as u8)}
        else if libc::WIFSIGNALED(status){Self::Signal(libc::WTERMSIG(status) as u8)}
        else{Self::None}
    }
    fn wire(self)->(u8,u8){match self{Self::None=>(0,0),Self::Exit(code)=>(1,code),Self::Signal(sig)=>(2,sig)}}
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct ProbeDiagnostic { reason:ProbeFailure, phase:u8, wait:WorkerWaitStatus, measured_us:Option<u64> }
impl ProbeDiagnostic {
    fn new()->Self{Self{reason:ProbeFailure::Unknown,phase:0,wait:WorkerWaitStatus::None,measured_us:None}}
    /// Same wait4 measurement for success, failure and owner interruption.
    /// No exit evidence exists on launch failure or an uncertain wait.
    #[cfg(target_os="linux")]
    pub fn measured_exit(&self)->Option<(i16,u64)>{
        let code=match self.wait{
            WorkerWaitStatus::Exit(n)=>i16::from(n),
            WorkerWaitStatus::Signal(n @ 1..=64)=>-i16::from(n),
            _=>return None,
        };
        Some((code,self.measured_us?))
    }
    pub fn wire(self,uncertain:bool)->[u8;5]{
        let (kind,value)=self.wait.wire();
        [self.reason as u8,u8::from(uncertain),self.phase,kind,value]
    }
}
fn trusted_worker_diagnosed(dir:&Path)->Result<std::path::PathBuf,ProbeFailure>{
    if !dir.is_absolute(){return Err(ProbeFailure::UnsafePath);}
    let classify=|e:std::io::Error|if e.kind()==std::io::ErrorKind::NotFound{ProbeFailure::Missing}else if e.kind()==std::io::ErrorKind::PermissionDenied{ProbeFailure::ExecDenied}else{ProbeFailure::UnsafePath};
    let dm=std::fs::symlink_metadata(dir).map_err(classify)?;
    let p=dir.join(WORKER);let m=std::fs::symlink_metadata(&p).map_err(classify)?;
    let uid=unsafe{libc::geteuid()};
    if uid==0||!dm.is_dir()||dm.uid()==uid||dm.mode()&0o022!=0||
        !m.is_file()||m.uid()==uid||m.mode()&0o022!=0||m.mode()&0o111==0{return Err(ProbeFailure::UnsafePath);}
    #[cfg(target_os="macos")]
    if !macos_worker::trusted_ancestors(dir)||m.uid()!=0||m.mode()&0o6000!=0{return Err(ProbeFailure::UnsafePath);}
    Ok(p)
}
/// Synchronous parent owns exact unreaped child, no other waiter. The fixed
/// executable sets/reads limits before work; wait4 measures the actual child.
/// If Android denies exec, limits, or wait semantics, do NOT claim capacity.
fn run_bounded(dir:&Path,reserved:u64,now:u64,deadline:u64,memory:u64,
    safe:impl FnMut()->bool)->(CpuWorkerResult,bool){
    run_bounded_inner(dir,reserved,now,deadline,memory,safe,None::<fn()->u8>)
}
fn run_bounded_inner(dir:&Path,reserved:u64,now:u64,deadline:u64,memory:u64,
    safe:impl FnMut()->bool,duty:Option<impl FnMut()->u8>)->(CpuWorkerResult,bool){
    run_bounded_diagnosed(dir,reserved,now,deadline,memory,safe,duty,&mut ProbeDiagnostic::new())
}
#[cfg(any(target_os="linux",target_os="android"))]
fn rss_guard(read:impl FnOnce()->Option<u64>,memory:u64)->Result<(),ProbeFailure>{
    match read(){
        Some(rss) if rss>0 && rss<=memory=>Ok(()),
        Some(rss) if rss>memory=>Err(ProbeFailure::RssExceeded),
        _=>Err(ProbeFailure::RssUnavailable)
    }
}
/// A child that ends gives back its memory and closes its pipe FIRST, and counts as ended only when both are taken apart: the more it held
/// and the slower its core, the longer. So a child without a size, or whose pipe nobody reads, may simply be leaving. It is looked at again
/// until it can be reaped; one that stays like that for longer than any end takes is stopped, for then nobody guards its memory.
const LEAVING:Duration=Duration::from_millis(500);
struct Leaving(Option<Instant>);
impl Leaving{
    /// `sign`: what was missing in this look. The answer: why the child has to be stopped now, or None.
    fn look(&mut self,sign:Option<ProbeFailure>,now:Instant)->Option<ProbeFailure>{
        let Some(why)=sign else{self.0=None;return None;};
        (now.saturating_duration_since(*self.0.get_or_insert(now))>=LEAVING).then_some(why)
    }
}
#[cfg(any(target_os="linux",target_os="android"))]
fn parse_statm(data:&[u8],page:u64)->Option<u64>{
    if page==0{return None;}
    let s=std::str::from_utf8(data).ok()?;
    let mut fields=s.split_ascii_whitespace();
    let size=fields.next()?.parse::<u64>().ok()?;
    let resident=fields.next()?.parse::<u64>().ok()?;
    if resident==0||resident>size{return None;}
    resident.checked_mul(page)
}
#[cfg(any(target_os="linux",target_os="android"))]
fn read_child_rss(pid:libc::pid_t,page:u64)->Option<u64>{
    use std::io::Read;
    let mut data=[0u8;256];
    let mut f=std::fs::File::open(format!("/proc/{pid}/statm")).ok()?;
    let n=f.read(&mut data).ok()?;
    if n==0||n==data.len(){return None;}
    parse_statm(&data[..n],page)
}
fn run_bounded_diagnosed(dir:&Path,reserved:u64,now:u64,deadline:u64,memory:u64,
    safe:impl FnMut()->bool,duty:Option<impl FnMut()->u8>,failure:&mut ProbeDiagnostic)->(CpuWorkerResult,bool){
    #[cfg(target_os="android")]
    if duty.is_none(){failure.reason=ProbeFailure::Limits;return (CpuWorkerResult::ProvenStopped,false);}
    let mode:&[&str]=if duty.is_some(){&["duty-v1"]}else{&[]};
    run_child(dir,reserved,deadline.saturating_sub(now),memory,mode,safe,duty,failure,
        |_|||Some(Sha256::digest(artifact().as_bytes()).into()))
}
// One spawn for every child. `mode` is a fixed word of ours, never a text of a mission.
fn run_child<V:FnOnce()->Option<[u8;32]>>(dir:&Path,reserved:u64,wall:u64,memory:u64,mode:&[&str],
    mut safe:impl FnMut()->bool,mut duty:Option<impl FnMut()->u8>,failure:&mut ProbeDiagnostic,
    verify:impl FnOnce(&mut std::process::Child)->V)->(CpuWorkerResult,bool){
    use CpuWorkerResult::*;
    #[cfg(target_os="macos")]
    if duty.is_some(){return (ProvenStopped,false);}
    let Some(guard)=guard_us(reserved)else{failure.reason=ProbeFailure::Budget;return (ProvenStopped,false);};
    let wall=wall.min(60_000);
    let path=match trusted_worker_diagnosed(dir){Ok(p)=>p,Err(e)=>{failure.reason=e;return (ProvenStopped,false);}};
    if wall==0||memory==0||!safe(){failure.reason=ProbeFailure::Safety;return (ProvenStopped,false);}
    let end=Instant::now()+Duration::from_millis(wall);
    let initial=duty.as_mut().map(|f|f());
    if initial.is_some_and(|d|!valid_duty(d)){failure.reason=ProbeFailure::Safety;return (ProvenStopped,false);}
    #[cfg(target_os="android")]
    let page=match u64::try_from(unsafe{libc::sysconf(libc::_SC_PAGESIZE)}){
        Ok(n) if n>0=>n,_=>{failure.reason=ProbeFailure::RssUnavailable;return (ProvenStopped,false);}
    };
    let mut command=Command::new(path);
    command.args([std::process::id().to_string(),guard.to_string(),memory.to_string(),wall.to_string()]);
    command.args(mode).stdin(if duty.is_some(){Stdio::piped()}else{Stdio::null()})
        .stdout(if mode.first().is_some_and(|m|[SLOT_MODE,COMPARE_MODE].contains(m)){Stdio::piped()}else{Stdio::null()});
    let mut child=match command.env_clear().stderr(Stdio::null()).spawn(){
        Ok(c)=>c,Err(e)=>{
            failure.reason=match e.raw_os_error(){Some(libc::EACCES)|Some(libc::EPERM)=>ProbeFailure::ExecDenied,
                Some(libc::ENOENT)=>ProbeFailure::Missing,Some(libc::ENOEXEC)=>ProbeFailure::ExecFormat,
                _=>ProbeFailure::Uncertain};
            // Preserve existing conservative uncertainty fence on spawn error.
            return (Uncertain,false);
        }
    };
    let verify=verify(&mut child);
    #[cfg(not(target_os="android"))]
    let page=0;
    wait_bounded(child,reserved,end,memory,&mut ||{},safe,duty,failure,page,verify)
}

// One wait owner for both fixed operations. The output verifier runs only
// after successful wait4 on this exact child and measured budget checks.
// `page`: the size of a page where this function also watches the child's memory (Android), else 0.
fn wait_bounded(mut child:std::process::Child,reserved:u64,end:Instant,memory:u64,before_kill:&mut dyn FnMut(),
    mut safe:impl FnMut()->bool,mut duty:Option<impl FnMut()->u8>,failure:&mut ProbeDiagnostic,
    page:u64,
    verify:impl FnOnce()->Option<[u8;32]>)->(CpuWorkerResult,bool){
    use CpuWorkerResult::*;
    let pid=child.id() as libc::pid_t;
    let mut last_duty=0;
    let mut pipe=child.stdin.take();
    #[cfg(any(target_os="linux",target_os="android"))]
    let pipe_ready=pipe.as_ref().is_some_and(|p|{use std::os::fd::AsRawFd;set_nonblocking(p.as_raw_fd())});
    #[cfg(target_os="macos")]
    let pipe_ready=false;
    let control_ok=duty.is_none()||pipe_ready;
    // Child handle is retained; only this function waits on its PID.
    // `why`: what made us stop it; the record names it.
    let mut why:Option<ProbeFailure>=None;let mut kill_sent=false;let mut stop_by=None;
    let mut leaving=Leaving(None);
    loop{
        let mut status=0;
        let mut usage=std::mem::MaybeUninit::<libc::rusage>::zeroed();
        let rc=unsafe{libc::wait4(pid,&mut status,libc::WNOHANG,usage.as_mut_ptr())};
        if rc==pid{
            failure.wait=WorkerWaitStatus::from_wait(status);
            let usage=unsafe{usage.assume_init()};
            let used=clock_us(usage.ru_utime).and_then(|u|u.checked_add(clock_us(usage.ru_stime)?));
            failure.measured_us=used;
            // Elsewhere the child has judged its own peak (`ended`), and only then ended with 0.
            #[cfg(target_os="macos")]
            let within=rss_bytes(i64::try_from(usage.ru_maxrss).ok().unwrap_or(-1),true).is_some_and(|v|v>0&&v<=memory);
            #[cfg(not(target_os="macos"))]
            let within=memory>0;
            drop(child);
            let (in_time,permitted)=(Instant::now()<end,safe());
            let ended_well=libc::WIFEXITED(status)&&libc::WEXITSTATUS(status)==0;
            // A child that ended by itself with 0 is judged by its answer, its time and its own peak, also when our signal was on the way.
            if in_time&&permitted&&ended_well&&why!=Some(ProbeFailure::RssExceeded)&&
                used.is_some_and(|u|u>0&&u<=reserved)&&within{
                if let Some(digest)=verify(){
                    return (Completed{digest,used_cpu_us:used.unwrap()},false);
                }
                failure.reason=ProbeFailure::ChildExit;
                return (ProvenStopped,false);
            }
            let stop_reaped=kill_sent&&libc::WIFSIGNALED(status)&&libc::WTERMSIG(status)==libc::SIGKILL;
            failure.reason=if let Some(w)=why.filter(|_|stop_reaped||ended_well){w}
                else if !in_time{ProbeFailure::Timeout}
                else if libc::WIFEXITED(status){match libc::WEXITSTATUS(status){
                    0 if !permitted=>ProbeFailure::Safety,
                    0=>ProbeFailure::Measurement,22|23=>ProbeFailure::Limits,PEAK_EXCEEDED=>ProbeFailure::RssExceeded,PEAK_UNKNOWN=>ProbeFailure::RssUnavailable,24=>ProbeFailure::ChildExit,_=>ProbeFailure::ChildExit}}
                else{ProbeFailure::ChildExit};
            return (ProvenStopped,stop_reaped);
        }
        if rc<0{
            if std::io::Error::last_os_error().raw_os_error()!=Some(libc::EINTR){failure.reason=ProbeFailure::Uncertain;return (Uncertain,false);}
        }else if rc==0&&why.is_none(){
            why=if Instant::now()>=end{Some(ProbeFailure::Timeout)}
                else if !safe(){Some(ProbeFailure::Safety)}
                else if !control_ok{Some(ProbeFailure::Limits)}
                else{
                    let mut sign=None;let mut over=false;
                    #[cfg(any(target_os="linux",target_os="android"))]
                    if page>0{match rss_guard(||read_child_rss(pid,page),memory){
                        Ok(())=>{},Err(ProbeFailure::RssExceeded)=>over=true,Err(e)=>sign=Some(e),
                    }}
                    let mut odd=false;
                    if let (Some(get),false,None)=(duty.as_mut(),over,sign){
                        let d=get();
                        if !valid_duty(d){odd=true;}
                        else if d!=last_duty{
                            use std::io::Write;
                            if pipe.as_mut().is_some_and(|p|p.write_all(&[d]).is_ok()){last_duty=d;}else{sign=Some(ProbeFailure::ControlLost);}
                        }
                    }
                    if over{Some(ProbeFailure::RssExceeded)}else if odd{Some(ProbeFailure::Safety)}else{leaving.look(sign,Instant::now())}
                };
            if why.is_some(){
            before_kill();
            // Exact child is still unreaped; never signal a recovered bare PID.
            if unsafe{libc::kill(pid,libc::SIGKILL)}!=0{
                // It may have exited in the interim; only wait for reap.
                if std::io::Error::last_os_error().raw_os_error()!=Some(libc::ESRCH){failure.reason=ProbeFailure::Uncertain;return (Uncertain,false);}
            }else{kill_sent=true;}
            stop_by=Some(Instant::now()+Duration::from_secs(2));
            }
        }
        if stop_by.is_some_and(|t|Instant::now()>=t){failure.reason=ProbeFailure::Uncertain;return (Uncertain,false);}
        std::thread::sleep(Duration::from_millis(if leaving.0.is_some()&&why.is_none(){1}else{10}));
    }
}
#[cfg(any(target_os="macos",test))]
fn rss_bytes(raw:i64,darwin:bool)->Option<u64>{
    let n=u64::try_from(raw).ok()?;
    if darwin{Some(n)}else{n.checked_mul(1024)}
}
#[cfg(any(target_os="linux",target_os="android"))]
fn run_fixed(dir:&Path,a:&Attempt,now:u64,deadline:u64,memory:u64,
    safe:impl FnMut()->bool)->CpuWorkerResult{
    if a.reservation.ai_tokens!=0{return CpuWorkerResult::ProvenStopped;}
    run_bounded(dir,a.reservation.compute_units,now,deadline,memory,safe).0
}

/// Local, explicit, one-shot diagnostic. Not a mission, grant, capacity
/// offer, JNI entry point or replacement for the existing durable supervisor.
/// Only the trusted owner host may call this after explicit local diagnostic
/// consent and a separate bounded local allocation. No automatic startup,
/// retry, credential or network use. The same packaged fixed executable,
/// limit readback and exact child wait path used by missions is exercised.
#[derive(Debug)]
pub struct FixedWorkerProbe{
    measured_cpu_us:u64,
    memory_bytes:u64,
    worker_path:std::path::PathBuf,
    worker_dev:u64,
    worker_ino:u64,
    worker_len:u64,
    worker_mtime:(i64,i64),
    worker_ctime:(i64,i64),
    verified_at_ms:u64,
    verified_at:Instant,
    invalidated:bool,
    allocation:Option<aegis_node_connect_adapter::personal_cpu::CpuSupply>,
    last_projection_ms:u64,
}
#[derive(Debug)]
pub enum ProbeOutcome{
    Verified(FixedWorkerProbe),
    Unavailable,
    // Host must retain its unresolved diagnostic intent, prevent subsequent
    // launch/admission and require positive stopped evidence. No retry.
    Uncertain,
}
impl FixedWorkerProbe{
    pub fn measured_cpu_us(&self)->u64{self.measured_cpu_us}
    pub fn memory_bytes(&self)->u64{self.memory_bytes}
    pub fn tested_reservation_cpu_us(&self)->u64{ANDROID_FIXED_QUALIFIED_CPU_US}
    pub fn diagnostic_verified_at_ms(&self)->u64{self.verified_at_ms}
    /// Host discards the proof after stop, package/policy change, failure or
    /// unresolved outcome. Process-local only: never serialize this proof.
    pub fn invalidate(&mut self){self.invalidated=true;}
    fn reusable(&self,now:u64,day_start:u64,day_end:u64)->bool{
        !self.invalidated&&day_start>0&&day_start<=self.verified_at_ms&&
        self.verified_at_ms<=now&&self.last_projection_ms<=now&&now<day_end&&day_end<=JSON_SAFE_MAX&&
        day_end-day_start<=86_400_000&&self.verified_at.elapsed()<Duration::from_secs(86_400)
    }
    /// Decision 29042: no /proc/stat dependency on Android. Only a verified
    /// packaged worker and the explicit immutable day/wake allocation.
    /// The caller must enforce live OS safety/consent and the durable ledger.
    #[cfg(any(target_os="android",test))]
    pub fn android_evidence(&mut self,dir:&Path,memory_bytes:u64,required_cpu_us:u64,
        supply:aegis_node_connect_adapter::personal_cpu::CpuSupply,now:u64)
        ->Option<aegis_node_connect_adapter::personal_cpu::CpuWorkerEvidence>{
        use aegis_node_connect_adapter::personal_cpu::CpuSupply;
        let CpuSupply::OwnerAllocated{per_wake_cpu_us,per_day_cpu_us,day_start_ms,day_end_ms}=supply else{return None;};
        if required_cpu_us!=self.tested_reservation_cpu_us()||memory_bytes!=self.memory_bytes||
            per_wake_cpu_us<required_cpu_us||per_day_cpu_us<per_wake_cpu_us||per_day_cpu_us>JSON_SAFE_MAX||
            !self.reusable(now,day_start_ms,day_end_ms)||
            self.allocation.is_some_and(|old|old!=supply){self.invalidate();return None;}
        let Some(worker)=trusted_worker(dir)else{self.invalidate();return None;};
        let Ok(m)=std::fs::metadata(&worker)else{self.invalidate();return None;};
        if worker!=self.worker_path||m.dev()!=self.worker_dev||m.ino()!=self.worker_ino||
            m.len()!=self.worker_len||(m.mtime(),m.mtime_nsec())!=self.worker_mtime||
            (m.ctime(),m.ctime_nsec())!=self.worker_ctime{self.invalidate();return None;}
        // Fresh projection of the existing owner allowance, not a new
        // runtime measurement or permission. Common admission still checks
        // fresh OS gates, consent, status, ledger and actual child limits.
        let end=day_end_ms.min(now.checked_add(60_000)?);
        if now>=end{return None;}
        self.allocation=Some(supply);self.last_projection_ms=now;
        Some(aegis_node_connect_adapter::personal_cpu::CpuWorkerEvidence{
            platform:aegis_node_connect_adapter::node_enrollment::Platform::Android,
            observed_at_ms:now,valid_until_ms:end,
            supply,enforced_cpu_us:required_cpu_us,
            single_process_contained:true,memory_limit_enforced:true,exact_stop_reap_supported:true})
    }
}
pub fn probe_fixed_worker(dir:&Path,memory_bytes:u64,diagnostic_budget_cpu_us:u64,
    clock:impl FnMut()->u64,safe:impl FnMut()->bool)->ProbeOutcome{
    probe_fixed_worker_inner(dir,memory_bytes,diagnostic_budget_cpu_us,clock,safe,None::<fn()->u8>,&mut ProbeDiagnostic::new())
}
#[cfg(any(target_os="linux",target_os="android"))]
pub fn probe_fixed_worker_with_duty(dir:&Path,memory_bytes:u64,diagnostic_budget_cpu_us:u64,
    clock:impl FnMut()->u64,safe:impl FnMut()->bool,duty:impl FnMut()->u8)->ProbeOutcome{
    probe_fixed_worker_inner(dir,memory_bytes,diagnostic_budget_cpu_us,clock,safe,Some(duty),&mut ProbeDiagnostic::new())
}
#[cfg(any(target_os="linux",target_os="android"))]
pub fn probe_fixed_worker_diagnosed(dir:&Path,memory_bytes:u64,diagnostic_budget_cpu_us:u64,
    clock:impl FnMut()->u64,safe:impl FnMut()->bool,duty:impl FnMut()->u8)->(ProbeOutcome,ProbeDiagnostic){
    let mut failure=ProbeDiagnostic::new();
    let outcome=probe_fixed_worker_inner(dir,memory_bytes,diagnostic_budget_cpu_us,clock,safe,Some(duty),&mut failure);
    (outcome,failure)
}
fn probe_fixed_worker_inner(dir:&Path,memory_bytes:u64,diagnostic_budget_cpu_us:u64,
    mut clock:impl FnMut()->u64,mut safe:impl FnMut()->bool,mut duty:Option<impl FnMut()->u8>,failure:&mut ProbeDiagnostic)->ProbeOutcome{
    use ProbeOutcome::*;
    // Host must durably reserve a separate diagnostic allocation and fence
    // unresolved diagnostic state before either run. Never auto-probe.
    const CAP:u64=ANDROID_FIXED_QUALIFIED_CPU_US;
    if diagnostic_budget_cpu_us<2*CAP||memory_bytes==0{failure.reason=ProbeFailure::Budget;return Unavailable;}
    if !safe(){failure.reason=ProbeFailure::Safety;return Unavailable;}
    let worker_path=match trusted_worker_diagnosed(dir){Ok(p)=>p,Err(e)=>{failure.reason=e;return Unavailable;}};
    let Ok(m)=std::fs::metadata(&worker_path)else{failure.reason=ProbeFailure::Missing;return Unavailable;};
    let started=clock();
    if !(1..=JSON_SAFE_MAX).contains(&started){failure.reason=ProbeFailure::Clock;return Unavailable;}
    failure.phase=1;
    let (done,_)=run_bounded_diagnosed(dir,CAP,1,5001,memory_bytes,||safe(),duty.as_mut(),failure);
    let used_cpu_us=match done{
        CpuWorkerResult::Completed{used_cpu_us,..}=>used_cpu_us,
        CpuWorkerResult::Uncertain=>return Uncertain,
        CpuWorkerResult::ProvenStopped=>return Unavailable,
    };
    if !safe(){failure.reason=ProbeFailure::Safety;return Unavailable;}
    failure.phase=2;
    failure.wait=WorkerWaitStatus::None;
    failure.measured_us=None;
    let mut before_spawn=true;
    let (stopped,reaped)=run_bounded_diagnosed(dir,CAP,1,5001,memory_bytes,||{
        let permit=before_spawn&&safe();before_spawn=false;permit
    },duty.as_mut(),failure);
    if matches!(stopped,CpuWorkerResult::Uncertain){return Uncertain;}
    if !matches!(stopped,CpuWorkerResult::ProvenStopped)||!reaped||!safe(){failure.reason=ProbeFailure::StopProof;return Unavailable;}
    failure.phase=3;
    failure.wait=WorkerWaitStatus::None;
    failure.measured_us=None;
    let at=clock();
    if at<started||at>JSON_SAFE_MAX||at-started>20_000{failure.reason=ProbeFailure::Clock;return Unavailable;}
    let Some(exact)=trusted_worker(dir)else{failure.reason=ProbeFailure::ImageChanged;return Unavailable;};
    let Ok(latest)=std::fs::metadata(&exact)else{failure.reason=ProbeFailure::ImageChanged;return Unavailable;};
    if exact!=worker_path||latest.dev()!=m.dev()||latest.ino()!=m.ino()||latest.len()!=m.len()||
        (latest.mtime(),latest.mtime_nsec())!=(m.mtime(),m.mtime_nsec())||
        (latest.ctime(),latest.ctime_nsec())!=(m.ctime(),m.ctime_nsec()){failure.reason=ProbeFailure::ImageChanged;return Unavailable;}
    Verified(FixedWorkerProbe{measured_cpu_us:used_cpu_us,memory_bytes,worker_path,
        worker_dev:m.dev(),worker_ino:m.ino(),worker_len:m.len(),worker_mtime:(m.mtime(),m.mtime_nsec()),
        worker_ctime:(m.ctime(),m.ctime_nsec()),verified_at_ms:at,verified_at:Instant::now(),
        invalidated:false,allocation:None,last_projection_ms:at})
}

/// Trusted owner composition only. Call from existing profiled claim flow
/// with exact enrolled local authority and separately verified capacity.
/// No direct JNI launch endpoint, no alternate allocation. Runtime must
/// establish actual Android containment/measurement before supplying inputs.
#[cfg(any(target_os="linux",target_os="android"))]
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
#[cfg(any(target_os="linux",target_os="android"))]
pub fn execute_personal_fixed_held<T,A,S,P>(
    session:&aegis_node_connect_adapter::ConnectSession<T>,
    device:&mut CpuTimeDevice,key:&str,a:Attempt,
    binding:aegis_node_connect_adapter::node_enrollment::EnrollmentBinding,
    status:aegis_node_connect_adapter::node_enrollment::StatusEvidence,
    local:A,consent:S,safety:P,consent_age_ms:u64,status_age_ms:u64,
    evidence:Option<aegis_node_connect_adapter::personal_cpu::CpuWorkerEvidence>,
    native_dir:&Path,memory_bytes:u64,duty:impl FnMut()->u8,
)->Result<CpuProgress,aegis_node_connect_adapter::BridgeError>
where T:aegis_node_connect_adapter::session_transport::SessionTransport,
    A:aegis_node_connect_adapter::LocalAuthority,
    S:aegis_node_connect_adapter::device_authority::DeviceConsentSource,
    P:aegis_node_connect_adapter::platform_consent::PlatformSafetySource{
    let mut stage=aegis_node_connect_adapter::personal_execution::PersonalExecutionStage::Other;
    execute_personal_fixed_held_diagnosed(session,device,key,a,binding,status,local,consent,safety,
        consent_age_ms,status_age_ms,evidence,native_dir,memory_bytes,duty,&mut stage,&mut ProbeDiagnostic::new())
}
#[cfg(any(target_os="linux",target_os="android"))]
pub fn execute_personal_fixed_held_diagnosed<T,A,S,P>(
    session:&aegis_node_connect_adapter::ConnectSession<T>,
    device:&mut CpuTimeDevice,key:&str,a:Attempt,
    binding:aegis_node_connect_adapter::node_enrollment::EnrollmentBinding,
    status:aegis_node_connect_adapter::node_enrollment::StatusEvidence,
    local:A,consent:S,safety:P,consent_age_ms:u64,status_age_ms:u64,
    evidence:Option<aegis_node_connect_adapter::personal_cpu::CpuWorkerEvidence>,
    native_dir:&Path,memory_bytes:u64,duty:impl FnMut()->u8,
    stage:&mut aegis_node_connect_adapter::personal_execution::PersonalExecutionStage,
    failure:&mut ProbeDiagnostic,
)->Result<CpuProgress,aegis_node_connect_adapter::BridgeError>
where T:aegis_node_connect_adapter::session_transport::SessionTransport,
    A:aegis_node_connect_adapter::LocalAuthority,
    S:aegis_node_connect_adapter::device_authority::DeviceConsentSource,
    P:aegis_node_connect_adapter::platform_consent::PlatformSafetySource{
    *stage=aegis_node_connect_adapter::personal_execution::PersonalExecutionStage::Evidence;
    if guard_us(a.reservation.compute_units).is_none()||memory_bytes==0||
        trusted_worker(native_dir).is_none(){return Err(RunError::NotStarted.into());}
    aegis_node_connect_adapter::personal_execution::execute_personal_held_diagnosed(
        session,device,key,a,binding,status,local,consent,safety,
        consent_age_ms,status_age_ms,evidence,stage,
        |attempt,now,deadline,safe|{
            if attempt.reservation.ai_tokens!=0{return CpuWorkerResult::ProvenStopped;}
            // Phase 4 = the real job, not a probe. Its reason is shown to the owner.
            failure.phase=4;
            run_bounded_diagnosed(native_dir,attempt.reservation.compute_units,now,deadline,memory_bytes,safe,Some(duty),failure).0
        })
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn thermal_duty_is_bounded_and_never_increases_authority(){
        for (d,expected) in [(0,0),(25,25),(50,50),(100,100),(101,0)]{
            assert_eq!((0..100).filter(|t|duty_allows(d,*t)).count(),expected);
        }
        assert!(duty_allows(25,100));assert!(!duty_allows(25,125));
    }
    #[test]fn same_fixed_digest_as_linux(){assert!(compute(Instant::now()+Duration::from_secs(10)));}
    #[test]fn diagnostic_cannot_start_without_explicit_budget_or_consent(){
        let missing=Path::new("/nonexistent-aegis-test-worker");
        assert!(matches!(probe_fixed_worker(missing,16*1024*1024,3_999_999,
            ||1,||panic!("budget must deny before callback")),ProbeOutcome::Unavailable));
        assert!(matches!(probe_fixed_worker(missing,16*1024*1024,4_000_000,||1,||false),ProbeOutcome::Unavailable));
        assert!(matches!(probe_fixed_worker(missing,16*1024*1024,4_000_000,||1,||true),ProbeOutcome::Unavailable));
    }
    #[cfg(any(target_os="linux",target_os="android"))]
    #[test]fn diagnosed_missing_worker_is_not_uncertain(){
        let (outcome,reason)=probe_fixed_worker_diagnosed(Path::new("/nonexistent-aegis-test-worker"),16*1024*1024,4_000_000,||1,||true,||100);
        assert!(matches!(outcome,ProbeOutcome::Unavailable));
        assert_eq!(reason.wire(false),[ProbeFailure::Missing as u8,0,0,0,0]);
    }
    #[test]fn android_uses_resident_guard_not_address_space_limit(){
        assert!(!uses_address_space_limit(true));assert!(uses_address_space_limit(false));
        assert_eq!(parse_statm(b"1000000 100 20 0 0 0 0\n",4096),Some(409600));
        assert_eq!(parse_statm(b"1000000 100 20",16384),Some(1638400));
        assert_eq!(parse_statm(b"1 2",4096),None);
        assert_eq!(parse_statm(b"10 0",4096),None);
        assert_eq!(parse_statm(b"bad",4096),None);
        assert_eq!(parse_statm(b"18446744073709551615 18446744073709551615",4096),None);
        assert_eq!(rss_guard(||Some(4096),4096),Ok(()));
        assert_eq!(rss_guard(||Some(4097),4096),Err(ProbeFailure::RssExceeded));
        assert_eq!(rss_guard(||None,4096),Err(ProbeFailure::RssUnavailable));
        assert_eq!(rss_guard(||Some(0),4096),Err(ProbeFailure::RssUnavailable));
    }
    #[test]fn a_child_that_leaves_is_waited_for_and_one_that_only_hides_is_stopped(){
        let t=Instant::now();let at=|ms|t+Duration::from_millis(ms);let gone=Some(ProbeFailure::RssUnavailable);
        let mut l=Leaving(None);
        assert_eq!(l.look(None,at(0)),None);
        for ms in [10,11,200,509]{assert_eq!(l.look(gone,at(ms)),None,"{ms}");}
        assert_eq!(l.look(gone,at(510)),gone);
        // Seen again in between: the time begins anew.
        let mut l=Leaving(None);
        assert_eq!(l.look(gone,at(0)),None);assert_eq!(l.look(None,at(400)),None);assert_eq!(l.look(gone,at(600)),None);
        assert_eq!(l.look(Some(ProbeFailure::ControlLost),at(1100)),Some(ProbeFailure::ControlLost));
    }
    // The child of the test below, never a test of its own: it fills much memory and ends with 0.
    #[cfg(target_os="linux")]
    #[test]#[ignore]fn a_big_child(){
        if std::env::var_os("AEGIS_BIG_CHILD").is_none(){return;}
        let mut v=vec![0u8;192<<20];for p in v.chunks_mut(4096){p[0]=1;}
        std::hint::black_box(&v);
        unsafe{libc::_exit(0)};
    }
    // Founder's phone, 2026-12-24: "child outcome uncertain; child exit 0". Every look falls anywhere into the end of the child.
    #[cfg(target_os="linux")]
    #[test]fn a_big_child_that_ends_well_is_never_taken_for_one_that_hides(){
        let me=std::env::current_exe().unwrap();let page=unsafe{libc::sysconf(libc::_SC_PAGESIZE)} as u64;
        let runs=std::env::var("AEGIS_BIG_CHILD_RUNS").ok().and_then(|n|n.parse().ok()).unwrap_or(12);
        for n in 0..runs{
            let child=Command::new(&me).args(["--ignored","--exact","tests::a_big_child"]).env("AEGIS_BIG_CHILD","1")
                .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
            let mut f=ProbeDiagnostic::new();let mut turn=0u32;
            let (done,_)=wait_bounded(child,60_000_000,Instant::now()+Duration::from_secs(20),1<<30,&mut ||{},||true,
                Some(||{turn+=1;[25,50,100][turn as usize%3]}),&mut f,page,||Some([7;32]));
            assert!(matches!(done,CpuWorkerResult::Completed{..}),"run {n}: {f:?}");
        }
    }
    #[cfg(target_os="linux")]
    #[test]fn a_live_child_that_is_stopped_says_why(){
        let run=|memory:u64,safe:bool,end_ms:u64|{
            let child=Command::new("/bin/sleep").arg("20").stdin(Stdio::null()).stdout(Stdio::null()).spawn().unwrap();
            let mut f=ProbeDiagnostic::new();
            let (done,reaped)=wait_bounded(child,60_000_000,Instant::now()+Duration::from_millis(end_ms),memory,&mut ||{},||safe,
                None::<fn()->u8>,&mut f,4096,||None);
            assert!(matches!(done,CpuWorkerResult::ProvenStopped)&&reaped);f.reason
        };
        assert_eq!(run(1<<30,true,60),ProbeFailure::Timeout);
        assert_eq!(run(1<<30,false,5000),ProbeFailure::Safety);
        assert_eq!(run(4096,true,5000),ProbeFailure::RssExceeded);
    }
    #[test]fn wait_status_diagnostics_preserve_exit_signal_and_phase(){
        let mut d=ProbeDiagnostic::new();d.reason=ProbeFailure::ChildExit;d.phase=1;
        #[cfg(target_os="linux")]
        {
            assert_eq!(d.measured_exit(),None);
            d.wait=WorkerWaitStatus::from_wait(libc::SIGTERM);
            assert_eq!(d.measured_exit(),None);
            d.measured_us=Some(34420);
            assert_eq!(d.measured_exit(),Some((-15,34420)));
            d.wait=WorkerWaitStatus::from_wait(0);
            assert_eq!(d.measured_exit(),Some((0,34420)));
            d.wait=WorkerWaitStatus::None;
            assert_eq!(d.measured_exit(),None);
        }
        d.wait=WorkerWaitStatus::from_wait(24<<8);
        assert_eq!(d.wire(false),[7,0,1,1,24]);
        d.phase=2;d.wait=WorkerWaitStatus::from_wait(libc::SIGABRT);
        assert_eq!(d.wire(false),[7,0,2,2,libc::SIGABRT as u8]);
        d.wait=WorkerWaitStatus::None;
        assert_eq!(d.wire(true),[7,1,2,0,0]);
    }
    #[test]fn probe_reuse_is_same_process_day_only_and_invalidatable(){
        let mut p=FixedWorkerProbe{measured_cpu_us:7,memory_bytes:16*1024*1024,
            worker_path:std::path::PathBuf::from("fixture"),worker_dev:1,worker_ino:1,
            worker_len:1,worker_mtime:(1,0),worker_ctime:(1,0),verified_at_ms:1000,
            verified_at:Instant::now(),invalidated:false,allocation:None,last_projection_ms:1000};
        assert!(p.reusable(901_000,1,86_400_001));
        assert!(!p.reusable(999,1,86_400_001));
        assert!(!p.reusable(86_400_001,1,86_400_001));
        assert!(!p.reusable(901_000,1001,86_400_001));
        p.last_projection_ms=901_000;assert!(!p.reusable(900_999,1,86_400_001));
        p.invalidate();assert!(!p.reusable(901_000,1,86_400_001));
    }
    #[test]fn rss_units_are_platform_specific(){
        assert_eq!(parse_peak("VmPeak:\t  99 kB\nVmHWM:\t    2048 kB\nVmRSS:\t 1 kB\n"),Some(2<<20));
        for bad in ["","VmRSS:\t 1 kB\n","VmHWM:\t 0 kB\n","VmHWM:\t 1 MB\n","VmHWM:\t -1 kB\n"]{assert_eq!(parse_peak(bad),None,"{bad}");}
        assert_eq!((ended(0,1<<40),ended(0,1),ended(24,1)),(0,PEAK_EXCEEDED,24));
        assert_eq!(rss_bytes(8192,true),Some(8192));
        assert_eq!(rss_bytes(8192,false),Some(8_388_608));
        assert_eq!(rss_bytes(-1,true),None);assert_eq!(rss_bytes(i64::MAX,false),None);
    }
    #[test]fn fixed_compute_stops_when_parent_check_fails(){
        let mut n=0;assert!(!compute_checked(Instant::now()+Duration::from_secs(10),||{n+=1;n<2}));
        assert_eq!(n,2);
    }
    #[test]fn guard_and_timeout(){
        assert_eq!(guard_us(1_999_999),None);assert_eq!(guard_us(2_000_000),Some(1));
        assert_eq!(guard_us(JSON_SAFE_MAX+1),None);assert!(!compute(Instant::now()));
    }
}

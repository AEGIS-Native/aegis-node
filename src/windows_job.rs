//! Windows job containment primitive for the existing fixed worker contract.
//! Contains an internal guarded execution candidate, not a scheduler or grant.
//! Windows Job time limits cover user-mode only; combined kernel+user
//! monitoring is supplemental and cannot certify a strict hard CPU cap.
//! No named/shared job; no breakaway; the sole job handle is non-inheritable.
//! Future trusted host must use PROC_THREAD_ATTRIBUTE_JOB_LIST at creation,
//! not spawn-then-attach, and retain its exact process handle. No worker is
//! created by this module. Keep the runtime disabled until durable admission,
//! birth containment and crash/stop/measurement gates are proven together.
use crate::{admission::JSON_SAFE_MAX,worker_contract::CpuWorkerResult};

#[derive(Clone, Copy, Debug)]
struct Accounting {
    user_100ns: i64,
    kernel_100ns: i64,
    total_processes: u32,
    active_processes: u32,
}

// Even a successful TerminateJobObject call is not a drain proof.
// The native caller must independently establish exact process membership,
// signaled handle, and zero live processes in this private job.
fn complete(a: Accounting, exact_stopped: bool, exit_ok: bool,
            digest: Option<[u8;32]>, reserved_cpu_us: u64) -> CpuWorkerResult {
    if !exact_stopped || a.total_processes != 1 || a.active_processes != 0 ||
        a.user_100ns < 0 || a.kernel_100ns < 0 {
        return CpuWorkerResult::Uncertain;
    }
    let Some(used)=combined_cpu_us(a) else{return CpuWorkerResult::Uncertain;};
    // A cap breach is not an ordinary stopped result: retain the durable
    // execution fence for reconciliation. Do not silently settle an overrun.
    if reserved_cpu_us==0||reserved_cpu_us>JSON_SAFE_MAX||used>reserved_cpu_us{
        return CpuWorkerResult::Uncertain;
    }
    if exit_ok && used > 0 {
        if let Some(digest) = digest.filter(|d| *d != [0;32]) {
            return CpuWorkerResult::Completed { digest, used_cpu_us: used };
        }
    }
    CpuWorkerResult::ProvenStopped
}

fn combined_cpu_us(a:Accounting)->Option<u64>{
    let ticks=u64::try_from(a.user_100ns).ok()?.checked_add(u64::try_from(a.kernel_100ns).ok()?)?;
    Some(ticks/10+u64::from(ticks%10!=0))
}

// Leave a whole second of the existing fixed-worker reservation unused
// before requesting stop. This is a conservative diagnostic guard, NOT
// a bound on OS scheduling or termination latency.
fn stop_at_cpu_us(reserved:u64)->Option<u64>{
    if reserved>JSON_SAFE_MAX{return None;}
    reserved.checked_sub(1_000_000).filter(|n|*n>=1_000_000)
}

// Conditional engineering envelope, from the approved real-runner
// qualification. NOT a strict hard combined cap or an advertised capability.
// The full processor count (not rate * nominal poll) is the conservative
// latency multiplier. Additional burst/accounting margin is separately
// qualified. No runtime can mint this record from a mission or local budget.
#[derive(Clone,Copy,Debug)]
pub(crate) struct CpuQualification{
    pub(crate) rate_basis_points:u32,
    pub(crate) processors:u32,
    pub(crate) observe_stop_us:u64,
    pub(crate) burst_accounting_us:u64,
    pub(crate) measured_at_ms:u64,
    pub(crate) expires_at_ms:u64,
}
impl CpuQualification{
    pub(crate) fn valid_at(self,now:u64)->bool{
        (1..=10_000).contains(&self.rate_basis_points)&&
        (1..=64).contains(&self.processors)&&self.observe_stop_us>0&&
        self.burst_accounting_us>0&&self.measured_at_ms>0&&
        self.measured_at_ms<=now&&now<self.expires_at_ms&&self.expires_at_ms<=JSON_SAFE_MAX&&
        self.margin_us().is_some()
    }
    pub(crate) fn margin_us(self)->Option<u64>{
        let m=self.observe_stop_us.checked_mul(u64::from(self.processors))?
            .checked_add(self.burst_accounting_us)?.max(1_000_000);
        (m<=JSON_SAFE_MAX).then_some(m)
    }
    pub(crate) fn stop_at(self,reserved:u64,now:u64)->Option<u64>{
        if !self.valid_at(now)||reserved>JSON_SAFE_MAX{return None;}
        reserved.checked_sub(self.margin_us()?).filter(|n|*n>=1_000_000)
    }
}
#[cfg(windows)]
pub(crate) mod native {
    use super::*;
    use std::{ffi::c_void, io, mem::size_of, os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle}, ptr};
    type Handle = *mut c_void;
    const JOB_TIME: u32 = 0x00000004;
    const ACTIVE_PROCESS: u32 = 0x00000008;
    const PROCESS_MEMORY: u32 = 0x00000100;
    const JOB_MEMORY: u32 = 0x00000200;
    const KILL_ON_JOB_CLOSE: u32 = 0x00002000;
    const FLAGS: u32 = ACTIVE_PROCESS | PROCESS_MEMORY | JOB_MEMORY | KILL_ON_JOB_CLOSE;
    const BASIC_ACCOUNTING: i32 = 1;
    const EXTENDED_LIMIT: i32 = 9;
    const CPU_RATE_CONTROL:i32=15;
    const CPU_RATE_ENABLE_HARD_CAP:u32=0x1|0x4;
    #[repr(C)]
    #[derive(Default)]
    struct CpuRate{flags:u32,rate:u32}
    #[link(name="kernel32")]
    extern "system"{
        fn GetActiveProcessorGroupCount()->u16;
        fn GetActiveProcessorCount(group:u16)->u32;
        fn GetCurrentProcess()->Handle;
    }
    fn matches_topology(q:CpuQualification)->bool{
        unsafe{GetActiveProcessorGroupCount()==1&&GetActiveProcessorCount(0)==q.processors}
    }
    // Do not claim a rate bound under an unqualified enclosing job.
    fn unnested()->bool{
        let mut member=0;
        unsafe{IsProcessInJob(GetCurrentProcess(),ptr::null_mut(),&mut member)!=0&&member==0}
    }

    #[repr(C)]
    #[derive(Default)]
    struct BasicLimit {
        per_process_user_time: i64,
        per_job_user_time: i64,
        flags: u32,
        min_working_set: usize,
        max_working_set: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }
    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_ops: u64, write_ops: u64, other_ops: u64,
        read_bytes: u64, write_bytes: u64, other_bytes: u64,
    }
    #[repr(C)]
    #[derive(Default)]
    struct ExtendedLimit {
        basic: BasicLimit,
        io: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory: usize,
        peak_job_memory: usize,
    }
    #[repr(C)]
    #[derive(Default)]
    struct BasicAccounting {
        total_user_time: i64,
        total_kernel_time: i64,
        period_user_time: i64,
        period_kernel_time: i64,
        total_page_faults: u32,
        total_processes: u32,
        active_processes: u32,
        total_terminated_processes: u32,
    }
    #[link(name="kernel32")]
    extern "system" {
        fn CreateJobObjectW(attributes: *mut c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(job: Handle, class: i32, data: *const c_void, len: u32) -> i32;
        fn QueryInformationJobObject(job: Handle, class: i32, data: *mut c_void, len: u32, returned: *mut u32) -> i32;
        fn TerminateJobObject(job: Handle, exit: u32) -> i32;
        fn IsProcessInJob(process: Handle, job: Handle, result: *mut i32) -> i32;
        fn WaitForSingleObject(handle: Handle, timeout_ms: u32) -> u32;
        fn GetExitCodeProcess(process: Handle, code: *mut u32) -> i32;
    }
    fn invalid() -> io::Error { io::Error::new(io::ErrorKind::InvalidData,"unverified Windows job limits/accounting") }

    // OwnedHandle closes the last private handle on drop (kill-on-close).
    // Do not clone it, pass it to the worker or allow handle inheritance.
    pub(crate) struct JobGuard(OwnedHandle);
    impl JobGuard {
        pub(crate) fn new(memory_bytes: u64) -> io::Result<Self> {
            Self::with_user_limit(memory_bytes,None)
        }
        fn guarded(memory_bytes:u64,reserved:u64)->io::Result<Self>{
            let stop=stop_at_cpu_us(reserved).ok_or_else(invalid)?;
            let ticks=stop.checked_mul(10).and_then(|v|i64::try_from(v).ok()).ok_or_else(invalid)?;
            Self::with_user_limit(memory_bytes,Some(ticks))
        }
        fn qualified(memory_bytes:u64,stop:u64,q:CpuQualification)->io::Result<Self>{
            if !matches_topology(q)||!unnested(){return Err(invalid());}
            let ticks=stop.checked_mul(10).and_then(|v|i64::try_from(v).ok()).ok_or_else(invalid)?;
            let job=Self::with_user_limit(memory_bytes,Some(ticks))?;
            let wanted=CpuRate{flags:CPU_RATE_ENABLE_HARD_CAP,rate:q.rate_basis_points};
            if unsafe{SetInformationJobObject(job.0.as_raw_handle(),CPU_RATE_CONTROL,
                (&wanted as *const CpuRate).cast(),size_of::<CpuRate>() as u32)}==0{
                return Err(io::Error::last_os_error());
            }
            if !job.rate_matches(q){return Err(invalid());}
            Ok(job)
        }
        fn rate_matches(&self,q:CpuQualification)->bool{
            self.query::<CpuRate>(CPU_RATE_CONTROL).is_ok_and(|v|
                v.flags==CPU_RATE_ENABLE_HARD_CAP&&v.rate==q.rate_basis_points)&&matches_topology(q)&&unnested()
        }
        fn with_user_limit(memory_bytes:u64,user_limit:Option<i64>)->io::Result<Self>{
            let memory = usize::try_from(memory_bytes).map_err(|_|invalid())?;
            if memory == 0 || memory_bytes > JSON_SAFE_MAX { return Err(invalid()); }
            // Null security attributes -> non-inheritable, null name -> new anonymous job.
            let raw = unsafe { CreateJobObjectW(ptr::null_mut(),ptr::null()) };
            if raw.is_null() { return Err(io::Error::last_os_error()); }
            let job = Self(unsafe { OwnedHandle::from_raw_handle(raw) });
            // Set before assignment: changing a job time limit after birth
            // resets the accounting baseline. Never refresh the budget.
            let flags=FLAGS|if user_limit.is_some(){JOB_TIME}else{0};
            let limit = ExtendedLimit { basic: BasicLimit { flags, active_process_limit: 1,
                per_job_user_time:user_limit.unwrap_or(0), ..Default::default() },
                process_memory_limit: memory, job_memory_limit: memory, ..Default::default() };
            if unsafe { SetInformationJobObject(job.0.as_raw_handle(),EXTENDED_LIMIT,
                (&limit as *const ExtendedLimit).cast(),size_of::<ExtendedLimit>() as u32) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let actual: ExtendedLimit = job.query(EXTENDED_LIMIT)?;
            if actual.basic.flags != flags || actual.basic.active_process_limit != 1 ||
                user_limit.is_some_and(|v|actual.basic.per_job_user_time!=v) ||
                actual.process_memory_limit != memory || actual.job_memory_limit != memory { return Err(invalid()); }
            Ok(job)
        }
        // Internal, borrowed only for atomic job-list creation by the future
        // trusted launcher. Must never be inherited, duplicated or persisted.
        pub(crate) fn handle(&self) -> BorrowedHandle<'_> {
            use std::os::windows::io::AsHandle;
            self.0.as_handle()
        }
        fn query<T:Default>(&self,class:i32)->io::Result<T>{
            let mut data=T::default();
            let len=size_of::<T>() as u32;
            let mut returned=0;
            if unsafe { QueryInformationJobObject(self.0.as_raw_handle(),class,
                (&mut data as *mut T).cast(),len,&mut returned) } == 0 {
                return Err(io::Error::last_os_error());
            }
            if returned!=len { return Err(invalid()); }
            Ok(data)
        }
        fn accounting(&self)->io::Result<Accounting>{
            let a:BasicAccounting=self.query(BASIC_ACCOUNTING)?;
            Ok(Accounting{user_100ns:a.total_user_time,kernel_100ns:a.total_kernel_time,
                total_processes:a.total_processes,active_processes:a.active_processes})
        }
        // Request only, not proof. Caller must obtain completion evidence
        // or keep the persisted attempt unresolved; never refund on error.
        pub(crate) fn request_stop(&self)->io::Result<()> {
            if unsafe { TerminateJobObject(self.0.as_raw_handle(),1) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
        // Wait for actual kernel accounting, not just the primary process
        // signal. A denied association can keep ActiveProcesses elevated
        // until all handles close (JOBOBJECT_BASIC_LIMIT_INFORMATION).
        // Retain the private Job throughout. Never treat timeout as stopped.
        fn drain(&self)->io::Result<Accounting>{
            let deadline=std::time::Instant::now()+std::time::Duration::from_secs(2);
            loop {
                let a=self.accounting()?;
                if a.active_processes==0{return Ok(a);}
                if std::time::Instant::now()>=deadline{
                    return Err(io::Error::new(io::ErrorKind::TimedOut,
                        format!("job not drained: total={} active={}",a.total_processes,a.active_processes)));
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }

    // Windows 10+ atomic job-list process creation. Private to the trusted
    // provider, not a remote command API. The fixture below is the ONLY
    // caller until the fixed image, durable admission and CPU cap gates land.
    // No spawn-then-attach, shell, PATH lookup, inherited handles or breakaway.
    #[repr(C)]
    struct StartupInfo {
        cb:u32, reserved:*mut u16, desktop:*mut u16, title:*mut u16,
        x:u32,y:u32,x_size:u32,y_size:u32,x_chars:u32,y_chars:u32,
        fill:u32,flags:u32,show:u16,reserved2_len:u16,reserved2:*mut u8,
        stdin:Handle,stdout:Handle,stderr:Handle,
    }
    #[repr(C)]
    struct StartupInfoEx { base:StartupInfo, attributes:*mut c_void }
    #[repr(C)]
    struct ProcessInfo { process:Handle,thread:Handle,pid:u32,tid:u32 }
    #[link(name="kernel32")]
    extern "system" {
        fn InitializeProcThreadAttributeList(list:*mut c_void,count:u32,flags:u32,bytes:*mut usize)->i32;
        fn UpdateProcThreadAttribute(list:*mut c_void,flags:u32,attribute:usize,value:*mut c_void,
            size:usize,previous:*mut c_void,returned:*mut usize)->i32;
        fn DeleteProcThreadAttributeList(list:*mut c_void);
        fn CreateProcessW(application:*const u16,command:*mut u16,process_attr:*mut c_void,
            thread_attr:*mut c_void,inherit:i32,flags:u32,environment:*mut c_void,
            directory:*const u16,startup:*mut StartupInfo,info:*mut ProcessInfo)->i32;
        fn ResumeThread(thread:Handle)->u32;
        fn TerminateProcess(process:Handle,exit:u32)->i32;
        fn GetPriorityClass(process:Handle)->u32;
        fn SetPriorityClass(process:Handle,class:u32)->i32;
    }
    #[link(name="kernel32")]
    extern "system"{fn GetCurrentThread()->Handle;fn SetThreadPriority(thread:Handle,priority:i32)->i32;}
    // The supervising thread while a unit runs: it only looks and sleeps. As an ordinary thread on a busy
    // computer it waited whole time slices, and the unit ran past its limit (measured 2026-12-22: looks up to
    // 209 ms apart instead of 10, and 1.0 to 1.6 s to give way instead of 0.5).
    struct Watching;
    impl Watching{
        fn start()->Option<Self>{(unsafe{SetThreadPriority(GetCurrentThread(),15)}!=0).then_some(Self)}
    }
    impl Drop for Watching{fn drop(&mut self){unsafe{SetThreadPriority(GetCurrentThread(),0);}}}
    const IDLE_CLASS:u32=0x0000_0040;
    const HIGH_CLASS:u32=0x0000_0080;
    struct Attributes(Vec<usize>);
    impl Attributes {
        fn ptr(&mut self)->*mut c_void { self.0.as_mut_ptr().cast() }
        fn new()->io::Result<Self>{
            let mut bytes=0usize;
            unsafe{InitializeProcThreadAttributeList(ptr::null_mut(),1,0,&mut bytes);}
            if bytes==0||bytes>65536{return Err(invalid());}
            let mut buf=vec![0usize;bytes.div_ceil(size_of::<usize>())];
            if unsafe{InitializeProcThreadAttributeList(buf.as_mut_ptr().cast(),1,0,&mut bytes)}==0{
                return Err(io::Error::last_os_error());
            }
            Ok(Self(buf))
        }
    }
    impl Drop for Attributes {fn drop(&mut self){unsafe{DeleteProcThreadAttributeList(self.ptr());}}}
    fn wide(p:&std::ffi::OsStr)->io::Result<Vec<u16>>{
        use std::os::windows::ffi::OsStrExt;
        let mut w=p.encode_wide().collect::<Vec<_>>();
        if w.is_empty()||w.contains(&0){return Err(invalid());}
        w.push(0);Ok(w)
    }
    // Own the only Job handle and original process/thread handles together.
    // Error/drop kills the private job. Never return positive stop evidence
    // from creation failure; uncertain outcomes stay durably fenced.
    struct SuspendedWorker {job:JobGuard,process:OwnedHandle,thread:OwnedHandle}
    impl SuspendedWorker {
        // SAFETY BOUNDARY: private, trusted fixture image/arguments only.
        // A production caller needs immutable installer-owned image
        // verification, a persisted admission, and independently proven caps.
        fn create(job:JobGuard,image:&std::path::Path,mut command:Vec<u16>,
                  mut environment:Vec<u16>)->io::Result<Self>{
            if !image.is_absolute()||command.last()!=Some(&0)||
                environment.len()<2||environment[environment.len()-2..]!=[0,0]{
                return Err(invalid());
            }
            // Inherited by the child: a program that cannot be loaded ends at
            // once instead of waiting behind a system message box nobody sees.
            #[link(name="kernel32")]
            extern "system"{fn SetErrorMode(mode:u32)->u32;}
            unsafe{SetErrorMode(0x8003);}
            let app=wide(image.as_os_str())?;
            let cwd=wide(image.parent().ok_or_else(invalid)?.as_os_str())?;
            let mut attrs=Attributes::new()?;
            let mut raw_job=job.0.as_raw_handle();
            // ProcThreadAttributeValue(13, FALSE, TRUE, FALSE)
            const JOB_LIST:usize=0x0002000d;
            if unsafe{UpdateProcThreadAttribute(attrs.ptr(),0,JOB_LIST,
                (&mut raw_job as *mut Handle).cast(),size_of::<Handle>(),ptr::null_mut(),ptr::null_mut())}==0{
                return Err(io::Error::last_os_error());
            }
            let mut startup:StartupInfoEx=unsafe{std::mem::zeroed()};
            startup.base.cb=size_of::<StartupInfoEx>() as u32;
            startup.attributes=attrs.ptr();
            let mut info:ProcessInfo=unsafe{std::mem::zeroed()};
            // EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED |
            // CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS.
            // Avoid a new console/console host at worker startup; do not
            // combine DETACHED_PROCESS and CREATE_NO_WINDOW.
            // IDLE_PRIORITY_CLASS from birth: the unit never competes with the owner (design 4B.1).
            let flags=0x00080000|0x00000004|0x00000400|0x00000008|IDLE_CLASS;
            if unsafe{CreateProcessW(app.as_ptr(),command.as_mut_ptr(),ptr::null_mut(),ptr::null_mut(),0,
                flags,environment.as_mut_ptr().cast(),cwd.as_ptr(),&mut startup.base,&mut info)}==0{
                return Err(io::Error::last_os_error());
            }
            let process=unsafe{OwnedHandle::from_raw_handle(info.process)};
            let thread=unsafe{OwnedHandle::from_raw_handle(info.thread)};
            let mut member=0;
            let checked=unsafe{IsProcessInJob(process.as_raw_handle(),job.0.as_raw_handle(),&mut member)}!=0&&member!=0&&
                unsafe{GetPriorityClass(process.as_raw_handle())}==IDLE_CLASS;
            if !checked {
                // Never resume a process without verified birth containment and idle priority.
                unsafe{TerminateProcess(process.as_raw_handle(),1);}
                return Err(invalid());
            }
            let a=job.accounting()?;
            if a.total_processes!=1||a.active_processes!=1{return Err(invalid());}
            Ok(Self{job,process,thread})
        }
        fn resume(&self)->io::Result<()>{
            if unsafe{ResumeThread(self.thread.as_raw_handle())}!=1{return Err(invalid());}
            Ok(())
        }
        // A thread ends itself when it is next scheduled. At idle priority, with every processor busy, that turn
        // may not come for seconds: the unit gets one just before it is told to stop. A failed raise changes
        // nothing: the stop still goes out and the caller still needs the reap as proof.
        fn request_stop(&self)->io::Result<()>{
            unsafe{SetPriorityClass(self.process.as_raw_handle(),HIGH_CLASS);}
            self.job.request_stop()
        }
        fn wait(&self,ms:u32)->io::Result<bool>{
            match unsafe{WaitForSingleObject(self.process.as_raw_handle(),ms)}{
                0=>Ok(true),258=>Ok(false),_=>Err(io::Error::last_os_error()),
            }
        }
        // Internal bounded execution of an already-contained, suspended
        // trusted fixed image. No caller may infer enforced capacity from
        // this monitor. A missed observation or failed stop is uncertain.
        fn run_guarded(self,reserved:u64,wall_ms:u64,digest:[u8;32],
            mut safe:impl FnMut()->bool)->CpuWorkerResult{
            let Some(stop)=stop_at_cpu_us(reserved)else{return CpuWorkerResult::Uncertain;};
            self.run_with_envelope(reserved,stop,wall_ms,digest,None,|_,_|safe())
        }
        // The qualified path checks actual elapsed time including accounting
        // read and exact reap. Any exceeded envelope is fenced even when the
        // worker exited. No unconditional overshoot guarantee. `safe` also
        // receives the job's CPU time so far, where the owner watch looks.
        fn run_with_envelope(self,reserved:u64,stop:u64,wall_ms:u64,digest:[u8;32],
            qualification:Option<CpuQualification>,mut safe:impl FnMut(bool,u64)->bool)->CpuWorkerResult{
            if stop>=reserved||stop==0{return CpuWorkerResult::Uncertain;}
            let within=|since:std::time::Instant|qualification.map_or(true,|q|
                since.elapsed().as_micros()<=u128::from(q.observe_stop_us));
            let rate_ok=|job:&JobGuard|qualification.map_or(true,|q|job.rate_matches(q));
            if !(1..=60_000).contains(&wall_ms)||digest==[0;32]{return CpuWorkerResult::Uncertain;}
            let limit:ExtendedLimit=match self.job.query(EXTENDED_LIMIT){
                Ok(v)=>v,Err(_)=>return CpuWorkerResult::Uncertain
            };
            if limit.basic.flags!=(FLAGS|JOB_TIME)||limit.basic.per_job_user_time!=stop as i64*10{
                return CpuWorkerResult::Uncertain;
            }
            let end=std::time::Instant::now()+std::time::Duration::from_millis(wall_ms);
            if !rate_ok(&self.job){return CpuWorkerResult::Uncertain;}
            // true is exclusively the pre-resume launch gate.
            if !safe(true,0){
                crate::stage::at("job.not_permitted_to_start");
                if self.request_stop().is_err()||!matches!(self.wait(2000),Ok(true)){
                    return CpuWorkerResult::Uncertain;
                }
                return self.finish(None,reserved);
            }
            // Not raised = not started: the limits were measured with it.
            let Some(_watching)=Watching::start()else{return CpuWorkerResult::Uncertain;};
            let mut last_observed=std::time::Instant::now();
            if self.resume().is_err(){return CpuWorkerResult::Uncertain;}
            let resumed=std::time::Instant::now();
            let mut last_used=0;
            loop{
                if !within(last_observed)||!rate_ok(&self.job){
                    let _=self.request_stop();return CpuWorkerResult::Uncertain;
                }
                match self.wait(0){
                    Ok(true)=>{
                        let in_time=std::time::Instant::now()<end;
                        let accepted=in_time&&safe(false,last_used);
                        if !accepted{crate::stage::at(if in_time{"job.done_but_no_longer_permitted"}else{"job.done_too_late"});}
                        let result=self.finish(accepted.then_some(digest),reserved);
                        return if within(last_observed){result}else{CpuWorkerResult::Uncertain};
                    }
                    Ok(false)=>{},
                    Err(_)=>return CpuWorkerResult::Uncertain,
                }
                let sampled_at=std::time::Instant::now();
                let a=match self.job.accounting(){Ok(a)=>a,Err(_)=>return CpuWorkerResult::Uncertain};
                if a.total_processes!=1||a.active_processes>1{return CpuWorkerResult::Uncertain;}
                let Some(used)=combined_cpu_us(a)else{return CpuWorkerResult::Uncertain;};
                if used<last_used||!within(last_observed){
                    let _=self.request_stop();return CpuWorkerResult::Uncertain;
                }
                last_used=used;
                let why=if used>=stop{Some("cpu_limit")}else if std::time::Instant::now()>=end{Some("wall_limit")}
                    else if !safe(false,used){Some("no_longer_permitted")}else{None};
                if let Some(why)=why{
                    crate::stage::at(&format!("job.stopped {why} used_us={used} ran_ms={} active={} rate={:?} by {}",resumed.elapsed().as_millis(),a.active_processes,qualification.map(|q|q.rate_basis_points),crate::stage::last()));
                    if self.request_stop().is_err()&&!matches!(self.wait(0),Ok(true)){
                        return CpuWorkerResult::Uncertain;
                    }
                    if !matches!(self.wait(2000),Ok(true)){return CpuWorkerResult::Uncertain;}
                    let result=self.finish(None,reserved);
                    return if within(last_observed){result}else{CpuWorkerResult::Uncertain};
                }
                last_observed=sampled_at;
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        // Consume the original process/thread handles only after verified
        // membership, signal and exit code. The job stays alive for drain.
        // No PID reopen, no inference from mere TerminateJobObject success.
        fn finish(self,digest:Option<[u8;32]>,reserved_cpu_us:u64)->CpuWorkerResult{
            let raw=self.process.as_raw_handle();
            let mut member=0;let mut exit=0;
            if unsafe{IsProcessInJob(raw,self.job.0.as_raw_handle(),&mut member)}==0||member==0||
                !matches!(self.wait(0),Ok(true))||
                unsafe{GetExitCodeProcess(raw,&mut exit)}==0{return CpuWorkerResult::Uncertain;}
            let Self{job,process,thread}=self;
            drop(thread);drop(process);
            let a=match job.drain(){
                Ok(a)=>a,
                Err(_e)=>{
                    #[cfg(test)] eprintln!("job drain failed: {_e}");
                    return CpuWorkerResult::Uncertain;
                }
            };
            #[cfg(test)] eprintln!("job drained: total={} active={}",a.total_processes,a.active_processes);
            if exit!=0&&digest.is_some(){crate::stage::at(&format!("job.exit code={exit} used_100ns={}",a.user_100ns+a.kernel_100ns));}
            // Deliberately retain the single-process invariant. If an
            // unexpected or rejected child ever joined, no completion proof.
            complete(a,true,exit==0,digest,reserved_cpu_us)
        }
    }

    // Check actual topology, unnested host, empty Job and configured limits
    // before any remote claim. This is not a new qualification measurement.
    pub(crate) fn preflight_qualified(memory:u64,reserved:u64,q:CpuQualification,now:u64)->bool{
        let Some(stop)=q.stop_at(reserved,now)else{return false;};
        let Ok(job)=JobGuard::qualified(memory,stop,q)else{return false;};
        job.rate_matches(q)&&job.accounting().is_ok_and(|a|a.total_processes==0&&a.active_processes==0)
    }
    // A pinned release image and its directory handles stay alive for the
    // entire invocation. Numeric arguments only; no mission text, shell,
    // inherited handles or environment. Candidate path, NOT hard-cap proof.
    pub(crate) fn run_fixed_candidate(image:crate::device::windows_fixed_image::PinnedFixedImage,
        reserved:u64,wall_ms:u64,memory:u64,q:CpuQualification,now:u64,mut safe:impl FnMut(bool,u64)->bool)->CpuWorkerResult{
        use std::os::windows::ffi::OsStrExt;
        let Some(stop)=q.stop_at(reserved,now)else{return CpuWorkerResult::ProvenStopped;};
        if !(1..=60_000).contains(&wall_ms)||!safe(true,0){return CpuWorkerResult::ProvenStopped;}
        let path=image.path().as_os_str().encode_wide().collect::<Vec<_>>();
        if path.is_empty()||path.contains(&0)||path.contains(&34){crate::stage::at("job.path");return CpuWorkerResult::ProvenStopped;}
        let mut command=vec![34u16];command.extend(path);
        command.extend(format!("\" --aegis-fixed-v1 {stop} {wall_ms}").encode_utf16());command.push(0);
        // SystemRoot is obtained from the OS, not inherited from the agent.
        #[link(name="kernel32")]
        extern "system"{fn GetSystemWindowsDirectoryW(buffer:*mut u16,size:u32)->u32;}
        let mut root=[0u16;32768];
        let n=unsafe{GetSystemWindowsDirectoryW(root.as_mut_ptr(),root.len() as u32)} as usize;
        if n==0||n>=root.len()||root[..n].contains(&0){return CpuWorkerResult::ProvenStopped;}
        let mut env="SystemRoot=".encode_utf16().collect::<Vec<_>>();env.extend_from_slice(&root[..n]);env.extend([0,0]);
        let digest=match crate::device::windows_fixed_image::sha256(crate::worker_contract::fixed_artifact().as_bytes()){
            Ok(v)=>v,Err(_)=>return CpuWorkerResult::ProvenStopped
        };
        let job=match JobGuard::qualified(memory,stop,q){Ok(v)=>v,Err(e)=>{crate::stage::at(&format!("job.limits {:?}",e.raw_os_error()));return CpuWorkerResult::ProvenStopped}};
        let worker=match SuspendedWorker::create(job,image.path(),command,env){
            Ok(v)=>v,Err(_)=>return CpuWorkerResult::Uncertain
        };
        let result=worker.run_with_envelope(reserved,stop,wall_ms,digest,Some(q),safe);
        drop(image);
        result
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        // Separate, explicitly selected fixture process. No credential,
        // external executable, network, shell or mission activity.
        #[test] fn isolated_process_fixture(){
            assert_eq!(std::hint::black_box(20u64)+22,42);
        }
        fn fixture()->SuspendedWorker{
            fixture_in(JobGuard::new(128*1024*1024).unwrap())
        }
        fn fixture_in(job:JobGuard)->SuspendedWorker{
            use std::os::windows::ffi::OsStrExt;
            let image=std::env::current_exe().unwrap();
            let path=image.as_os_str().encode_wide().collect::<Vec<_>>();
            assert!(!path.contains(&34)&&!path.contains(&0));
            let mut command=vec![34u16];command.extend(path);
            command.extend("\" --exact windows_job::native::tests::isolated_process_fixture".encode_utf16());command.push(0);
            // Do not inherit the runner's environment. Only SystemRoot is
            // copied for Windows loader compatibility, no tokens or secrets.
            let root=std::env::var_os("SystemRoot").unwrap();
            let mut env="SystemRoot=".encode_utf16().collect::<Vec<_>>();
            env.extend(root.encode_wide());env.extend([0,0]);
            SuspendedWorker::create(job,&image,command,env).unwrap()
        }
        #[test] fn actual_process_born_in_job_and_drained(){
            let child=fixture();
            assert!(!child.wait(0).unwrap());
            child.resume().unwrap();
            assert!(child.wait(10_000).unwrap());
            let mut exit=1;
            assert_ne!(unsafe{GetExitCodeProcess(child.process.as_raw_handle(),&mut exit)},0);
            assert_eq!(exit,0);
            // No result digest or budget authority: never claim Completed.
            assert!(matches!(child.finish(None,1_000_000),CpuWorkerResult::ProvenStopped));
        }
        #[test] fn actual_suspended_process_can_be_stopped_without_resuming(){
            let child=fixture();
            child.job.request_stop().unwrap();
            assert!(child.wait(10_000).unwrap());
            assert!(matches!(child.finish(None,1_000_000),CpuWorkerResult::ProvenStopped));
        }
        #[test] fn guarded_monitor_denies_before_resume_and_proves_stop(){
            let worker=fixture_in(JobGuard::guarded(128*1024*1024,2_000_000).unwrap());
            assert!(matches!(worker.run_guarded(2_000_000,5000,[1;32],||false),
                CpuWorkerResult::ProvenStopped));
        }
        #[test] fn guarded_monitor_runs_only_contained_fixture(){
            let worker=fixture_in(JobGuard::guarded(128*1024*1024,2_000_000).unwrap());
            let result=worker.run_guarded(2_000_000,5000,[1;32],||true);
            assert!(matches!(result,CpuWorkerResult::Completed{..}|CpuWorkerResult::ProvenStopped));
        }
        #[test] fn guarded_job_has_user_time_limit_before_birth(){
            assert!(JobGuard::guarded(128*1024*1024,1_999_999).is_err());
            let job=JobGuard::guarded(128*1024*1024,2_000_000).unwrap();
            let limit:ExtendedLimit=job.query(EXTENDED_LIMIT).unwrap();
            assert_eq!(limit.basic.flags,FLAGS|JOB_TIME);
            assert_eq!(limit.basic.per_job_user_time,10_000_000);
            assert_eq!(job.accounting().unwrap().total_processes,0);
        }
        #[test] fn empty_job_has_verified_limits_and_no_execution() {
            assert!(JobGuard::new(0).is_err());
            let job=JobGuard::new(64*1024*1024).unwrap();
            let a=job.accounting().unwrap();
            assert_eq!((a.total_processes,a.active_processes),(0,0));
            assert!(matches!(complete(a,false,false,None,1000),CpuWorkerResult::Uncertain));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn drained()->Accounting{Accounting{user_100ns:11,kernel_100ns:12,total_processes:1,active_processes:0}}
    #[test] fn exact_drained_usage_rounds_up_and_includes_kernel(){
        assert!(matches!(complete(drained(),true,true,Some([1;32]),3),
            CpuWorkerResult::Completed{used_cpu_us:3,..}));
    }
    #[test] fn unknown_process_or_job_never_proves_stop(){
        for a in [Accounting{active_processes:1,..drained()},Accounting{total_processes:0,..drained()},
            Accounting{total_processes:2,..drained()},Accounting{user_100ns:-1,..drained()},
            Accounting{kernel_100ns:-1,..drained()}] {
            assert!(matches!(complete(a,true,true,Some([1;32]),3),CpuWorkerResult::Uncertain));
        }
        assert!(matches!(complete(drained(),false,true,Some([1;32]),3),CpuWorkerResult::Uncertain));
    }
    #[test] fn qualification_margin_uses_full_cpu_count_not_nominal_poll(){
        let q=CpuQualification{rate_basis_points:1000,processors:8,observe_stop_us:200_000,
            burst_accounting_us:300_000,measured_at_ms:100,expires_at_ms:200};
        assert_eq!(q.margin_us(),Some(1_900_000));
        assert_eq!(q.stop_at(3_000_000,150),Some(1_100_000));
        assert_eq!(q.stop_at(2_000_000,150),None);
        assert_eq!(q.stop_at(3_000_000,200),None);
        assert_eq!(CpuQualification{processors:0,..q}.stop_at(3_000_000,150),None);
        assert_eq!(CpuQualification{rate_basis_points:0,..q}.stop_at(3_000_000,150),None);
        assert_eq!(CpuQualification{observe_stop_us:u64::MAX,..q}.stop_at(3_000_000,150),None);
    }
    #[test] fn over_budget_even_after_reap_requires_reconciliation(){
        for cap in [0,2,JSON_SAFE_MAX+1]{
            assert!(matches!(complete(drained(),true,true,Some([1;32]),cap),CpuWorkerResult::Uncertain));
        }
        assert_eq!(stop_at_cpu_us(1_999_999),None);
        assert_eq!(stop_at_cpu_us(2_000_000),Some(1_000_000));
        assert_eq!(stop_at_cpu_us(JSON_SAFE_MAX+1),None);
    }
    #[test] fn stopped_without_valid_result_does_not_return_candidate(){
        for (exit,digest,cap) in [(false,Some([1;32]),3),(true,None,3),
            (true,Some([0;32]),3)] {
            assert!(matches!(complete(drained(),true,exit,digest,cap),CpuWorkerResult::ProvenStopped));
        }
        assert!(matches!(complete(Accounting{user_100ns:0,kernel_100ns:0,..drained()},true,true,Some([1;32]),3),
            CpuWorkerResult::ProvenStopped));
    }
}

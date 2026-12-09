//! Windows job containment primitive for the existing fixed worker contract.
//! Not a launcher, scheduler, grant or hard cumulative CPU-time enforcement.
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
    let Some(ticks) = (a.user_100ns as u64).checked_add(a.kernel_100ns as u64) else {
        return CpuWorkerResult::Uncertain;
    };
    // Round up, never underreport measured consumption. Zero usage is not a
    // valid candidate. An invalid result does not refund the durable charge.
    let used = ticks / 10 + u64::from(ticks % 10 != 0);
    if exit_ok && used > 0 && used <= reserved_cpu_us && reserved_cpu_us <= JSON_SAFE_MAX {
        if let Some(digest) = digest.filter(|d| *d != [0;32]) {
            return CpuWorkerResult::Completed { digest, used_cpu_us: used };
        }
    }
    CpuWorkerResult::ProvenStopped
}

#[cfg(windows)]
pub(crate) mod native {
    use super::*;
    use std::{ffi::c_void, io, mem::size_of, os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle}, ptr};
    type Handle = *mut c_void;
    const ACTIVE_PROCESS: u32 = 0x00000008;
    const PROCESS_MEMORY: u32 = 0x00000100;
    const JOB_MEMORY: u32 = 0x00000200;
    const KILL_ON_JOB_CLOSE: u32 = 0x00002000;
    const FLAGS: u32 = ACTIVE_PROCESS | PROCESS_MEMORY | JOB_MEMORY | KILL_ON_JOB_CLOSE;
    const BASIC_ACCOUNTING: i32 = 1;
    const EXTENDED_LIMIT: i32 = 9;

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
            let memory = usize::try_from(memory_bytes).map_err(|_|invalid())?;
            if memory == 0 || memory_bytes > JSON_SAFE_MAX { return Err(invalid()); }
            // Null security attributes -> non-inheritable, null name -> new anonymous job.
            let raw = unsafe { CreateJobObjectW(ptr::null_mut(),ptr::null()) };
            if raw.is_null() { return Err(io::Error::last_os_error()); }
            let job = Self(unsafe { OwnedHandle::from_raw_handle(raw) });
            let limit = ExtendedLimit { basic: BasicLimit { flags: FLAGS, active_process_limit: 1, ..Default::default() },
                process_memory_limit: memory, job_memory_limit: memory, ..Default::default() };
            if unsafe { SetInformationJobObject(job.0.as_raw_handle(),EXTENDED_LIMIT,
                (&limit as *const ExtendedLimit).cast(),size_of::<ExtendedLimit>() as u32) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let actual: ExtendedLimit = job.query(EXTENDED_LIMIT)?;
            if actual.basic.flags != FLAGS || actual.basic.active_process_limit != 1 ||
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
        // No PID lookup; the caller holds the original process handle.
        // Digest must already be independently verified by the fixed provider.
        pub(crate) fn completion(&self,process:BorrowedHandle<'_>,digest:Option<[u8;32]>,
            reserved_cpu_us:u64)->CpuWorkerResult {
            let raw=process.as_raw_handle();
            let mut member=0;
            if unsafe { IsProcessInJob(raw,self.0.as_raw_handle(),&mut member) } == 0 || member==0 ||
                unsafe { WaitForSingleObject(raw,0) } != 0 {
                return CpuWorkerResult::Uncertain;
            }
            let Ok(a)=self.accounting() else { return CpuWorkerResult::Uncertain; };
            let mut exit=0;
            if unsafe { GetExitCodeProcess(raw,&mut exit) } == 0 { return CpuWorkerResult::Uncertain; }
            complete(a,true,exit==0,digest,reserved_cpu_us)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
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
    #[test] fn stopped_without_valid_result_does_not_return_candidate(){
        for (exit,digest,cap) in [(false,Some([1;32]),3),(true,None,3),
            (true,Some([0;32]),3),(true,Some([1;32]),2),(true,Some([1;32]),JSON_SAFE_MAX+1)] {
            assert!(matches!(complete(drained(),true,exit,digest,cap),CpuWorkerResult::ProvenStopped));
        }
        assert!(matches!(complete(Accounting{user_100ns:0,kernel_100ns:0,..drained()},true,true,Some([1;32]),3),
            CpuWorkerResult::ProvenStopped));
    }
}

//! aegis-node Windows CPU qualification measurement, method windows-job-object/v2.
//!
//! One standalone file: `rustc --edition 2021 -O qualify_cpu.rs` on Windows. std and
//! Windows system DLLs only, no crates, no network, no registry or service writes.
//! It prints ONE JSON line: an aegis.node.qualification_report/v1 Report, the exact
//! struct connect_adapter/src/node_qualification.rs reads. derive() there judges five
//! such lines; this tool judges nothing and grants no authority.
//!
//! Per report: stop trials (a child in a job with a CPU-time limit is stopped by
//! TerminateJobObject; observe_stop_us includes the poll period; burst accounting),
//! a rate readback, 12 paired foreground runs at 1 thread and at half the processors
//! (one arm runs a unit: this exe --spin 1 at IDLE priority in the same job limits),
//! 4 noise pairs with no unit, and 4 yield trials (ordinary load on every processor;
//! the unit must give the processors back).
//!
//! Exit: 0 = a report was printed (completed may be false), 2 = a setup or API failure
//! (stderr names the call and GetLastError), 3 = this process already lives in a Job.
//! No child outlives the tool: every Job is dropped on every path, and
//! KILL_ON_JOB_CLOSE ends whatever is still inside.
#![cfg_attr(not(windows), allow(dead_code))]
use std::fmt::Display;

pub const REPORT_SCHEMA: &str = "aegis.node.qualification_report/v1";
const METHOD: &str = "windows-job-object/v2";
/// One scheduler accounting tick: a job's CPU time can pass its limit by this much per thread.
pub const TICK_US: u64 = 15_625;
/// Length each foreground run is scaled to.
const RUN_US: u64 = 250_000;

/// What this tool prints. Field names and types are the connect_adapter Report's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub build_manifest_sha256: String,
    pub host_id: String,
    pub processors: u32,
    pub rate_bp: u32,
    pub os_build: String,
    pub measured_at_ms: u64,
    pub completed: bool,
    pub limit_enforced: bool,
    pub observe_stop_us: u64,
    pub burst_accounting_us: u64,
    pub slowdown_one_thread_bp: Vec<i32>,
    pub slowdown_half_threads_bp: Vec<i32>,
    pub noise_bp: Vec<i32>,
    pub yield_ms: Vec<u32>,
}

impl Report {
    pub fn json(&self) -> String {
        format!(
            "{{\"schema\":\"{}\",\"platform\":\"windows\",\"build_manifest_sha256\":\"{}\",\
\"method\":\"{}\",\"host_id\":\"{}\",\"processors\":{},\"rate_bp\":{},\"os_build\":\"{}\",\"measured_at_ms\":{},\
\"completed\":{},\"limit_enforced\":{},\"observe_stop_us\":{},\"burst_accounting_us\":{},\
\"slowdown_one_thread_bp\":{},\"slowdown_half_threads_bp\":{},\"noise_bp\":{},\"yield_ms\":{}}}",
            REPORT_SCHEMA, self.build_manifest_sha256, METHOD, self.host_id, self.processors,
            self.rate_bp, self.os_build, self.measured_at_ms, self.completed, self.limit_enforced,
            self.observe_stop_us, self.burst_accounting_us, list(&self.slowdown_one_thread_bp),
            list(&self.slowdown_half_threads_bp), list(&self.noise_bp), list(&self.yield_ms))
    }
}

/// A JSON array of plain numbers.
pub fn list<T: Display>(values: &[T]) -> String {
    let items: Vec<String> = values.iter().map(|v| v.to_string()).collect();
    format!("[{}]", items.join(","))
}

/// Slowdown of the run with a unit against the run without one, in basis points.
/// None when the run without a unit took no time.
pub fn slowdown_bp(alone_us: u64, with_us: u64) -> Option<i32> {
    if alone_us == 0 {
        return None;
    }
    let bp = (with_us as f64 - alone_us as f64) * 10_000.0 / alone_us as f64;
    Some(bp.round().clamp(-1_000_000.0, 1_000_000.0) as i32)
}

/// The iteration count that makes a run last RUN_US, from one timed run.
pub fn scale_iterations(n: u64, us: u64) -> u64 {
    ((u128::from(n) * u128::from(RUN_US)) / u128::from(us.max(1))).max(1) as u64
}

/// Which arm of a pair runs first: 0 = without a unit, 1 = with a unit.
pub fn arm_order(bits: u64) -> [usize; 2] {
    if bits & 1 == 1 { [1, 0] } else { [0, 1] }
}

/// xorshift64: a state that starts non-zero never reaches zero.
pub fn xorshift(state: u64) -> u64 {
    let mut x = state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    x
}

/// Machine-wide busy time and this job's CPU, in 100 ns ticks, at one instant.
/// `kernel` from GetSystemTimes includes idle time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    pub idle: u64,
    pub kernel: u64,
    pub user: u64,
    pub job: u64,
}

/// Busy time outside the job between two samples, in microseconds.
pub fn other_busy_us(a: Sample, b: Sample) -> u64 {
    let busy = |s: Sample| (s.kernel + s.user).saturating_sub(s.idle);
    let total = busy(b).saturating_sub(busy(a));
    let job = b.job.saturating_sub(a.job);
    total.saturating_sub(job) / 10
}

/// True when `other_us` is above processors / share_den of the interval.
/// share_den 4 = a quarter of the processors, 2 = half.
pub fn exceeds(other_us: u64, wall_us: u64, processors: u32, share_den: u64) -> bool {
    u128::from(other_us) * u128::from(share_den) > u128::from(wall_us) * u128::from(processors)
}

/// A child that used no more than its job limit plus one accounting tick per thread.
pub fn limit_held(user_us: u64, limit_us: u64, threads: u64) -> bool {
    user_us <= limit_us.saturating_add(threads.saturating_mul(TICK_US))
}

/// Stop time as the report defines it: the worst poll gap plus the worst stop latency.
pub fn observe_stop_us(poll_gap_us: u64, observe_us: u64) -> u64 {
    poll_gap_us.saturating_add(observe_us).max(1)
}

pub fn os_build_text(major: u32, minor: u32, build: u32) -> String {
    format!("{major}.{minor}.{build}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slowdown_is_basis_points_against_the_run_without_a_unit() {
        assert_eq!(slowdown_bp(1_000, 1_000), Some(0));
        assert_eq!(slowdown_bp(1_000, 1_100), Some(1_000));
        assert_eq!(slowdown_bp(1_000, 900), Some(-1_000));
        assert_eq!(slowdown_bp(250_000, 250_050), Some(2));
        assert_eq!(slowdown_bp(1_000, 1_001), Some(10));
        assert_eq!(slowdown_bp(0, 5), None);
    }

    #[test]
    fn iterations_scale_to_the_run_length() {
        assert_eq!(scale_iterations(1_000, 50_000), 5_000);
        assert_eq!(scale_iterations(1, 1_000_000_000), 1);
    }

    #[test]
    fn both_arm_orders_occur() {
        assert_eq!(arm_order(0), [0, 1]);
        assert_eq!(arm_order(1), [1, 0]);
        assert_eq!(arm_order(6), [0, 1]);
        assert_eq!(arm_order(7), [1, 0]);
    }

    #[test]
    fn the_random_state_never_reaches_zero() {
        let mut x = 1u64;
        for _ in 0..10_000 {
            x = xorshift(x);
            assert_ne!(x, 0);
        }
    }

    #[test]
    fn busy_time_outside_the_job_is_system_busy_minus_job_cpu() {
        let zero = Sample { idle: 0, kernel: 0, user: 0, job: 0 };
        let all = Sample { idle: 1_000, kernel: 2_000, user: 3_000, job: 4_000 };
        assert_eq!(other_busy_us(zero, all), 0);
        let job_used = Sample { job: 1_000, ..all };
        assert_eq!(other_busy_us(zero, job_used), 300);
        let idle_only = Sample { idle: 10_000, kernel: 10_000, user: 0, job: 0 };
        assert_eq!(other_busy_us(zero, idle_only), 0);
    }

    #[test]
    fn half_and_quarter_shares_are_strict() {
        assert!(!exceeds(300, 1_000, 4, 2));
        assert!(exceeds(3_000, 1_000, 4, 2));
        assert!(!exceeds(1_000, 1_000, 4, 4));
        assert!(exceeds(1_001, 1_000, 4, 4));
    }

    #[test]
    fn one_accounting_tick_per_thread_is_the_known_burst() {
        assert!(limit_held(1_000_000 + 4 * TICK_US, 1_000_000, 4));
        assert!(!limit_held(1_000_000 + 4 * TICK_US + 1, 1_000_000, 4));
    }

    #[test]
    fn stop_time_includes_the_poll_gap() {
        assert_eq!(observe_stop_us(20_000, 5_000), 25_000);
        assert_eq!(observe_stop_us(0, 0), 1);
    }

    #[test]
    fn os_build_is_major_minor_build() {
        assert_eq!(os_build_text(10, 0, 22631), "10.0.22631");
        assert_eq!(list(&[1, -2]), "[1,-2]");
        assert_eq!(list::<u32>(&[]), "[]");
    }

    #[test]
    fn the_report_line_has_exactly_the_connect_adapter_fields() {
        let r = Report {
            build_manifest_sha256: "a".repeat(64),
            host_id: "b".repeat(64),
            processors: 4,
            rate_bp: 5000,
            os_build: "10.0.22631".into(),
            measured_at_ms: 1_000,
            completed: true,
            limit_enforced: true,
            observe_stop_us: 2,
            burst_accounting_us: 3,
            slowdown_one_thread_bp: vec![1, -2],
            slowdown_half_threads_bp: vec![],
            noise_bp: vec![4],
            yield_ms: vec![500],
        };
        let json = r.json();
        assert!(json.starts_with("{\"schema\":\"aegis.node.qualification_report/v1\",\"platform\":\"windows\""));
        assert_eq!(json.matches("\":").count(), 17);
        assert!(json.contains("\"method\":\"windows-job-object/v2\""));
        assert!(json.contains("\"slowdown_one_thread_bp\":[1,-2],\"slowdown_half_threads_bp\":[]"));
        assert!(json.ends_with("\"noise_bp\":[4],\"yield_ms\":[500]}"));
    }
}

#[cfg(windows)]
fn main() {
    win::main()
}

#[cfg(not(windows))]
fn main() {
    eprintln!("qualify_cpu measures Windows only");
    std::process::exit(2)
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::c_void;
    use std::io::{self, Read};
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::{Path, PathBuf};
    use std::process::exit;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread::{Builder, JoinHandle};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    type Handle = *mut c_void;
    const JOB_TIME: u32 = 0x0000_0004;
    const ACTIVE_PROCESS: u32 = 0x0000_0008;
    const PROCESS_MEMORY: u32 = 0x0000_0100;
    const JOB_MEMORY: u32 = 0x0000_0200;
    const KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    // The product's limit set; only the memory value is this tool's choice.
    const FLAGS: u32 = ACTIVE_PROCESS | PROCESS_MEMORY | JOB_MEMORY | KILL_ON_JOB_CLOSE;
    const BASIC_ACCOUNTING: i32 = 1;
    const EXTENDED_LIMIT: i32 = 9;
    const CPU_RATE_CONTROL: i32 = 15;
    const CPU_RATE_ENABLE_HARD_CAP: u32 = 0x1 | 0x4;
    const JOB_MEMORY_BYTES: u64 = 128 * 1024 * 1024;
    const CREATE_SUSPENDED: u32 = 0x0000_0004;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const NORMAL_CLASS: u32 = 0x0000_0020;
    const IDLE_CLASS: u32 = 0x0000_0040;
    const HIGH_CLASS: u32 = 0x0000_0080;
    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_TIMEOUT: u32 = 258;
    const RATE_WINDOW: Duration = Duration::from_secs(3);
    const CHILD_SECONDS: u64 = 30;
    const SPIN_MAX_THREADS: usize = 96;
    const REAP_MS: u32 = 2_000;
    const MAX_MANIFEST: u64 = 64 * 1024 * 1024;
    // One 15.6 ms scheduler quantum plus slack: a child that stops this far below
    // its limit died early instead of tripping the limit.
    const QUANTUM_US: u64 = 20_000;
    const PAIRS: usize = 12;
    const NOISE_PAIRS: usize = 4;
    const YIELD_TRIALS: usize = 4;
    const UNIT_SETTLE_MS: u64 = 50;
    const GAP_MS: u64 = 20;
    const QUIET_MS: u64 = 1_000;
    const YIELD_POLL_MS: u64 = 250;
    const YIELD_GUARD_MS: u64 = 5_000;
    // A report must finish in under 60 s: foreground, noise and yield work stop at
    // this bound, and stop trials at the --budget-s bound.
    const REPORT_LIMIT_S: u64 = 50;
    const USAGE: &str = "usage: qualify_cpu --build-manifest PATH [--rate BP] [--trials T] \
[--limit US] [--poll-us US] [--budget-s S]";

    #[repr(C)]
    #[derive(Default)]
    struct CpuRate { flags: u32, rate: u32 }

    #[allow(dead_code)] // layout only
    #[repr(C)]
    #[derive(Default)]
    struct BasicLimit {
        per_process_user_time: i64, per_job_user_time: i64, flags: u32,
        min_working_set: usize, max_working_set: usize, active_process_limit: u32,
        affinity: usize, priority_class: u32, scheduling_class: u32,
    }

    #[allow(dead_code)] // layout only
    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_ops: u64, write_ops: u64, other_ops: u64,
        read_bytes: u64, write_bytes: u64, other_bytes: u64,
    }

    #[allow(dead_code)] // layout only
    #[repr(C)]
    #[derive(Default)]
    struct ExtendedLimit {
        basic: BasicLimit, io: IoCounters, process_memory_limit: usize,
        job_memory_limit: usize, peak_process_memory: usize, peak_job_memory: usize,
    }

    #[allow(dead_code)] // layout only
    #[repr(C)]
    #[derive(Default)]
    struct BasicAccounting {
        total_user_time: i64, total_kernel_time: i64, period_user_time: i64,
        period_kernel_time: i64, total_page_faults: u32, total_processes: u32,
        active_processes: u32, total_terminated_processes: u32,
    }

    #[allow(dead_code)] // layout only
    #[repr(C)]
    struct StartupInfo {
        cb: u32, reserved: *mut u16, desktop: *mut u16, title: *mut u16,
        x: u32, y: u32, x_size: u32, y_size: u32, x_chars: u32, y_chars: u32,
        fill: u32, flags: u32, show: u16, reserved2_len: u16, reserved2: *mut u8,
        stdin: Handle, stdout: Handle, stderr: Handle,
    }

    #[allow(dead_code)] // layout only
    #[repr(C)]
    struct ProcessInfo { process: Handle, thread: Handle, pid: u32, tid: u32 }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct FileTime { low: u32, high: u32 }

    impl FileTime {
        fn ticks(self) -> u64 {
            (u64::from(self.high) << 32) | u64::from(self.low)
        }
    }

    #[allow(dead_code)] // layout only
    #[repr(C)]
    struct OsVersion {
        size: u32, major: u32, minor: u32, build: u32, platform: u32, csd: [u16; 128],
    }

    // Compile-time layout checks for the 64-bit Windows ABI this tool targets.
    #[cfg(target_pointer_width = "64")]
    const _: () = {
        assert!(size_of::<CpuRate>() == 8);
        assert!(size_of::<BasicLimit>() == 64);
        assert!(size_of::<IoCounters>() == 48);
        assert!(size_of::<ExtendedLimit>() == 144);
        assert!(size_of::<BasicAccounting>() == 48);
        assert!(size_of::<StartupInfo>() == 104);
        assert!(size_of::<ProcessInfo>() == 24);
        assert!(size_of::<FileTime>() == 8);
        assert!(size_of::<OsVersion>() == 276);
    };

    #[link(name = "kernel32")]
    extern "system" {
        fn GetActiveProcessorGroupCount() -> u16;
        fn GetActiveProcessorCount(group: u16) -> u32;
        fn GetCurrentProcess() -> Handle;
        fn IsProcessInJob(process: Handle, job: Handle, result: *mut i32) -> i32;
        fn CreateJobObjectW(attributes: *mut c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(job: Handle, class: i32, data: *const c_void, len: u32) -> i32;
        fn QueryInformationJobObject(job: Handle, class: i32, data: *mut c_void, len: u32,
            returned: *mut u32) -> i32;
        fn TerminateJobObject(job: Handle, code: u32) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn CreateProcessW(application: *const u16, command: *mut u16, process_attr: *mut c_void,
            thread_attr: *mut c_void, inherit: i32, flags: u32, environment: *mut c_void,
            directory: *const u16, startup: *mut StartupInfo, info: *mut ProcessInfo) -> i32;
        fn ResumeThread(thread: Handle) -> u32;
        fn TerminateProcess(process: Handle, code: u32) -> i32;
        fn GetExitCodeProcess(process: Handle, code: *mut u32) -> i32;
        fn GetPriorityClass(process: Handle) -> u32;
        fn SetPriorityClass(process: Handle, class: u32) -> i32;
        fn GetCurrentThread() -> Handle;
        fn SetThreadPriority(thread: Handle, priority: i32) -> i32;
        fn WaitForSingleObject(handle: Handle, ms: u32) -> u32;
        fn GetSystemTimes(idle: *mut FileTime, kernel: *mut FileTime, user: *mut FileTime) -> i32;
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn RtlGetVersion(info: *mut OsVersion) -> i32;
    }

    // Native SHA256 through CNG. The hashed bytes are always read from a named file.
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptOpenAlgorithmProvider(out: *mut Handle, id: *const u16, implementation: *const u16,
            flags: u32) -> i32;
        fn BCryptHash(algorithm: Handle, secret: *const u8, secret_len: u32, input: *const u8,
            input_len: u32, output: *mut u8, output_len: u32) -> i32;
        fn BCryptCloseAlgorithmProvider(algorithm: Handle, flags: u32) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn RegGetValueW(key: Handle, subkey: *const u16, value: *const u16, flags: u32,
            kind: *mut u32, data: *mut c_void, len: *mut u32) -> i32;
    }

    // GetLastError is read immediately after the failing call, before any other
    // Win32 call, so the reported code belongs to the named call.
    fn last(call: &str) -> io::Error {
        io::Error::new(io::ErrorKind::Other, format!("{}: {}", call, io::Error::last_os_error()))
    }
    fn bad(message: impl Into<String>) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, message.into())
    }
    /// The measurement could not finish in time. The report says completed=false.
    fn unfinished(message: impl Into<String>) -> io::Error {
        io::Error::new(io::ErrorKind::TimedOut, message.into())
    }

    fn ticks_us(ticks: i64) -> io::Result<u64> {
        let v = u64::try_from(ticks).map_err(|_| bad("negative job accounting"))?;
        Ok(v / 10 + u64::from(v % 10 != 0))
    }

    fn limit_ticks(limit_us: u64) -> io::Result<i64> {
        limit_us.checked_mul(10).and_then(|v| i64::try_from(v).ok())
            .ok_or_else(|| bad(format!("limit {limit_us} us does not fit 100 ns ticks")))
    }

    #[derive(Clone, Copy)]
    struct Account { user: i64, kernel: i64, total: u32, active: u32 }

    fn used_us(a: Account) -> io::Result<u64> {
        ticks_us(a.user)?.checked_add(ticks_us(a.kernel)?)
            .ok_or_else(|| bad("job accounting overflow"))
    }

    fn effective_bp(used_us: u64, wall_us: u64, processors: u32) -> io::Result<u64> {
        let den = wall_us.checked_mul(u64::from(processors)).filter(|d| *d > 0)
            .ok_or_else(|| bad("empty rate window"))?;
        let rounded = (u128::from(used_us) * 10_000 + u128::from(den) / 2) / u128::from(den);
        u64::try_from(rounded).map_err(|_| bad("effective rate overflow"))
    }

    // Dropping the last handle closes the job; KILL_ON_JOB_CLOSE then ends any child
    // still inside, so no error path can leave a unit or a spinner running.
    struct Job { handle: OwnedHandle, rate_ok: bool }

    impl Job {
        fn create(rate: u32, limit_us: u64) -> io::Result<Self> {
            let ticks = limit_ticks(limit_us)?;
            let raw = unsafe { CreateJobObjectW(ptr::null_mut(), ptr::null()) };
            if raw.is_null() { return Err(last("CreateJobObjectW")); }
            let mut job = Self { handle: unsafe { OwnedHandle::from_raw_handle(raw) }, rate_ok: false };
            let memory = JOB_MEMORY_BYTES as usize;
            // Set before any child exists: the product never changes a time limit
            // after birth, because that would reset the accounting baseline.
            let limit = ExtendedLimit {
                basic: BasicLimit { per_job_user_time: ticks, flags: FLAGS | JOB_TIME,
                    active_process_limit: 1, ..Default::default() },
                process_memory_limit: memory, job_memory_limit: memory, ..Default::default() };
            let size = size_of::<ExtendedLimit>() as u32;
            if unsafe { SetInformationJobObject(job.raw(), EXTENDED_LIMIT,
                (&limit as *const ExtendedLimit).cast(), size) } == 0 {
                return Err(last("SetInformationJobObject(EXTENDED_LIMIT)"));
            }
            let got: ExtendedLimit = job.query(EXTENDED_LIMIT)?;
            if got.basic.flags != FLAGS | JOB_TIME || got.basic.active_process_limit != 1
                || got.basic.per_job_user_time != ticks || got.job_memory_limit != memory {
                return Err(bad("job limit readback does not match what was set"));
            }
            let want = CpuRate { flags: CPU_RATE_ENABLE_HARD_CAP, rate };
            if unsafe { SetInformationJobObject(job.raw(), CPU_RATE_CONTROL,
                (&want as *const CpuRate).cast(), size_of::<CpuRate>() as u32) } == 0 {
                return Err(last("SetInformationJobObject(CPU_RATE_CONTROL)"));
            }
            // A readback that differs is not an error here: it is a limit that was not
            // enforced, so the report says limit_enforced=false.
            let got: CpuRate = job.query(CPU_RATE_CONTROL)?;
            job.rate_ok = got.flags == CPU_RATE_ENABLE_HARD_CAP && got.rate == rate;
            Ok(job)
        }
        fn raw(&self) -> Handle { self.handle.as_raw_handle() }
        fn query<T: Default>(&self, class: i32) -> io::Result<T> {
            let mut data = T::default();
            let len = size_of::<T>() as u32;
            let mut returned = 0u32;
            if unsafe { QueryInformationJobObject(self.raw(), class,
                (&mut data as *mut T).cast(), len, &mut returned) } == 0 {
                return Err(last("QueryInformationJobObject"));
            }
            if returned != len {
                return Err(bad(format!("class {class} returned {returned} of {len} bytes")));
            }
            Ok(data)
        }
        fn rate(&self) -> io::Result<CpuRate> { self.query(CPU_RATE_CONTROL) }
        fn accounting(&self) -> io::Result<Account> {
            let raw: BasicAccounting = self.query(BASIC_ACCOUNTING)?;
            Ok(Account { user: raw.total_user_time, kernel: raw.total_kernel_time,
                total: raw.total_processes, active: raw.active_processes })
        }
        /// The job's total CPU time in 100 ns ticks.
        fn cpu_ticks(&self) -> io::Result<u64> {
            let a = self.accounting()?;
            u64::try_from(a.user).ok()
                .and_then(|u| u64::try_from(a.kernel).ok().and_then(|k| u.checked_add(k)))
                .ok_or_else(|| bad("negative job accounting"))
        }
        fn stop(&self) -> io::Result<()> {
            if unsafe { TerminateJobObject(self.raw(), 1) } == 0 {
                return Err(last("TerminateJobObject"));
            }
            Ok(())
        }
        // Terminal accounting is only final once ActiveProcesses reaches 0, which
        // needs our process handle closed first (see Child::reap).
        fn drain(&self) -> io::Result<Account> {
            let deadline = Instant::now() + Duration::from_millis(u64::from(REAP_MS));
            loop {
                let a = self.accounting()?;
                if a.active == 0 { return Ok(a); }
                if Instant::now() >= deadline {
                    return Err(unfinished(format!("job not drained: total={} active={}", a.total, a.active)));
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }

    struct Child(OwnedHandle);

    impl Child {
        /// `class` is the priority class set at creation: NORMAL_CLASS or IDLE_CLASS.
        fn spawn(job: &Job, exe: &Path, threads: usize, class: u32) -> io::Result<Self> {
            let mut application: Vec<u16> = exe.as_os_str().encode_wide().collect();
            if application.is_empty() || application.contains(&0) {
                return Err(bad("empty or NUL-containing executable path"));
            }
            let mut command = vec![34u16];
            command.extend_from_slice(&application);
            command.extend(format!("\" --spin {threads} {CHILD_SECONDS}").encode_utf16());
            command.push(0);
            application.push(0);
            let mut startup: StartupInfo = unsafe { zeroed() };
            startup.cb = size_of::<StartupInfo>() as u32;
            let mut info: ProcessInfo = unsafe { zeroed() };
            if unsafe { CreateProcessW(application.as_ptr(), command.as_mut_ptr(),
                ptr::null_mut(), ptr::null_mut(), 0, CREATE_SUSPENDED | DETACHED_PROCESS | class,
                ptr::null_mut(), ptr::null(), &mut startup, &mut info) } == 0 {
                return Err(last("CreateProcessW"));
            }
            let process = unsafe { OwnedHandle::from_raw_handle(info.process) };
            let thread = unsafe { OwnedHandle::from_raw_handle(info.thread) };
            // Before attach the child belongs to no job, so KILL_ON_JOB_CLOSE
            // cannot reap it: kill it explicitly instead of leaking a suspended
            // process that nothing can reach.
            if let Err(error) = Self::attach(job, &process, &thread, class) {
                unsafe { TerminateProcess(process.as_raw_handle(), 1); }
                return Err(error);
            }
            Ok(Self(process))
        }
        fn attach(job: &Job, process: &OwnedHandle, thread: &OwnedHandle, class: u32) -> io::Result<()> {
            if unsafe { AssignProcessToJobObject(job.raw(), process.as_raw_handle()) } == 0 {
                return Err(last("AssignProcessToJobObject"));
            }
            let mut member = 0;
            if unsafe { IsProcessInJob(process.as_raw_handle(), job.raw(), &mut member) } == 0 {
                return Err(last("IsProcessInJob(child)"));
            }
            if member == 0 { return Err(bad("child is not in the job after assign")); }
            let a = job.accounting()?;
            if a.total != 1 || a.active != 1 {
                return Err(bad(format!("child accounting total={} active={}", a.total, a.active)));
            }
            // The child is still suspended: the priority class is checked before
            // the first instruction runs.
            let got = unsafe { GetPriorityClass(process.as_raw_handle()) };
            if got != class {
                return Err(bad(format!("priority class readback {got:#x} is not {class:#x}")));
            }
            let previous = unsafe { ResumeThread(thread.as_raw_handle()) };
            if previous != 1 {
                return Err(bad(format!("ResumeThread returned {previous}, expected 1")));
            }
            Ok(())
        }
        fn signalled(&self) -> io::Result<bool> {
            match unsafe { WaitForSingleObject(self.0.as_raw_handle(), 0) } {
                WAIT_OBJECT_0 => Ok(true),
                WAIT_TIMEOUT => Ok(false),
                _ => Err(last("WaitForSingleObject(0)")),
            }
        }
        fn wait(&self, ms: u32) -> io::Result<bool> {
            match unsafe { WaitForSingleObject(self.0.as_raw_handle(), ms) } {
                WAIT_OBJECT_0 => Ok(true),
                WAIT_TIMEOUT => Ok(false),
                _ => Err(last("WaitForSingleObject")),
            }
        }
        fn exit_code(&self) -> io::Result<u32> {
            let mut code = 0u32;
            if unsafe { GetExitCodeProcess(self.0.as_raw_handle(), &mut code) } == 0 {
                return Err(last("GetExitCodeProcess"));
            }
            Ok(code)
        }
        // Wait for the signalled process, read its exit code for the diagnostics,
        // then drop our handle so the job can settle to ActiveProcesses == 0
        // before the terminal accounting read.
        fn reap(self) -> io::Result<u32> {
            if !self.wait(REAP_MS)? {
                return Err(unfinished("child did not stop after TerminateJobObject"));
            }
            self.exit_code()
        }
    }

    /// The watching thread, for as long as it only looks and sleeps: with every processor busy an ordinary thread
    /// waits whole time slices for each look. The app's supervisor does the same while a unit runs.
    struct Watching;
    impl Watching {
        fn start() -> io::Result<Self> {
            const TIME_CRITICAL: i32 = 15;
            if unsafe { SetThreadPriority(GetCurrentThread(), TIME_CRITICAL) } == 0 { return Err(last("SetThreadPriority")); }
            Ok(Self)
        }
    }
    impl Drop for Watching { fn drop(&mut self) { unsafe { SetThreadPriority(GetCurrentThread(), 0); } } }

    /// One unit: this exe --spin 1 at IDLE priority inside its own job.
    struct Unit { job: Job, child: Child }

    impl Unit {
        fn start(ctx: &mut Ctx) -> io::Result<Self> {
            let limit = ctx.args.limit_us;
            let job = ctx.job(limit)?;
            let child = Child::spawn(&job, &ctx.exe, 1, IDLE_CLASS)?;
            std::thread::sleep(Duration::from_millis(UNIT_SETTLE_MS));
            Ok(Self { job, child })
        }
        /// Ends the unit. Returns whether it was still running (not ended by its own limit).
        fn end(self) -> io::Result<bool> {
            let Self { job, child } = self;
            let alive = !child.signalled()?;
            // A thread ends itself when it is next scheduled. At idle priority on a computer whose processors are
            // all busy that turn may not come for seconds, so the unit gets one before it is told to stop.
            if alive && unsafe { SetPriorityClass(child.0.as_raw_handle(), HIGH_CLASS) } == 0 && !child.signalled()? {
                return Err(last("SetPriorityClass"));
            }
            job.stop()?;
            child.reap()?;
            job.drain()?;
            Ok(alive)
        }
    }

    /// Ordinary-priority threads that keep every processor busy until dropped.
    struct Load { stop: Arc<AtomicBool>, threads: Vec<JoinHandle<()>> }

    impl Load {
        fn start(count: u32) -> io::Result<Self> {
            let mut load = Self { stop: Arc::new(AtomicBool::new(false)), threads: Vec::new() };
            for _ in 0..count {
                let stop = Arc::clone(&load.stop);
                load.threads.push(Builder::new().spawn(move || {
                    while !stop.load(Ordering::Relaxed) { work(100_000); }
                })?);
            }
            Ok(load)
        }
    }

    impl Drop for Load {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            for handle in self.threads.drain(..) {
                let _ = handle.join();
            }
        }
    }

    /// One foreground unit of work: a dependent integer chain that the optimiser cannot fold.
    fn work(n: u64) {
        let mut x: u64 = std::hint::black_box(7);
        for _ in 0..n {
            x = std::hint::black_box(x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(3));
        }
        std::hint::black_box(x);
    }

    /// Runs `threads` copies of `work(n)` at once and returns the wall time in microseconds.
    fn work_us(threads: usize, n: u64) -> io::Result<u64> {
        let started = Instant::now();
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            handles.push(Builder::new().spawn(move || work(n))?);
        }
        for handle in handles {
            let _ = handle.join();
        }
        Ok(started.elapsed().as_micros() as u64)
    }

    fn calibrate() -> io::Result<u64> {
        let mut n = 1_000_000u64;
        loop {
            let us = work_us(1, n)?;
            if us >= 50_000 { return Ok(scale_iterations(n, us)); }
            if n >= 1 << 40 { return Err(bad("calibration did not reach 50 ms")); }
            n *= 4;
        }
    }

    /// Machine-wide busy time and this job's CPU (`job` is `None` for the machine alone).
    fn sample(job: Option<&Job>) -> io::Result<Sample> {
        let (mut idle, mut kernel, mut user) = (FileTime::default(), FileTime::default(), FileTime::default());
        if unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } == 0 {
            return Err(last("GetSystemTimes"));
        }
        let job = match job {
            Some(j) => j.cpu_ticks()?,
            None => 0,
        };
        Ok(Sample { idle: idle.ticks(), kernel: kernel.ticks(), user: user.ticks(), job })
    }

    struct Ctx {
        args: Args,
        exe: PathBuf,
        processors: u32,
        threads: usize,
        half: usize,
        n: u64,
        enforced: bool,
        rng: u64,
        stop_deadline: Instant,
        hard_deadline: Instant,
    }

    impl Ctx {
        fn job(&mut self, limit_us: u64) -> io::Result<Job> {
            let job = Job::create(self.args.rate_bp, limit_us)?;
            self.enforced &= job.rate_ok;
            Ok(job)
        }

        fn coin(&mut self) -> u64 {
            self.rng = xorshift(self.rng);
            self.rng
        }

        fn check_time(&self) -> io::Result<()> {
            if Instant::now() >= self.hard_deadline {
                return Err(unfinished("the report reached its 50 s time limit"));
            }
            Ok(())
        }

        /// Other work must not use more than a quarter of the processors over the second before the start.
        fn quiet(&self) -> io::Result<bool> {
            let before = sample(None)?;
            let started = Instant::now();
            std::thread::sleep(Duration::from_millis(QUIET_MS));
            let after = sample(None)?;
            let wall_us = started.elapsed().as_micros() as u64;
            Ok(!exceeds(other_busy_us(before, after), wall_us, self.processors, 4))
        }

        fn phases(&mut self, r: &mut Report) -> io::Result<()> {
            if !self.quiet()? {
                return Err(unfinished("the computer was too busy before the start: \
other work used more than a quarter of the processors"));
            }
            self.n = calibrate()?;
            self.rate_phase()?;
            let half = self.half;
            for _ in 0..PAIRS {
                r.slowdown_one_thread_bp.push(self.pair(1, true)?);
                r.slowdown_half_threads_bp.push(self.pair(half, true)?);
            }
            eprintln!("PHASE foreground one_thread_bp={} half_threads_bp={}",
                list(&r.slowdown_one_thread_bp), list(&r.slowdown_half_threads_bp));
            for _ in 0..NOISE_PAIRS {
                r.noise_bp.push(self.pair(1, false)?);
            }
            eprintln!("PHASE noise bp={}", list(&r.noise_bp));
            for _ in 0..YIELD_TRIALS {
                r.yield_ms.push(self.yield_trial()?);
            }
            eprintln!("PHASE yield ms={}", list(&r.yield_ms));
            let (observe, burst) = self.stop_trials()?;
            r.observe_stop_us = observe;
            r.burst_accounting_us = burst;
            Ok(())
        }

        /// One paired run: the two arms in random order. `unit` puts a unit in the second arm.
        fn pair(&mut self, threads: usize, unit: bool) -> io::Result<i32> {
            let bits = self.coin();
            let mut us = [0u64; 2];
            for arm in arm_order(bits) {
                us[arm] = self.arm(threads, unit && arm == 1)?;
            }
            slowdown_bp(us[0], us[1]).ok_or_else(|| unfinished("a foreground run took no time"))
        }

        fn arm(&mut self, threads: usize, unit: bool) -> io::Result<u64> {
            self.check_time()?;
            let held = if unit { Some(Unit::start(self)?) } else { None };
            std::thread::sleep(Duration::from_millis(GAP_MS));
            let us = work_us(threads, self.n)?;
            if let Some(held) = held {
                if !held.end()? {
                    return Err(unfinished("the unit ended before the run finished"));
                }
            }
            Ok(us)
        }

        /// Ordinary load on every processor, with a unit running. Two checks in a row
        /// where the rest of the machine used over half the processors end the unit.
        fn yield_trial(&mut self) -> io::Result<u32> {
            self.check_time()?;
            let unit = Unit::start(self)?;
            let mut prev = sample(Some(&unit.job))?;
            let t0 = Instant::now();
            let mut prev_at = t0;
            let load = Load::start(self.processors)?;
            let watching = Watching::start()?;
            let mut over = 0u32;
            loop {
                std::thread::sleep(Duration::from_millis(YIELD_POLL_MS));
                let now = Instant::now();
                let cur = sample(Some(&unit.job))?;
                let wall_us = now.duration_since(prev_at).as_micros() as u64;
                let other = other_busy_us(prev, cur);
                over = if exceeds(other, wall_us, self.processors, 2) { over + 1 } else { 0 };
                prev = cur;
                prev_at = now;
                if over >= 2 || now.duration_since(t0) >= Duration::from_millis(YIELD_GUARD_MS) {
                    break;
                }
            }
            let seen_ms = t0.elapsed().as_millis();
            unit.end()?;
            let yield_ms = t0.elapsed().as_millis();
            eprintln!("PHASE yield_trial seen_ms={seen_ms} ended_ms={yield_ms}");
            drop(watching);
            drop(load);
            Ok(u32::try_from(yield_ms).unwrap_or(u32::MAX))
        }

        fn rate_phase(&mut self) -> io::Result<()> {
            let processors = self.processors;
            let limit = u64::from(processors).saturating_mul(6_000_000).max(self.args.limit_us);
            let job = self.job(limit)?;
            let readback = job.rate()?;
            let child = Child::spawn(&job, &self.exe, self.threads, NORMAL_CLASS)?;
            let start = Instant::now();
            let window_end = start + RATE_WINDOW;
            loop {
                let left = window_end.saturating_duration_since(Instant::now());
                if left.is_zero() { break; }
                std::thread::sleep(left.min(Duration::from_millis(20)));
                if child.signalled()? {
                    return Err(unfinished(format!("child exited inside the 3 s rate window (exit {})",
                        child.exit_code()?)));
                }
            }
            let account = job.accounting()?;
            let wall_us = start.elapsed().as_micros() as u64;
            let effective = effective_bp(used_us(account)?, wall_us, processors)?;
            job.stop()?;
            child.reap()?;
            let settled = job.drain()?;
            eprintln!("PHASE rate set_bp={} readback_bp={} effective_bp={effective} \
rate_ok={} raw_used_us={} wall_us={wall_us} settled_user_us={} settled_kernel_us={}",
                self.args.rate_bp, readback.rate, job.rate_ok, used_us(account)?,
                ticks_us(settled.user)?, ticks_us(settled.kernel)?);
            Ok(())
        }

        fn trial_guard(&self) -> Instant {
            // A trial needs limit_us of user CPU inside a job capped at rate_bp of the
            // machine. Allow three times that plus 2 s, never less than 5 s, never past the budget.
            let expected = u128::from(self.args.limit_us) * 10_000
                / (u128::from(self.args.rate_bp) * u128::from(self.processors.max(1)));
            let slack = (expected * 3).min(120_000_000) as u64 + 2_000_000;
            (Instant::now() + Duration::from_micros(slack.max(5_000_000))).min(self.stop_deadline)
        }

        /// Stop trials until the count or the budget is reached. Returns (observe_stop_us, burst_accounting_us).
        fn stop_trials(&mut self) -> io::Result<(u64, u64)> {
            let _watching = Watching::start()?;
            let (mut gap, mut observe, mut burst, mut done) = (0u64, 0u64, 0u64, 0usize);
            let mut last_wall = Duration::ZERO;
            while done < self.args.trials {
                let now = Instant::now();
                if now >= self.stop_deadline || (done > 0 && now + last_wall > self.stop_deadline) {
                    break;
                }
                let Some(t) = self.trial()? else { break };
                last_wall = Duration::from_micros(t.wall_us);
                gap = gap.max(t.gap_us);
                observe = observe.max(t.observe_us);
                burst = burst.max(t.burst_us);
                done += 1;
            }
            if done == 0 {
                return Err(unfinished("no stop trial fit the budget"));
            }
            eprintln!("PHASE stop trials={done} planned={} limit_us={} poll_us={} observe_us_max={observe} \
poll_gap_us_max={gap} burst_us_max={burst}", self.args.trials, self.args.limit_us, self.args.poll_us);
            Ok((observe_stop_us(gap, observe), burst))
        }

        /// One stop trial: a child spins until the job limit stops it, then the job is stopped.
        /// None = the budget ended before this trial could reach its limit.
        fn trial(&mut self) -> io::Result<Option<Trial>> {
            let started = Instant::now();
            let limit = self.args.limit_us;
            let want = limit_ticks(limit)?;
            let job = self.job(limit)?;
            let child = Child::spawn(&job, &self.exe, self.threads, NORMAL_CLASS)?;
            let guard = self.trial_guard();
            let mut prev: Option<Instant> = None;
            let mut gap_us = 0u64;
            let sampled = loop {
                let sampled = Instant::now();
                if let Some(p) = prev {
                    gap_us = gap_us.max(sampled.duration_since(p).as_micros() as u64);
                }
                prev = Some(sampled);
                let account = job.accounting()?;
                let exited = child.signalled()?;
                if exited || account.user >= want {
                    break sampled;
                }
                if Instant::now() >= guard {
                    let _ = job.stop();
                    if Instant::now() >= self.stop_deadline {
                        return Ok(None);
                    }
                    return Err(unfinished(format!("trial: limit not reached within the guard \
(user_100ns={})", account.user)));
                }
                if self.args.poll_us > 0 {
                    std::thread::sleep(Duration::from_micros(self.args.poll_us));
                } else {
                    std::hint::spin_loop();
                }
            };
            job.stop()?;
            let exit = child.reap()?;
            let drained = job.drain()?;
            let observe_us = sampled.elapsed().as_micros() as u64;
            let user_us = ticks_us(drained.user)?;
            if drained.total != 1 {
                return Err(unfinished(format!("job total_processes={} not 1", drained.total)));
            }
            // A child that died below the limit (thread or memory failure) would record
            // a fake burst; that trial did not finish.
            if user_us.saturating_add(QUANTUM_US) < limit {
                return Err(unfinished(format!("{user_us} us of user time at exit (exit {exit}) is below \
limit {limit}: the child stopped early")));
            }
            if !limit_held(user_us, limit, self.threads as u64) {
                self.enforced = false;
            }
            Ok(Some(Trial { observe_us, burst_us: user_us.saturating_sub(limit), gap_us,
                wall_us: started.elapsed().as_micros() as u64 }))
        }
    }

    struct Trial { observe_us: u64, burst_us: u64, gap_us: u64, wall_us: u64 }

    /// The current time as a Unix millisecond stamp.
    fn now_ms() -> io::Result<u64> {
        let ms = SystemTime::now().duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64).unwrap_or(0);
        if ms == 0 { return Err(bad("system clock is before the Unix epoch")); }
        Ok(ms)
    }

    fn seed() -> u64 {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64).unwrap_or(1);
        nanos | 1
    }

    fn number<T: std::str::FromStr>(text: &str, name: &str) -> Result<T, String> {
        text.parse::<T>().map_err(|_| format!("{name}: not a number: {text}"))
    }

    fn value<'a>(argv: &'a [String], at: usize, name: &str) -> Result<&'a str, String> {
        argv.get(at).map(String::as_str).ok_or_else(|| format!("{name} needs a value"))
    }

    struct Args {
        rate_bp: u32,
        trials: usize,
        limit_us: u64,
        poll_us: u64,
        budget_s: u64,
        manifest: PathBuf,
    }

    fn parse(argv: &[String]) -> Result<Args, String> {
        let (mut rate_bp, mut trials, mut limit_us, mut poll_us, mut budget_s) =
            (5_000u32, 12usize, 1_000_000u64, 10_000u64, 45u64);
        let mut manifest: Option<PathBuf> = None;
        let mut index = 1;
        while index < argv.len() {
            let name = argv[index].as_str();
            match name {
                "--rate" => rate_bp = number(value(argv, index + 1, name)?, name)?,
                "--trials" => trials = number(value(argv, index + 1, name)?, name)?,
                "--limit" => limit_us = number(value(argv, index + 1, name)?, name)?,
                "--poll-us" => poll_us = number(value(argv, index + 1, name)?, name)?,
                "--budget-s" => budget_s = number(value(argv, index + 1, name)?, name)?,
                "--build-manifest" => manifest = Some(PathBuf::from(value(argv, index + 1, name)?)),
                "--help" | "-h" => return Err(USAGE.into()),
                other => return Err(format!("unknown argument {other}\n{USAGE}")),
            }
            index += 2;
        }
        let manifest = manifest.ok_or_else(|| format!("--build-manifest PATH is required\n{USAGE}"))?;
        if !(1..=10_000).contains(&rate_bp) {
            return Err("--rate must be 1..=10000 basis points".into());
        }
        if trials == 0 || trials > 100_000 {
            return Err("--trials must be 1..=100000".into());
        }
        if !(100_000..=1_000_000_000_000).contains(&limit_us) {
            return Err("--limit must be 100000..=1000000000000 us".into());
        }
        if poll_us > 100_000 {
            return Err("--poll-us must be 0..=100000 (0 = dense poll)".into());
        }
        if !(10..=50).contains(&budget_s) {
            return Err("--budget-s must be 10..=50 (a report must finish in under 60 s)".into());
        }
        Ok(Args { rate_bp, trials, limit_us, poll_us, budget_s, manifest })
    }

    fn in_job() -> io::Result<bool> {
        let mut member = 0;
        if unsafe { IsProcessInJob(GetCurrentProcess(), ptr::null_mut(), &mut member) } == 0 {
            return Err(last("IsProcessInJob(self)"));
        }
        Ok(member != 0)
    }

    /// Native SHA256 of the exact bytes of the build manifest file.
    fn manifest_sha256(path: &Path) -> io::Result<String> {
        let file = std::fs::File::open(path)
            .map_err(|e| bad(format!("build manifest {}: {e}", path.display())))?;
        let size = file.metadata()?.len();
        if size == 0 || size > MAX_MANIFEST {
            return Err(bad("build manifest must be 1 byte to 64 MiB"));
        }
        let mut bytes = Vec::new();
        file.take(MAX_MANIFEST + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != size {
            return Err(bad("build manifest changed while it was read"));
        }
        sha256(&bytes)
    }

    fn os_build() -> io::Result<String> {
        let mut info: OsVersion = unsafe { zeroed() };
        info.size = size_of::<OsVersion>() as u32;
        if unsafe { RtlGetVersion(&mut info) } != 0 {
            return Err(bad("RtlGetVersion failed"));
        }
        Ok(os_build_text(info.major, info.minor, info.build))
    }

    fn sha256(bytes: &[u8]) -> io::Result<String> {
        let len = u32::try_from(bytes.len()).map_err(|_| bad("SHA256 input too large"))?;
        let name: [u16; 7] = [83, 72, 65, 50, 53, 54, 0];
        let mut alg = ptr::null_mut();
        if unsafe { BCryptOpenAlgorithmProvider(&mut alg, name.as_ptr(), ptr::null(), 0) } != 0 || alg.is_null() {
            return Err(bad("SHA256 provider unavailable"));
        }
        let mut digest = [0u8; 32];
        let rc = unsafe { BCryptHash(alg, ptr::null(), 0, bytes.as_ptr(), len, digest.as_mut_ptr(), 32) };
        let close = unsafe { BCryptCloseAlgorithmProvider(alg, 0) };
        if rc != 0 || close != 0 {
            return Err(bad("SHA256 failed"));
        }
        Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
    }

    // Pseudonymous local host correlation only, not a credential or hardware
    // attestation. Do not log the raw machine GUID or computer name.
    fn host_id() -> io::Result<String> {
        let sub: Vec<u16> = "SOFTWARE\\Microsoft\\Cryptography".encode_utf16().chain(Some(0)).collect();
        let name: Vec<u16> = "MachineGuid".encode_utf16().chain(Some(0)).collect();
        let mut buf = [0u16; 80];
        let mut bytes = (buf.len() * 2) as u32;
        let mut kind = 0u32;
        let hklm = 0x8000_0002u32 as i32 as isize as Handle;
        let rc = unsafe { RegGetValueW(hklm, sub.as_ptr(), name.as_ptr(), 0x0001_0002,
            &mut kind, buf.as_mut_ptr().cast(), &mut bytes) };
        if rc != 0 || kind != 1 || bytes < 2 || bytes % 2 != 0 || bytes as usize > buf.len() * 2 {
            return Err(bad("host identity unavailable"));
        }
        let n = bytes as usize / 2;
        if buf[n - 1] != 0 { return Err(bad("invalid host identity")); }
        let guid = String::from_utf16(&buf[..n - 1]).map_err(|_| bad("invalid host identity"))?
            .to_ascii_lowercase();
        let shaped = guid.len() == 36 && guid.bytes().enumerate()
            .all(|(i, b)| if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() });
        if !shaped || guid == "00000000-0000-0000-0000-000000000000" {
            return Err(bad("invalid host identity"));
        }
        sha256(format!("aegis.windows.cpu-qualification.host.v1:{guid}").as_bytes())
    }

    fn measure(args: Args) -> io::Result<Report> {
        let started = Instant::now();
        let groups = unsafe { GetActiveProcessorGroupCount() };
        if groups != 1 {
            return Err(bad(format!("GetActiveProcessorGroupCount={groups}: one group is required")));
        }
        let processors = unsafe { GetActiveProcessorCount(0) };
        if processors == 0 { return Err(last("GetActiveProcessorCount")); }
        let mut report = Report {
            build_manifest_sha256: manifest_sha256(&args.manifest)?,
            host_id: host_id()?,
            processors,
            rate_bp: args.rate_bp,
            os_build: os_build()?,
            measured_at_ms: 0,
            completed: true,
            limit_enforced: true,
            observe_stop_us: 0,
            burst_accounting_us: 0,
            slowdown_one_thread_bp: Vec::new(),
            slowdown_half_threads_bp: Vec::new(),
            noise_bp: Vec::new(),
            yield_ms: Vec::new(),
        };
        let budget = Duration::from_secs(args.budget_s);
        let mut ctx = Ctx {
            exe: std::env::current_exe().map_err(|e| bad(format!("current_exe: {e}")))?,
            processors,
            threads: (processors as usize).clamp(1, SPIN_MAX_THREADS),
            half: (processors as usize / 2).max(1),
            n: 0,
            enforced: true,
            rng: seed(),
            stop_deadline: started + budget,
            hard_deadline: started + Duration::from_secs(REPORT_LIMIT_S),
            args,
        };
        match ctx.phases(&mut report) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                report.completed = false;
                eprintln!("PHASE unfinished {e}");
            }
            Err(e) => return Err(e),
        }
        report.limit_enforced = ctx.enforced;
        report.measured_at_ms = now_ms()?;
        eprintln!("PHASE done completed={} limit_enforced={} secs={:.1}", report.completed,
            report.limit_enforced, started.elapsed().as_secs_f64());
        Ok(report)
    }

    // The measured child: a user-mode busy loop, one thread per processor, all
    // inside the single process the job's ActiveProcessLimit allows. It stops on
    // its own after CHILD_SECONDS so no spin can outlive a broken parent; the job
    // kill is the real bound.
    fn spin_child(argv: &[String]) -> io::Result<()> {
        let at = argv.iter().position(|arg| arg == "--spin").ok_or_else(|| bad("--spin"))?;
        let number_arg = |offset: usize| -> Option<u64> {
            argv.get(at + offset).and_then(|v| v.parse::<u64>().ok())
        };
        let threads = number_arg(1).unwrap_or(1).clamp(1, SPIN_MAX_THREADS as u64) as usize;
        let seconds = number_arg(2).unwrap_or(CHILD_SECONDS).clamp(1, 120);
        let end = Instant::now() + Duration::from_secs(seconds);
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            handles.push(Builder::new().stack_size(256 * 1024).spawn(move || {
                let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
                while Instant::now() < end {
                    for _ in 0..4_096 {
                        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                    }
                    std::hint::black_box(state);
                }
            }).map_err(|e| bad(format!("spawn spin thread: {e}")))?);
        }
        for handle in handles {
            let _ = handle.join();
        }
        Ok(())
    }

    pub fn main() {
        let argv: Vec<String> = std::env::args().collect();
        if argv.iter().skip(1).any(|arg| arg == "--spin") {
            if let Err(error) = spin_child(&argv) {
                eprintln!("SPIN FAIL {error}");
                exit(2);
            }
            return;
        }
        let args = match parse(&argv) {
            Ok(args) => args,
            Err(error) => {
                eprintln!("{error}");
                exit(2);
            }
        };
        match in_job() {
            Ok(false) => {}
            Ok(true) => {
                eprintln!("PHASE topology unnested=false exit=3");
                exit(3);
            }
            Err(error) => {
                eprintln!("FAIL {error}");
                exit(2);
            }
        }
        match measure(args) {
            Ok(report) => println!("{}", report.json()),
            Err(error) => {
                eprintln!("FAIL {error}");
                exit(2);
            }
        }
    }
}

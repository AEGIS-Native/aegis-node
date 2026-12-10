//! aegis-node Windows CPU qualification measurement (TASK-INFRA.STAFF.82).
//!
//! One standalone file: `rustc --edition 2021 -O qualify_cpu.rs`. std only,
//! kernel32 FFI in the style of src/windows_job.rs, no crates, no network, no
//! registry/service writes. Reads only its own executable and MachineGuid.
//! Prints ONE identity-bound JSON line on stdout plus one
//! summary line per phase on stderr.
//!
//! The Job is configured as the product configures it (FLAGS|JOB_TIME,
//! ActiveProcessLimit 1, hard-cap CPU rate R basis points, PerJobUserTime L),
//! and the measured child is this same exe re-run with `--spin N SECONDS`.
//! The child is created suspended, assigned to the private job, and resumed
//! only after IsProcessInJob proves membership, so it never runs outside.
//! This is a measurement tool: it proves no containment and grants no
//! authority. Only the numbers it prints are evidence.
//!
//! Exit: 0 = all phases ran, 2 = unexpected API failure (stderr names the call
//! and GetLastError), 3 = this process already lives in a Job (nested).
use std::ffi::c_void;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::process::exit;
use std::ptr;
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
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 258;
const RATE_WINDOW: Duration = Duration::from_secs(3);
const CHILD_SECONDS: u64 = 30;
const SPIN_MAX_THREADS: usize = 96;
const REAP_MS: u32 = 2_000;
// One 15.6 ms scheduler quantum plus slack: a real JOB_TIME trip lands at or
// above L, so a child stopped this far below L did not trip the limit.
const QUANTUM_US: u64 = 20_000;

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
    fn WaitForSingleObject(handle: Handle, ms: u32) -> u32;
}

// GetLastError is read immediately after the failing call, before any other
// Win32 call, so the reported code belongs to the named call.
fn last(call: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Other, format!("{}: {}", call, io::Error::last_os_error()))
}
fn bad(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}
fn timed_out(message: impl Into<String>) -> io::Error {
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

// OwnedHandle closes the last job handle on drop; KILL_ON_JOB_CLOSE then ends
// any child still inside, so a failed trial can never leave a spinner behind.
struct Job(OwnedHandle);

impl Job {
    fn create(rate: u32, limit_us: u64) -> io::Result<Self> {
        let ticks = limit_ticks(limit_us)?;
        let raw = unsafe { CreateJobObjectW(ptr::null_mut(), ptr::null()) };
        if raw.is_null() { return Err(last("CreateJobObjectW")); }
        let job = Self(unsafe { OwnedHandle::from_raw_handle(raw) });
        let memory = JOB_MEMORY_BYTES as usize;
        // Set before any child exists: the product never changes a time limit
        // after birth, because that would reset the accounting baseline.
        let limit = ExtendedLimit {
            basic: BasicLimit { per_job_user_time: ticks, flags: FLAGS | JOB_TIME,
                active_process_limit: 1, ..Default::default() },
            process_memory_limit: memory, job_memory_limit: memory, ..Default::default() };
        let size = size_of::<ExtendedLimit>() as u32;
        if unsafe { SetInformationJobObject(job.handle(), EXTENDED_LIMIT,
            (&limit as *const ExtendedLimit).cast(), size) } == 0 {
            return Err(last("SetInformationJobObject(EXTENDED_LIMIT)"));
        }
        let got: ExtendedLimit = job.query(EXTENDED_LIMIT)?;
        if got.basic.flags != FLAGS | JOB_TIME || got.basic.active_process_limit != 1
            || got.basic.per_job_user_time != ticks || got.job_memory_limit != memory {
            return Err(bad("job limit readback does not match what was set"));
        }
        let want = CpuRate { flags: CPU_RATE_ENABLE_HARD_CAP, rate };
        if unsafe { SetInformationJobObject(job.handle(), CPU_RATE_CONTROL,
            (&want as *const CpuRate).cast(), size_of::<CpuRate>() as u32) } == 0 {
            return Err(last("SetInformationJobObject(CPU_RATE_CONTROL)"));
        }
        // Every job (rate phase and every trial) proves its own cap readback,
        // so a lost or denied rate can never be measured as if it were set.
        let got: CpuRate = job.query(CPU_RATE_CONTROL)?;
        if got.flags != CPU_RATE_ENABLE_HARD_CAP || got.rate != rate {
            return Err(bad(format!("rate readback flags={:#010x} rate={} set={}",
                got.flags, got.rate, rate)));
        }
        Ok(job)
    }
    fn handle(&self) -> Handle { self.0.as_raw_handle() }
    fn query<T: Default>(&self, class: i32) -> io::Result<T> {
        let mut data = T::default();
        let len = size_of::<T>() as u32;
        let mut returned = 0u32;
        if unsafe { QueryInformationJobObject(self.handle(), class,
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
    fn stop(&self) -> io::Result<()> {
        if unsafe { TerminateJobObject(self.handle(), 1) } == 0 {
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
                return Err(timed_out(format!("job not drained: total={} active={}", a.total, a.active)));
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

struct Child(OwnedHandle);

impl Child {
    fn spawn(job: &Job, exe: &Path, threads: usize) -> io::Result<Self> {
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
            ptr::null_mut(), ptr::null_mut(), 0, CREATE_SUSPENDED | DETACHED_PROCESS,
            ptr::null_mut(), ptr::null(), &mut startup, &mut info) } == 0 {
            return Err(last("CreateProcessW"));
        }
        let process = unsafe { OwnedHandle::from_raw_handle(info.process) };
        let thread = unsafe { OwnedHandle::from_raw_handle(info.thread) };
        // Before attach the child belongs to no job, so KILL_ON_JOB_CLOSE
        // cannot reap it: kill it explicitly instead of leaking a suspended
        // process that nothing can reach.
        if let Err(error) = Self::attach(job, &process, &thread) {
            unsafe { TerminateProcess(process.as_raw_handle(), 1); }
            return Err(error);
        }
        Ok(Self(process))
    }
    fn attach(job: &Job, process: &OwnedHandle, thread: &OwnedHandle) -> io::Result<()> {
        if unsafe { AssignProcessToJobObject(job.handle(), process.as_raw_handle()) } == 0 {
            return Err(last("AssignProcessToJobObject"));
        }
        let mut member = 0;
        if unsafe { IsProcessInJob(process.as_raw_handle(), job.handle(), &mut member) } == 0 {
            return Err(last("IsProcessInJob(child)"));
        }
        if member == 0 { return Err(bad("child is not in the job after assign")); }
        let a = job.accounting()?;
        if a.total != 1 || a.active != 1 {
            return Err(bad(format!("child accounting total={} active={}", a.total, a.active)));
        }
        // The child is still suspended: this is the first instruction it runs.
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
            return Err(timed_out("child did not stop after TerminateJobObject"));
        }
        self.exit_code()
    }
}

#[derive(Clone, Copy, Default)]
struct Samples { min: u64, median: u64, p99: u64, max: u64 }

impl Samples {
    fn new(mut values: Vec<u64>) -> Self {
        values.sort_unstable();
        let n = values.len();
        let rank = (99 * n + 99) / 100; // nearest-rank 99th percentile
        Self { min: values[0], median: values[n / 2],
            p99: values[rank.saturating_sub(1).min(n - 1)], max: values[n - 1] }
    }
    fn line(&self) -> String {
        format!("min={} p50={} p99={} max={}", self.min, self.median, self.p99, self.max)
    }
}

struct Report {
    processors: u32, rate_set: u32, rate_readback: u32, effective: u64,
    trials: usize, observe: Samples, burst: Samples, period: Samples, measured_at_ms: u64,
}

impl Report {
    fn json(&self) -> String {
        format!("{{\"processors\":{},\"unnested\":true,\"rate_bp_set\":{},\
\"rate_bp_readback\":{},\"effective_rate_bp\":{},\"trials\":{},\"observe_stop_us_max\":{},\
\"observe_stop_us_p99\":{},\"burst_accounting_us_max\":{},\"burst_accounting_us_p99\":{},\
\"poll_period_us_max\":{},\"poll_period_us_p99\":{},\"observe_stop_with_period_us_max\":{},\"measured_at_ms\":{}}}", self.processors, self.rate_set, self.rate_readback,
            self.effective, self.trials, self.observe.max, self.observe.p99,
            self.burst.max, self.burst.p99, self.period.max, self.period.p99,
            self.period.max + self.observe.max, self.measured_at_ms)
    }
}

struct Args { rate_bp: u32, trials: usize, limit_us: u64, poll_us: u64, budget_s: u64 }

// Native SHA256, same CNG primitive as the existing image pin. Embedded
// source bytes are hashed, not a caller-supplied environment variable.
#[link(name="bcrypt")]
extern "system" {
    fn BCryptOpenAlgorithmProvider(out:*mut Handle,id:*const u16,implementation:*const u16,flags:u32)->i32;
    fn BCryptHash(algorithm:Handle,secret:*const u8,secret_len:u32,input:*const u8,input_len:u32,
        output:*mut u8,output_len:u32)->i32;
    fn BCryptCloseAlgorithmProvider(algorithm:Handle,flags:u32)->i32;
}
#[link(name="advapi32")]
extern "system" {
    fn RegGetValueW(key:Handle,subkey:*const u16,value:*const u16,flags:u32,
        kind:*mut u32,data:*mut c_void,len:*mut u32)->i32;
}
fn sha256(bytes:&[u8])->io::Result<String>{
    let len=u32::try_from(bytes.len()).map_err(|_|bad("SHA256 input too large"))?;
    let name:[u16;7]=[83,72,65,50,53,54,0];
    let mut alg=ptr::null_mut();
    if unsafe{BCryptOpenAlgorithmProvider(&mut alg,name.as_ptr(),ptr::null(),0)}!=0||alg.is_null(){
        return Err(bad("SHA256 provider unavailable"));
    }
    let mut digest=[0u8;32];
    let rc=unsafe{BCryptHash(alg,ptr::null(),0,bytes.as_ptr(),len,digest.as_mut_ptr(),32)};
    let close=unsafe{BCryptCloseAlgorithmProvider(alg,0)};
    if rc!=0||close!=0{return Err(bad("SHA256 failed"));}
    Ok(digest.iter().map(|b|format!("{b:02x}")).collect())
}
// Pseudonymous local host correlation only, not a credential or hardware
// attestation. Do not log the raw machine GUID or computer name.
fn host_id()->io::Result<String>{
    let sub:Vec<u16>="SOFTWARE\\Microsoft\\Cryptography".encode_utf16().chain(Some(0)).collect();
    let name:Vec<u16>="MachineGuid".encode_utf16().chain(Some(0)).collect();
    let mut buf=[0u16;80];
    let mut bytes=(buf.len()*2) as u32;
    let mut kind=0u32;
    let hklm=0x80000002u32 as i32 as isize as Handle;
    let rc=unsafe{RegGetValueW(hklm,sub.as_ptr(),name.as_ptr(),0x00010002,
        &mut kind,buf.as_mut_ptr().cast(),&mut bytes)};
    if rc!=0||kind!=1||bytes<2||bytes%2!=0||bytes as usize>buf.len()*2{
        return Err(bad("host identity unavailable"));
    }
    let n=bytes as usize/2;
    if buf[n-1]!=0{return Err(bad("invalid host identity"));}
    let guid=String::from_utf16(&buf[..n-1]).map_err(|_|bad("invalid host identity"))?.to_ascii_lowercase();
    if guid.len()!=36||!guid.bytes().enumerate().all(|(i,b)|if matches!(i,8|13|18|23){b==b'-'}else{b.is_ascii_hexdigit()})||
        guid=="00000000-0000-0000-0000-000000000000"{return Err(bad("invalid host identity"));}
    sha256(format!("aegis.windows.cpu-qualification.host.v1:{guid}").as_bytes())
}
fn tool_identity()->io::Result<(String,String,String)>{
    use std::io::Read;
    let source=sha256(include_bytes!("qualify_cpu.rs"))?;
    let exe=std::fs::File::open(std::env::current_exe()?)?;
    let size=exe.metadata()?.len();
    const MAX:u64=64*1024*1024;
    if size==0||size>MAX{return Err(bad("invalid qualifier image length"));}
    let mut bytes=Vec::new();exe.take(MAX+1).read_to_end(&mut bytes)?;
    if bytes.len() as u64!=size{return Err(bad("qualifier image changed"));}
    Ok((source,sha256(&bytes)?,host_id()?))
}
fn main() {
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
        Err(error) => { eprintln!("{error}"); exit(2); }
    };
    let identity=match tool_identity(){
        Ok(v)=>v,Err(e)=>{eprintln!("FAIL qualification identity: {e}");exit(2);}
    };
    match measure(&args) {
        Ok(Some(report)) => {
            // Detect changes over the measurement interval as well.
            if tool_identity().ok().as_ref()!=Some(&identity){
                eprintln!("FAIL qualification identity changed");exit(2);
            }
            let json=report.json();
            let (source,binary,host)=identity;
            println!("{{\"schema\":\"aegis.windows.cpu-qualification.report.v2\",\"tool_source_sha256\":\"{source}\",\"tool_binary_sha256\":\"{binary}\",\"host_id\":\"{host}\",{}",
                json.strip_prefix('{').expect("report object"));
        },
        Ok(None) => {
            println!("{{\"unnested\":false}}");
            exit(3);
        }
        Err(error) => { eprintln!("FAIL {error}"); exit(2); }
    }
}

fn number<T: std::str::FromStr>(text: &str, name: &str) -> Result<T, String> {
    text.parse::<T>().map_err(|_| format!("{name}: not a number: {text}"))
}

fn value<'a>(argv: &'a [String], at: usize, name: &str) -> Result<&'a str, String> {
    argv.get(at).map(String::as_str).ok_or_else(|| format!("{name} needs a value"))
}

fn parse(argv: &[String]) -> Result<Args, String> {
    let mut args = Args { rate_bp: 5_000, trials: 300, limit_us: 1_000_000,
        poll_us: 10_000, budget_s: 105 };
    let mut index = 1;
    while index < argv.len() {
        let name = argv[index].as_str();
        match name {
            "--rate" => args.rate_bp = number(value(argv, index + 1, name)?, name)?,
            "--trials" => args.trials = number(value(argv, index + 1, name)?, name)?,
            "--limit" => args.limit_us = number(value(argv, index + 1, name)?, name)?,
            "--poll-us" => args.poll_us = number(value(argv, index + 1, name)?, name)?,
            "--budget-s" => args.budget_s = number(value(argv, index + 1, name)?, name)?,
            "--help" | "-h" => return Err("usage: qualify_cpu [--rate BP] [--trials T] \
[--limit US] [--poll-us US] [--budget-s S]".into()),
            other => return Err(format!("unknown argument {other}")),
        }
        index += 2;
    }
    if !(1..=10_000).contains(&args.rate_bp) {
        return Err("--rate must be 1..=10000 basis points".into());
    }
    if args.trials == 0 || args.trials > 100_000 {
        return Err("--trials must be 1..=100000".into());
    }
    if !(100_000..=1_000_000_000_000).contains(&args.limit_us) {
        return Err("--limit must be 100000..=1000000000000 us".into());
    }
    if args.poll_us > 100_000 {
        return Err("--poll-us must be 0..=100000 (0 = dense poll)".into());
    }
    if !(10..=110).contains(&args.budget_s) {
        return Err("--budget-s must be 10..=110 (the card bounds a run at 120 s)".into());
    }
    Ok(args)
}

fn measure(args: &Args) -> io::Result<Option<Report>> {
    let started = Instant::now();
    let deadline = started + Duration::from_secs(args.budget_s);
    let groups = unsafe { GetActiveProcessorGroupCount() };
    if groups != 1 {
        return Err(bad(format!("GetActiveProcessorGroupCount={groups}: one group is required")));
    }
    let processors = unsafe { GetActiveProcessorCount(0) };
    if processors == 0 { return Err(last("GetActiveProcessorCount")); }
    let me = unsafe { GetCurrentProcess() };
    let mut member = 0;
    if unsafe { IsProcessInJob(me, ptr::null_mut(), &mut member) } == 0 {
        return Err(last("IsProcessInJob(self)"));
    }
    if member != 0 {
        eprintln!("PHASE topology processors={processors} unnested=false exit=3");
        return Ok(None);
    }
    let threads = (processors as usize).clamp(1, SPIN_MAX_THREADS);
    eprintln!("PHASE topology processors={processors} threads={threads} groups=1 unnested=true");
    let exe = std::env::current_exe().map_err(|e| bad(format!("current_exe: {e}")))?;
    let (rate_set, rate_readback, effective) = rate_phase(args, &exe, processors, threads)?;
    eprintln!("PHASE rate set_bp={rate_set} readback_bp={rate_readback} effective_bp={effective}");
    let mut observe = Vec::with_capacity(args.trials.min(4_096));
    let mut burst = Vec::with_capacity(observe.capacity());
    let mut period = Vec::with_capacity(args.trials.min(4_096));
    let (mut max_user_us, mut after_exit, mut last_wall) = (0u64, 0usize, Duration::ZERO);
    while observe.len() < args.trials {
        let now = Instant::now();
        if now >= deadline || (!observe.is_empty() && now + last_wall > deadline) { break; }
        let Some(result) = trial(args, &exe, threads, processors, observe.len(), deadline)?
            else { break };
        last_wall = Duration::from_micros(result.wall_us);
        observe.push(result.observe_us);
        burst.push(result.burst_us);
        period.push(result.gap_us);
        max_user_us = max_user_us.max(result.user_us);
        if result.after_exit { after_exit += 1; }
    }
    if observe.is_empty() { return Err(bad("budget_s leaves no room for a single trial")); }
    let trials = observe.len();
    let observe = Samples::new(observe);
    let burst = Samples::new(burst);
    let period = Samples::new(period);
    eprintln!("PHASE trials trials={trials} planned={} limit_us={} poll_us={} \
observed_after_exit={after_exit} observed_alive={} observe_stop_us[{}] burst_us[{}] max_user_us={max_user_us}",
        args.trials, args.limit_us, args.poll_us, trials - after_exit, observe.line(), burst.line());
    if trials < args.trials {
        eprintln!("NOTE only {trials} of {} trials fit budget_s={}: lower --limit or raise --budget-s",
            args.trials, args.budget_s);
    }
    let measured_at_ms = SystemTime::now().duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64).unwrap_or(0);
    if measured_at_ms == 0 { return Err(bad("system clock is before the Unix epoch")); }
    Ok(Some(Report { processors, rate_set, rate_readback, effective, trials,
        observe, burst, period, measured_at_ms }))
}

// A JOB_TIME limit of L would cut the 3 s window short, so this phase widens
// only the limit value; flags, process limit and rate are the product's.
// 6 s per processor leaves a 2x margin even at --rate 10000, where the window
// itself can burn exactly 3 s per processor of user time.
fn rate_limit_us(args: &Args, processors: u32) -> u64 {
    u64::from(processors).saturating_mul(6_000_000).max(args.limit_us)
}

fn rate_phase(args: &Args, exe: &Path, processors: u32, threads: usize)
    -> io::Result<(u32, u32, u64)> {
    // Job::create already proved this readback; this value is what we report.
    let job = Job::create(args.rate_bp, rate_limit_us(args, processors))?;
    let readback = job.rate()?;
    let child = Child::spawn(&job, exe, threads)?;
    let start = Instant::now();
    let window_end = start + RATE_WINDOW;
    loop {
        let left = window_end.saturating_duration_since(Instant::now());
        if left.is_zero() { break; }
        std::thread::sleep(left.min(Duration::from_millis(20)));
        if child.signalled()? {
            return Err(bad(format!("child exited inside the 3 s rate window (exit {})",
                child.exit_code()?)));
        }
    }
    let account = job.accounting()?;
    let wall_us = start.elapsed().as_micros() as u64;
    let effective = effective_bp(used_us(account)?, wall_us, processors)?;
    job.stop()?;
    child.reap()?;
    let settled = job.drain()?;
    eprintln!("PHASE rate raw used_us={} wall_us={wall_us} window_ms={} limit_us={} \
settled_user_us={} settled_kernel_us={}", used_us(account)?, RATE_WINDOW.as_millis(),
        rate_limit_us(args, processors), ticks_us(settled.user)?, ticks_us(settled.kernel)?);
    Ok((args.rate_bp, readback.rate, effective))
}

// One measured trial. `None` from `trial` means the run budget ended before
// this trial could reach the limit; it is not a measurement failure.
// `after_exit` records only that the child was already signalled at the
// observing read. That is consistent with the kernel JOB_TIME trip but does
// not prove it (the exit code cannot distinguish the two), so it is reported
// as a count for a human, never used as a measurement.
struct Trial { observe_us: u64, burst_us: u64, user_us: u64, after_exit: bool, wall_us: u64, gap_us: u64 }

// A trial needs limit_us of user CPU inside a job capped at rate_bp of the
// machine, so its expected wall is limit_us*10000/(rate_bp*processors).
// Allow three times that plus 2 s, never less than 5 s, never past the budget.
fn trial_guard(args: &Args, processors: u32, deadline: Instant) -> Instant {
    let expected = u128::from(args.limit_us) * 10_000
        / (u128::from(args.rate_bp) * u128::from(processors.max(1)));
    let slack = (expected * 3).min(120_000_000) as u64 + 2_000_000;
    (Instant::now() + Duration::from_micros(slack.max(5_000_000))).min(deadline)
}

fn trial(args: &Args, exe: &Path, threads: usize, processors: u32, index: usize,
    deadline: Instant) -> io::Result<Option<Trial>> {
    let started = Instant::now();
    let job = Job::create(args.rate_bp, args.limit_us)?;
    let want = limit_ticks(args.limit_us)?;
    let child = Child::spawn(&job, exe, threads)?;
    let guard = trial_guard(args, processors, deadline);
    let mut observed: Option<(Instant, bool)> = None;
    let mut prev: Option<Instant> = None;
    let mut gap_us = 0u64;
    loop {
        // The latency starts at the accounting call that observes the limit.
        let sampled = Instant::now();
        if let Some(p) = prev { gap_us = gap_us.max(sampled.duration_since(p).as_micros() as u64); }
        prev = Some(sampled);
        let account = job.accounting()?;
        let exited = child.signalled()?;
        if exited || account.user >= want { observed = Some((sampled, exited)); break; }
        if Instant::now() >= guard {
            let _ = job.stop();
            if Instant::now() >= deadline { return Ok(None); }
            return Err(timed_out(format!("trial {index}: limit not reached within the \
guard (user_100ns={})", account.user)));
        }
        if args.poll_us > 0 { std::thread::sleep(Duration::from_micros(args.poll_us)); }
        else { std::hint::spin_loop(); }
    }
    let (sampled, after_exit) = observed.ok_or_else(|| bad("trial ended without an observation"))?;
    job.stop()?;
    let exit = child.reap()?;
    let drained = job.drain()?;
    let end = job.accounting()?; // one last accounting read after the drain
    let observe_us = sampled.elapsed().as_micros() as u64;
    let user_us = ticks_us(end.user)?;
    if drained.total != 1 {
        return Err(bad(format!("trial {index}: job total_processes={} not 1", drained.total)));
    }
    // A child that died below the limit (thread or memory failure) would record
    // a fake burst; refuse instead of publishing that number.
    if user_us.saturating_add(QUANTUM_US) < args.limit_us {
        return Err(bad(format!("trial {index}: {user_us} us of user time at exit (exit {exit}) \
is below limit {}; the job time limit never tripped", args.limit_us)));
    }
    Ok(Some(Trial { observe_us, burst_us: user_us.saturating_sub(args.limit_us), user_us,
        after_exit, wall_us: started.elapsed().as_micros() as u64 , gap_us }))
}

// The measured child: a user-mode busy loop, one thread per processor, all
// inside the single process the job's ActiveProcessLimit allows. It stops on
// its own after CHILD_SECONDS so no spin can outlive a broken parent; the job
// kill is the real bound.
fn spin_child(argv: &[String]) -> io::Result<()> {
    let at = argv.iter().position(|arg| arg == "--spin")
        .ok_or_else(|| bad("--spin"))?;
    let number_arg = |offset: usize| -> Option<u64> {
        argv.get(at + offset).and_then(|v| v.parse::<u64>().ok())
    };
    let threads = number_arg(1).unwrap_or(1).clamp(1, SPIN_MAX_THREADS as u64) as usize;
    let seconds = number_arg(2).unwrap_or(CHILD_SECONDS).clamp(1, 120);
    let end = Instant::now() + Duration::from_secs(seconds);
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        handles.push(std::thread::Builder::new().stack_size(256 * 1024)
            .spawn(move || {
                let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
                while Instant::now() < end {
                    for _ in 0..4_096 {
                        state = state.wrapping_mul(6_364_136_223_846_793_005)
                            .wrapping_add(1_442_695_040_888_963_407);
                    }
                    std::hint::black_box(state);
                }
            })
            .map_err(|e| bad(format!("spawn spin thread: {e}")))?);
    }
    for handle in handles {
        let _ = handle.join();
    }
    Ok(())
}

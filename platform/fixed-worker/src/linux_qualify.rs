//! aegis-node-qualify: measures this computer, method linux-rlimit-reap/v1
//! (docs/design/node-pairing-shared-v1.md 4A.2). One run, about half a minute,
//! one JSON line: the Report that connect_adapter's node_qualification judges.
//! It judges nothing, writes no file and uses no network. The unit is this
//! program itself, `--spin`, under the same guard and kill as a real unit.
use crate::{linux_qualification::{here, METHOD}, unit_guard::Guard};
use aegis_node_connect_adapter::node_qualification::{Os, Report, REPORT_SCHEMA};
use std::{
    io::Write,
    os::unix::process::{CommandExt, ExitStatusExt},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{atomic::{AtomicBool, Ordering}, Arc, Barrier},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const RUN_US: u64 = 250_000;
const PAIRS: usize = 12;
const NOISE_PAIRS: usize = 4;
const YIELDS: usize = 4;
const STOPS: usize = 5;
const LIMITS: usize = 2;
const LIMIT_US: u64 = 1_000_000;
/// The kernel counts CPU time in ticks and looks at the limit once per tick.
const BURST_US: u64 = 100_000;
/// The supervisor looks every 10 ms (`wait_bounded`).
const POLL: Duration = Duration::from_millis(10);
const GIVE_UP: Duration = Duration::from_secs(5);

/// The unit: one thread that only computes, until it is ended.
pub fn spin() -> i32 {
    use std::io::Read;
    let mut go = [0u8];
    if std::io::stdin().read_exact(&mut go).is_err() {
        return 20;
    }
    let end = Instant::now() + Duration::from_secs(30);
    let mut x = 1u64;
    while Instant::now() < end {
        x = work(x, 100_000);
    }
    (x == 0) as i32
}
fn work(mut x: u64, n: u64) -> u64 {
    for _ in 0..n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
    }
    std::hint::black_box(x)
}
struct Unit {
    child: Child,
    guard: Guard,
}
impl Drop for Unit {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Unit {
    fn start() -> Option<Self> {
        let me = std::process::id();
        let mut c = Command::new("/proc/self/exe");
        c.arg("--spin").env_clear().stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
        // SAFETY: only async-signal-safe calls between fork and exec.
        unsafe {
            c.pre_exec(move || {
                let l = libc::rlimit { rlim_cur: LIMIT_US / 1_000_000, rlim_max: LIMIT_US / 1_000_000 };
                if libc::setrlimit(libc::RLIMIT_CPU, &l) != 0 || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 || libc::getppid() as u32 != me {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = c.spawn().ok()?;
        let Some(guard) = Guard::of(child.id()) else {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        };
        let mut unit = Self { child, guard };
        unit.child.stdin.take()?.write_all(b"g").ok()?;
        Some(unit)
    }
    fn lives(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
    /// The real way to end a unit. How long it took.
    fn end(mut self) -> Option<Duration> {
        let t = Instant::now();
        if !self.lives() {
            return None;
        }
        self.guard.before_kill();
        self.child.kill().ok()?;
        self.child.wait().ok()?;
        Some(t.elapsed())
    }
}
/// `threads` do the same work at once; how long until the last is done.
fn foreground(threads: usize, n: u64) -> u64 {
    let gate = Arc::new(Barrier::new(threads + 1));
    let all: Vec<_> = (0..threads).map(|_| { let g = gate.clone(); std::thread::spawn(move || { g.wait(); work(1, n) }) }).collect();
    gate.wait();
    let t = Instant::now();
    for h in all {
        let _ = h.join();
    }
    t.elapsed().as_micros() as u64
}
fn slowdown_bp(alone: u64, with: u64) -> i32 {
    ((with as f64 - alone as f64) * 10_000.0 / alone.max(1) as f64).round().clamp(-1e6, 1e6) as i32
}
struct Coin(u64);
impl Coin {
    fn flip(&mut self) -> bool {
        self.0 = work(self.0, 1);
        self.0 >> 32 & 1 == 1
    }
}
fn pair(coin: &mut Coin, threads: usize, n: u64, unit: bool) -> Option<i32> {
    let mut us = [0; 2];
    let first = usize::from(coin.flip());
    for arm in [first, 1 - first] {
        let u = if unit && arm == 1 { Some(Unit::start()?) } else { None };
        std::thread::sleep(Duration::from_millis(30));
        us[arm] = foreground(threads, n);
        // A unit that ended by itself would make the pair a lie.
        if let Some(u) = u { u.end()?; }
    }
    Some(slowdown_bp(us[0], us[1]))
}
/// Every processor gets ordinary work: how long until the unit is gone.
fn give_back(processors: usize) -> Option<u32> {
    let mut u = Unit::start()?;
    let on = Arc::new(AtomicBool::new(true));
    let t = Instant::now();
    let load: Vec<_> = (0..processors).map(|_| { let on = on.clone(); std::thread::spawn(move || { let mut x = 1; while on.load(Ordering::Relaxed) { x = work(x, 10_000); } }) }).collect();
    let mut seen = false;
    while !seen && t.elapsed() < GIVE_UP && u.lives() {
        std::thread::sleep(POLL);
        seen = u.guard.owner_active();
    }
    let gone = if seen { u.end() } else { drop(u); None };
    let ms = t.elapsed().as_millis() as u32;
    on.store(false, Ordering::Relaxed);
    for h in load {
        let _ = h.join();
    }
    // Never seen: the time that proves it, which no rule accepts.
    Some(if gone.is_some() { ms } else { GIVE_UP.as_millis() as u32 })
}
/// The kernel's own limit. (was it kept, CPU time above it)
fn limit() -> Option<(bool, u64)> {
    let mut u = Unit::start()?;
    let t = Instant::now();
    let pid = u.child.id() as libc::pid_t;
    loop {
        // SAFETY: a zeroed siginfo; WNOWAIT leaves the child to be reaped below.
        let mut info = unsafe { std::mem::zeroed::<libc::siginfo_t>() };
        let rc = unsafe { libc::waitid(libc::P_PID, pid as u32, &mut info, libc::WEXITED | libc::WNOHANG | libc::WNOWAIT) };
        if rc != 0 { return None; }
        if unsafe { info.si_pid() } == pid { break; }
        if t.elapsed() > GIVE_UP { return Some((false, 0)); }
        std::thread::sleep(POLL);
    }
    let mut status = 0;
    // SAFETY: our own ended child, reaped once here; `Unit::drop` then finds none.
    let used = unsafe {
        let mut r = std::mem::zeroed::<libc::rusage>();
        if libc::wait4(pid, &mut status, 0, &mut r) != pid { return None; }
        (r.ru_utime.tv_sec + r.ru_stime.tv_sec) as u64 * 1_000_000 + (r.ru_utime.tv_usec + r.ru_stime.tv_usec) as u64
    };
    // Reaped above: the handle must not signal a number that may belong to another program by now.
    let u = std::mem::ManuallyDrop::new(u);
    u.guard.before_kill();
    let killed = std::process::ExitStatus::from_raw(status).signal().is_some_and(|s| s == libc::SIGKILL || s == libc::SIGXCPU);
    Some((killed && used <= LIMIT_US + BURST_US, used.saturating_sub(LIMIT_US)))
}
/// One second: do others use more than a quarter of the processors?
fn quiet() -> Option<bool> {
    let busy = || {
        let s = std::fs::read_to_string("/proc/stat").ok()?;
        let v: Vec<u64> = s.lines().next()?.strip_prefix("cpu ")?.split_ascii_whitespace().take(8).map(|x| x.parse().ok()).collect::<Option<_>>()?;
        Some((v.iter().take(8).sum::<u64>(), v[0] + v[1] + v[2] + v[5] + v[6]))
    };
    let a = busy()?;
    std::thread::sleep(Duration::from_secs(1));
    let b = busy()?;
    Some((b.1 - a.1) * 4 <= b.0 - a.0)
}
fn run(r: &mut Report) -> Option<()> {
    if !quiet()? {
        eprintln!("the computer is busy with other work");
        return None;
    }
    let mut coin = Coin(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_nanos() as u64 | 1);
    let once = foreground(1, 20_000_000).max(1);
    let work = (20_000_000 * RUN_US / once).max(1);
    let half = (r.processors as usize / 2).max(1);
    for _ in 0..PAIRS {
        r.slowdown_one_thread_bp.push(pair(&mut coin, 1, work, true)?);
        r.slowdown_half_threads_bp.push(pair(&mut coin, half, work, true)?);
    }
    for _ in 0..NOISE_PAIRS {
        r.noise_bp.push(pair(&mut coin, 1, work, false)?);
    }
    for _ in 0..YIELDS {
        r.yield_ms.push(give_back(r.processors as usize)?);
        std::thread::sleep(Duration::from_millis(100));
    }
    for _ in 0..LIMITS {
        let (kept, burst) = limit()?;
        r.limit_enforced &= kept;
        r.burst_accounting_us = r.burst_accounting_us.max(burst);
    }
    let mut stop = 0;
    for _ in 0..STOPS {
        let u = Unit::start()?;
        std::thread::sleep(Duration::from_millis(50));
        stop = stop.max(u.end()?.as_micros() as u64);
    }
    r.observe_stop_us = stop + POLL.as_micros() as u64;
    r.completed = true;
    Some(())
}
/// Exit 0: a report was printed, also one of a run that did not finish. 2: no report.
pub fn main(package: &Path) -> i32 {
    let Some(h) = here(package) else {
        eprintln!("this package is not what its list says, or this computer does not say what it is");
        return 2;
    };
    let mut r = Report {
        schema: REPORT_SCHEMA.into(), platform: Os::Linux, build_manifest_sha256: h.build_manifest_sha256, method: METHOD.into(), host_id: h.host_id,
        processors: h.processors, rate_bp: (10_000 / h.processors).max(1), os_build: h.os_build, measured_at_ms: 0,
        completed: false, limit_enforced: true, observe_stop_us: 0, burst_accounting_us: 0,
        slowdown_one_thread_bp: vec![], slowdown_half_threads_bp: vec![], noise_bp: vec![], yield_ms: vec![],
    };
    let _ = run(&mut r);
    r.measured_at_ms = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
    let Ok(line) = serde_json::to_string(&r) else { return 2 };
    println!("{line}");
    0
}

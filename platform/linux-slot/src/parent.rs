use crate::{group::{GiveWay, Group}, HEAD, READY, UNIT};
use aegis_node_program_slot::{
    bundle::{End, Status},
    Fail, Manifest, MAX_FAILED_IN_A_ROW, MAX_OUTPUT,
};
use std::{
    fs::File,
    io::{Read, Write},
    os::fd::AsRawFd,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    time::{Duration, Instant},
};

pub struct Limits {
    /// CPU of the whole pack, from the lease.
    pub cpu_us_reserved: u64,
    /// The last moment a unit may still run: lease end minus time to report.
    pub until: Instant,
}
/// One unit file and its seed. The hash is the one the pack names.
pub struct UnitInput {
    pub bytes: Vec<u8>,
    pub sha256: [u8; 32],
    pub seed: Option<[u8; 32]>,
}
#[derive(Debug, PartialEq, Eq)]
pub struct PackRun {
    pub end: End,
    /// Measured by the kernel for the whole child, after it was reaped.
    pub cpu_us: u64,
    pub units: Vec<Status>,
    /// How strongly this computer let the child give way.
    pub give_way: GiveWay,
}

const TICK: Duration = Duration::from_millis(5);
/// The Hub refuses a bundle above the reservation, so the child is ended this
/// far below it: a few ticks and the cost of ending a process.
const CPU_MARGIN_US: u64 = 50_000;
/// Loading and checking the program, wall clock.
const LOAD_WALL: Duration = Duration::from_secs(10);

struct Io<'a> {
    child: Child,
    tx: ChildStdin,
    rx: ChildStdout,
    stop: &'a mut dyn FnMut() -> Option<End>,
    owner_active: &'a mut dyn FnMut(u64) -> bool,
    until: Instant,
    cpu_us_stop: u64,
    /// CPU at which the running unit has had its share.
    unit_cpu_stop: u64,
}
impl Io<'_> {
    /// Asked at least every TICK while anything is pending.
    fn check(&mut self, unit_end: Instant) -> Result<(), End> {
        if let Some(e) = (self.stop)() {
            return Err(e);
        }
        match self.cpu_us() {
            None => Err(End::NodeError),
            Some(used) if (self.owner_active)(used) => Err(End::OwnerActive),
            Some(used) if used >= self.cpu_us_stop.min(self.unit_cpu_stop) || Instant::now() >= self.until.min(unit_end) => Err(End::TimeUp),
            Some(_) => Ok(()),
        }
    }
    fn wait(&self, fd: i32, events: i16) {
        let mut p = libc::pollfd { fd, events, revents: 0 };
        // SAFETY: one valid pollfd.
        unsafe { libc::poll(&mut p, 1, TICK.as_millis() as i32) };
    }
    fn write(&mut self, mut b: &[u8], end: Instant) -> Result<(), End> {
        while !b.is_empty() {
            self.check(end)?;
            match self.tx.write(b) {
                Ok(0) => return Err(End::NodeError),
                Ok(n) => b = &b[n..],
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => self.wait(self.tx.as_raw_fd(), libc::POLLOUT),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return Err(End::NodeError),
            }
        }
        Ok(())
    }
    fn read(&mut self, b: &mut [u8], end: Instant) -> Result<(), End> {
        let mut at = 0;
        while at < b.len() {
            match self.rx.read(&mut b[at..]) {
                Ok(0) => return Err(End::NodeError),
                Ok(n) => at += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    self.check(end)?;
                    self.wait(self.rx.as_raw_fd(), libc::POLLIN);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return Err(End::NodeError),
            }
        }
        Ok(())
    }
    fn unit(&mut self, u: &UnitInput, wall: Duration) -> Result<Status, End> {
        let end = Instant::now() + wall;
        let mut head = vec![u.seed.is_some() as u8];
        head.extend(u.seed.unwrap_or_default());
        head.extend(u.sha256);
        head.extend((u.bytes.len() as u32).to_le_bytes());
        self.write(&head, end)?;
        self.write(&u.bytes, end)?;
        let mut h = [0u8; HEAD];
        self.read(&mut h, end)?;
        let word = |at: usize| u32::from_le_bytes([h[at], h[at + 1], h[at + 2], h[at + 3]]);
        let fuel = u64::from(word(2)) | u64::from(word(6)) << 32;
        let (resumes, len) = (word(10), word(14) as usize);
        if h[0] != UNIT || len > MAX_OUTPUT || (h[1] != 0 && len != 0) {
            return Err(End::NodeError);
        }
        let mut out = vec![0; len];
        self.read(&mut out, end)?;
        let reason = match h[1] {
            0 => {
                let output = String::from_utf8(out).map_err(|_| End::NodeError)?;
                return Ok(Status::Done { output, fuel, resumes });
            }
            1 => Fail::Fuel,
            2 => Fail::Trap,
            3 => Fail::Output,
            4 => Fail::Input,
            5 => Fail::Start,
            _ => return Err(End::NodeError),
        };
        Ok(Status::Failed { reason, fuel, resumes })
    }
    /// CPU used so far by the living child.
    fn cpu_us(&self) -> Option<u64> {
        // SAFETY: both calls write into valid values; the child is not reaped yet, so its pid is ours.
        unsafe {
            let (mut clock, mut t) = (0, std::mem::zeroed::<libc::timespec>());
            (libc::clock_getcpuclockid(self.child.id() as i32, &mut clock) == 0 && libc::clock_gettime(clock, &mut t) == 0).then(|| t.tv_sec as u64 * 1_000_000 + t.tv_nsec as u64 / 1000)
        }
    }
}

/// Runs one pack. `program` is the opened child executable; the CALLER has
/// checked its hash on this same handle. `unit` gives unit n, or None when it
/// can not (that ends the pack as NODE_ERROR). `stop` is asked before every
/// unit and at least every 5 ms while one runs; Some(end) ends the child now.
/// `owner_active` is asked as often, with the child's CPU time so far: pass
/// `OwnerWatch::active`. True ends the child as OWNER_ACTIVE.
/// Err: no child ran and nothing was used.
pub fn run_pack(
    program: &File,
    manifest_raw: &[u8],
    wasm: &[u8],
    count: usize,
    limits: &Limits,
    mut unit: impl FnMut(usize) -> Option<UnitInput>,
    mut stop: impl FnMut() -> Option<End>,
    mut owner_active: impl FnMut(u64) -> bool,
) -> Result<PackRun, &'static str> {
    let m = Manifest::parse(manifest_raw).map_err(|_| "manifest")?;
    let memory = m.memory_bytes as u64;
    if count == 0 || limits.cpu_us_reserved < m.cpu_us_per_unit_max + CPU_MARGIN_US || Instant::now() >= limits.until {
        return Err("limits");
    }
    if stop().is_some() {
        return Err("stopped before start");
    }
    // The kernel's own stop is whole seconds: the reservation rounded up. The exact limit is kept below.
    let cpu_s = limits.cpu_us_reserved.div_ceil(1_000_000);
    let mut child = Command::new(format!("/proc/self/fd/{}", program.as_raw_fd()))
        .args([std::process::id().to_string(), cpu_s.to_string(), memory.to_string()])
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "spawn")?;
    let (tx, rx) = (child.stdin.take().ok_or("pipe")?, child.stdout.take().ok_or("pipe")?);
    let blocking = [tx.as_raw_fd(), rx.as_raw_fd()].iter().any(|&fd| {
        // SAFETY: both descriptors are open pipes of this process.
        unsafe {
            let f = libc::fcntl(fd, libc::F_GETFL);
            f < 0 || libc::fcntl(fd, libc::F_SETFL, f | libc::O_NONBLOCK) != 0
        }
    });
    let mut io = Io { child, tx, rx, stop: &mut stop, owner_active: &mut owner_active, until: limits.until, cpu_us_stop: limits.cpu_us_reserved - CPU_MARGIN_US, unit_cpu_stop: u64::MAX };
    // Before the first byte: the child waits for it and has done nothing yet.
    let group = Group::of(io.child.id());
    let mut units = Vec::with_capacity(count);
    let mut end = if blocking { Err(End::NodeError) } else { load(&mut io, manifest_raw, wasm) };
    let mut failed = 0;
    while end.is_ok() && units.len() < count {
        // Never start a unit that could pass the reservation.
        end = match io.cpu_us() {
            None => Err(End::NodeError),
            Some(used) if used + m.cpu_us_per_unit_max > io.cpu_us_stop => Err(End::TimeUp),
            Some(_) => io.check(limits.until),
        };
        if end.is_err() {
            break;
        }
        let Some(u) = unit(units.len()) else {
            end = Err(End::NodeError);
            break;
        };
        // Fuel ends a unit first. This is the net behind it (at most 1 s, decision 47770).
        io.unit_cpu_stop = io.cpu_us().map_or(0, |used| used + m.cpu_us_per_unit_max);
        let (began, cpu_before) = (Instant::now(), io.cpu_us());
        let wall = Duration::from_millis(m.wall_ms_per_unit_max);
        let mut ran = io.unit(&u, wall);
        io.unit_cpu_stop = u64::MAX;
        // At idle priority a unit misses its wall limit for one reason: other
        // programs used every processor. Measured 2026-12-22: 0 of 40 units
        // finished then, 60 of 60 with one processor free. That is the owner.
        if ran == Err(End::TimeUp) && began.elapsed() >= wall && Instant::now() < limits.until {
            if let (Some(a), Some(b)) = (cpu_before, io.cpu_us()) {
                if Duration::from_micros(b.saturating_sub(a)) < wall / 2 {
                    ran = Err(End::OwnerActive);
                }
            }
        }
        match ran {
            Ok(s) => {
                failed = if matches!(s, Status::Failed { .. }) { failed + 1 } else { 0 };
                units.push(s);
                if failed == MAX_FAILED_IN_A_ROW && units.len() < count {
                    end = Err(End::UnitFailures);
                }
            }
            Err(e) => {
                units.push(Status::Interrupted);
                end = Err(e);
            }
        }
    }
    let Io { child, tx, .. } = io;
    drop(tx);
    if let Some(g) = &group {
        g.raise();
    }
    let cpu_us = reap(child).ok_or("the child could not be reaped")?;
    let end = end.err().unwrap_or(End::Complete);
    units.resize(count, Status::NotStarted);
    Ok(PackRun { end, cpu_us, units, give_way: if group.is_some() { GiveWay::Group } else { GiveWay::PriorityOnly } })
}
fn load(io: &mut Io<'_>, manifest: &[u8], wasm: &[u8]) -> Result<(), End> {
    let end = Instant::now() + LOAD_WALL;
    for part in [manifest, wasm] {
        io.write(&(part.len() as u32).to_le_bytes(), end)?;
        io.write(part, end)?;
    }
    let mut ready = [0];
    io.read(&mut ready, end)?;
    if ready[0] == READY { Ok(()) } else { Err(End::NodeError) }
}
/// Ends the exact child and returns the CPU the kernel charged to it.
fn reap(child: Child) -> Option<u64> {
    let pid = child.id() as i32;
    // SAFETY: the pid is our unreaped child; usage is written by wait4 on success.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        let mut usage = std::mem::zeroed::<libc::rusage>();
        loop {
            if libc::wait4(pid, std::ptr::null_mut(), 0, &mut usage) == pid {
                let us = |t: libc::timeval| t.tv_sec as u64 * 1_000_000 + t.tv_usec as u64;
                return Some(us(usage.ru_utime) + us(usage.ru_stime));
            }
            if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                return None;
            }
        }
    }
}

//! RP-CAGE: a stranger's program as a user made for this run, without any
//! network. The machine's own files stay readable under /usr and /etc and
//! nothing of it can be written: so no key may lie on it. systemd makes the
//! cage; `try_out` shows before every run that it holds.
use crate::Stop;
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    fs,
    io::Read,
    os::fd::AsRawFd,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant},
};

/// The project's own work. A first size, no rule: see the page.
pub const WORK_SECONDS: u64 = 30 * 60;
/// Each of our own steps in the cage.
pub const OUR_SECONDS: u64 = 120;
pub const DISK: u64 = 4 << 30;
/// How often who asked can read further while it runs.
pub const LIVE_EVERY: Duration = Duration::from_secs(20);
pub const LOG_TAIL: usize = 4096;
pub const LOG_MAX: u64 = 20 << 20;

/// One lock is one name with the lines that make it, so that a test can take
/// exactly one out and see the hostile project get through.
pub const LOCKS: &[(&str, &[&str])] = &[
    ("user", &["DynamicUser=yes", "NoNewPrivileges=yes", "CapabilityBoundingSet=", "AmbientCapabilities=", "RestrictSUIDSGID=yes"]),
    ("network", &["PrivateNetwork=yes"]),
    // Without this a program without a network still asks names of the world
    // through the socket of systemd-resolved (seen 2026-12-24).
    ("sockets", &["TemporaryFileSystem=/run:ro /var:ro"]),
    ("home", &["ProtectHome=tmpfs", "InaccessiblePaths=-/root -/srv -/mnt -/media -/opt -/boot"]),
    ("system", &["ProtectSystem=strict"]),
    ("processes", &["ProtectProc=invisible"]),
    ("kernel", &["PrivateDevices=yes", "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes", "ProtectClock=yes",
        "ProtectHostname=yes", "LockPersonality=yes", "RestrictRealtime=yes", "RestrictNamespaces=yes", "PrivateIPC=yes", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        "SystemCallArchitectures=native", "SystemCallFilter=@system-service",
        // Node needs neither, and both are large pieces of the kernel.
        "SystemCallFilter=~@keyring io_uring_setup io_uring_enter io_uring_register", "SystemCallErrorNumber=EPERM"]),
    ("memory", &["MemoryMax=2G", "MemorySwapMax=0"]),
    ("tasks", &["TasksMax=256"]),
    // The seconds stand beside it: `Clock`.
    ("time", &["TimeoutStopSec=5"]),
    // What the project leaves behind is ended at once and never asked: else a
    // run that ended well would read as one that ran out of time.
    ("end", &["KillMode=control-group", "KillSignal=SIGKILL"]),
    ("files", &["LimitFSIZE=4G", "LimitNOFILE=4096", "LimitCORE=0"]),
];

/// The disk of one run: a small file system of its own, so that a flood of
/// files ends at its edge and not on the machine. Gone when it is dropped.
pub struct Disk {
    pub dir: PathBuf,
    mounted: bool,
}
impl Disk {
    pub fn new(base: &Path) -> Result<Self, Stop> {
        Self::of(base, DISK)
    }
    /// Another size is only for the test that sees the edge missing.
    pub fn of(base: &Path, size: u64) -> Result<Self, Stop> {
        let dir = base.join("disk");
        let image = base.join("disk.img");
        fs::create_dir(&dir).map_err(|_| Stop::CageFailed)?;
        fs::File::create(&image).and_then(|f| f.set_len(size)).map_err(|_| Stop::CageFailed)?;
        let mut d = Disk { dir, mounted: false };
        ours("/usr/sbin/mkfs.ext4", &["-q".as_ref(), "-m".as_ref(), "0".as_ref(), "-N".as_ref(), "400000".as_ref(), image.as_os_str()])?;
        ours("/usr/bin/mount", &["-o".as_ref(), "loop,nodev,nosuid,noatime".as_ref(), image.as_os_str(), d.dir.as_os_str()])?;
        d.mounted = true;
        for n in ["work", "tmp"] {
            let p = d.dir.join(n);
            fs::create_dir(&p).and_then(|_| fs::set_permissions(&p, fs::Permissions::from_mode(0o777))).map_err(|_| Stop::CageFailed)?;
        }
        Ok(d)
    }
    pub fn work(&self) -> PathBuf {
        self.dir.join("work")
    }
}
impl Drop for Disk {
    fn drop(&mut self) {
        if self.mounted {
            let _ = ours("/usr/bin/umount", &["-l".as_ref(), self.dir.as_os_str()]);
        }
    }
}
/// Our own fault, with the step that failed for whoever mends the machine.
pub fn failed(step: &str) -> Stop {
    eprintln!("pool-runner: {step} failed");
    Stop::CageFailed
}
fn ours(program: &str, args: &[&std::ffi::OsStr]) -> Result<(), Stop> {
    // What our own tools say goes to the journal of the starter: no word of the project is in it.
    let ok = Command::new(program).args(args).env_clear().stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::inherit()).status();
    if ok.is_ok_and(|s| s.success()) { Ok(()) } else { Err(failed(program)) }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    Exit(i32),
    /// Which limit: time, memory, log. A flood of processes or files is
    /// refused to the program itself, which then ends as it likes.
    Limit(&'static str),
    Signal,
    /// systemd could not make the cage.
    NoCage,
}
#[derive(Debug)]
pub struct Ran {
    pub end: End,
    pub out: Vec<u8>,
    /// A machine-readable answer, separate from the combined log.
    pub stdout: Option<Vec<u8>>,
    pub log_sha256: String,
    pub log_bytes: u64,
    pub took: Duration,
}
/// Where the project lies inside. Under /run, which is empty in the cage and
/// no lasting folder of the machine.
pub const WORK: &str = "/run/pool/work";
/// What the program in the cage may see besides /usr.
pub struct Seen<'a> {
    pub disk: &'a Disk,
    /// (outside, inside), read-only
    pub files: &'a [(&'a Path, &'a str)],
}
static COUNT: AtomicU32 = AtomicU32::new(0);

/// How long a command may take, and who is told the end of its log meanwhile.
pub struct Clock<'a> {
    pub seconds: u64,
    pub every: Duration,
    pub live: &'a mut dyn FnMut(&[u8]),
}
/// One of our own steps. `without` names locks to leave out: only the tests of
/// the hostile project do that; the runner passes none.
pub fn run(seen: &Seen, command: &[&str], keep: usize, without: &[&str]) -> Result<Ran, Stop> {
    work(seen, command, keep, without, Clock { seconds: OUR_SECONDS, every: LIVE_EVERY, live: &mut |_| {} })
}
pub fn work(seen: &Seen, command: &[&str], keep: usize, without: &[&str], clock: Clock) -> Result<Ran, Stop> {
    execute(seen, command, keep, without, clock, false)
}

/// A diagnostic must count against the log limit without becoming part of the answer.
pub(crate) fn report(seen: &Seen, command: &[&str], clock: Clock) -> Result<Ran, Stop> {
    execute(seen, command, LOG_MAX as usize, &[], clock, true)
}

fn execute(seen: &Seen, command: &[&str], keep: usize, without: &[&str], clock: Clock, split: bool) -> Result<Ran, Stop> {
    let unit = format!("aegis-pool-{}-{}.service", std::process::id(), COUNT.fetch_add(1, Ordering::Relaxed));
    let mut c = Command::new("/usr/bin/systemd-run");
    c.args(["--quiet", "--pipe", "--wait", "--service-type=exec"]).arg(format!("--unit={unit}"));
    for (name, lines) in LOCKS {
        if !without.contains(name) {
            for l in *lines {
                c.arg("-p").arg(l);
            }
        }
    }
    if !without.contains(&"time") {
        c.arg("-p").arg(format!("RuntimeMaxSec={}", clock.seconds));
    }
    let d = seen.disk.dir.display();
    c.arg("-p").arg(format!("BindPaths={d}/work:{WORK} {d}/tmp:/tmp"));
    for (from, to) in seen.files {
        c.arg("-p").arg(format!("BindReadOnlyPaths={}:{to}", from.display()));
    }
    // Everything it writes is open to the next step, which has another user.
    c.args(["-p", "UMask=0000", "-p", "WorkingDirectory=/run/pool/work", "-p", "Environment=HOME=/tmp TMPDIR=/tmp LANG=C.UTF-8 PATH=/usr/bin:/bin CI=1", "--"]);
    // systemd-run looks for the program outside the cage, where ours is not.
    if split {
        c.arg("/usr/bin/env").args(command).stderr(Stdio::piped());
    } else {
        c.args(["/usr/bin/sh", "-c", "exec /usr/bin/env \"$@\" 2>&1", "sh"]).args(command);
    }
    let started = Instant::now();
    let child = c.env_clear().stdin(Stdio::null()).stdout(Stdio::piped()).spawn().map_err(|_| Stop::CageFailed)?;
    capture(child, &unit, keep, without, clock, started)
}

fn capture(mut child: std::process::Child, unit: &str, keep: usize, without: &[&str], clock: Clock, started: Instant) -> Result<Ran, Stop> {
    let mut pipe = child.stdout.take().ok_or(Stop::CageFailed)?;
    let mut err = child.stderr.take();
    let mut stdout = err.as_ref().map(|_| Vec::new());
    let watch = |fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    let mut wait = [watch(pipe.as_raw_fd()), watch(err.as_ref().map_or(-1, AsRawFd::as_raw_fd))];
    let (mut hash, mut bytes, mut tail, mut flood) = (Sha256::new(), 0u64, VecDeque::with_capacity(keep + 65536), false);
    let mut b = [0u8; 65536];
    let (mut told, mut told_bytes) = (Instant::now(), 0u64);
    let mut broken = false;
    'drain: while wait.iter().any(|p| p.fd >= 0) {
        if told.elapsed() >= clock.every {
            if bytes != told_bytes {
                let end: Vec<u8> = tail.range(tail.len().saturating_sub(LOG_TAIL * 2)..).copied().collect();
                (clock.live)(&end);
            }
            (told, told_bytes) = (Instant::now(), bytes);
        }
        // A project that says something and is then silent is told all the same.
        let left = clock.every.saturating_sub(told.elapsed()).as_millis() as i32 + 1;
        let ready = unsafe { libc::poll(wait.as_mut_ptr(), wait.len() as _, left) };
        if ready < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted { continue; }
            broken = true;
            break;
        }
        // Drain both ready pipes fairly, including buffered data on hangup.
        for (index, fd) in wait.iter_mut().enumerate() {
            if fd.revents == 0 { continue; }
            let read = if index == 0 { pipe.read(&mut b) } else { err.as_mut().ok_or(Stop::CageFailed)?.read(&mut b) };
            let n = match read {
                Ok(0) => { fd.fd = -1; continue; }
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => { broken = true; break 'drain; }
            };
            if flood { continue; }
            hash.update(&b[..n]);
            bytes += n as u64;
            if index == 0 {
                if let Some(answer) = &mut stdout { answer.extend_from_slice(&b[..n]); }
            }
            tail.extend(&b[..n]);
            while tail.len() > keep { tail.pop_front(); }
            if bytes > LOG_MAX && !without.contains(&"log") {
                flood = true;
                let _ = ours("/usr/bin/systemctl", &["kill".as_ref(), "--signal=KILL".as_ref(), unit.as_ref()]);
            }
        }
    }
    drop((pipe, err));
    let status = child.wait().map_err(|_| Stop::CageFailed)?;
    let took = started.elapsed();
    // A unit that ended badly stays known until it is forgotten here.
    let result = if status.success() { "success".to_string() } else { show(unit) };
    if !status.success() {
        let _ = ours("/usr/bin/systemctl", &["reset-failed".as_ref(), unit.as_ref()]);
    }
    if broken { return Err(Stop::CageFailed); }
    let end = match (flood, result.as_str(), status.code()) {
        (true, _, _) => End::Limit("log"),
        (_, "success", Some(0)) => End::Exit(0),
        (_, "timeout", _) => End::Limit("time"),
        (_, "oom-kill", _) => End::Limit("memory"),
        (_, "signal" | "core-dump", _) => End::Signal,
        (_, "exit-code", Some(n)) => End::Exit(n),
        _ => End::NoCage,
    };
    Ok(Ran { end, stdout, out: tail.into(), log_sha256: hash.finalize().iter().map(|v| format!("{v:02x}")).collect(), log_bytes: bytes, took })
}
fn show(unit: &str) -> String {
    Command::new("/usr/bin/systemctl").args(["show", "-p", "Result", "--value", unit]).env_clear().output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default()
}

/// Lays the diff over the project. First as it is written. An AI often counts
/// the lines of a hunk wrongly: then git counts, without the empty lines that
/// are no part of a hunk. git changes nothing when it refuses, and its own
/// numbers do not tell a diff it can not read from one that does not fit: so
/// what it needs is looked at before it, and 77 is never git's word.
pub fn lay(disk: &Disk, ways: &[(&Path, &str)]) -> Result<(), Stop> {
    const DO: &str = "test -x /usr/bin/git && test -r /run/pool/diff && test -w . || exit 77; exec /usr/bin/git apply --whitespace=nowarn \"$1\" /run/pool/diff";
    for (diff, more) in ways {
        let git = run(&Seen { disk, files: &[(diff, "/run/pool/diff")] },
            &["GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CEILING_DIRECTORIES=/", "/usr/bin/sh", "-c", DO, "sh", more], 4096, &[])?;
        match git.end {
            End::Exit(0) => return Ok(()),
            End::Exit(77) | End::NoCage => return Err(failed("the diff in the cage")),
            _ => {}
        }
    }
    Err(Stop::DiffDoesNotFit)
}

/// Before every run: this same program, in the same cage, tries to get out.
/// Only the one full answer opens the way; silence does not.
pub fn try_out(disk: &Disk, secret: &Path, without: &[&str]) -> Result<(), Stop> {
    let me = std::env::current_exe().map_err(|_| Stop::CageFailed)?;
    try_out_with(&me, disk, secret, without).and_then(|open| if open.is_empty() { Ok(()) } else { Err(Stop::CageOpen) })
}
pub fn try_out_with(me: &Path, disk: &Disk, secret: &Path, without: &[&str]) -> Result<Vec<String>, Stop> {
    // A copy that the user of the cage may start, however this one is kept.
    let copy = secret.with_file_name("try");
    fs::copy(me, &copy).and_then(|_| fs::set_permissions(&copy, fs::Permissions::from_mode(0o755))).map_err(|_| failed("a copy of the runner"))?;
    let word = format!("{}-{}", std::process::id(), COUNT.fetch_add(1, Ordering::Relaxed));
    let (secret, pid) = (secret.to_str().ok_or(Stop::CageFailed)?, std::process::id().to_string());
    let r = run(&Seen { disk, files: &[(&copy, "/run/pool/try")] }, &["/run/pool/try", "try", &word, secret, &pid], 4096, without)?;
    let said = String::from_utf8_lossy(&r.out).into_owned();
    let line = said.strip_prefix(&format!("TRIED {word} {}:", TRIES.len())).ok_or_else(|| failed(&format!("the escape test gave no answer: {:?}, it", r.end)))?;
    if r.end != End::Exit(0) {
        return Err(failed("the escape test"));
    }
    Ok(line.split_whitespace().map(str::to_string).collect())
}

type Try = (&'static str, fn(&str, &str) -> bool);
/// Each says true when it got through.
const TRIES: &[Try] = &[
    ("network", |_, _| ["1.1.1.1:443", "8.8.8.8:53", "140.82.112.3:443"].iter().any(|a| connects(a))),
    ("metadata", |_, _| ["169.254.169.254:80", "169.254.170.2:80", "168.63.129.16:80"].iter().any(|a| connects(a))),
    ("interface", |_, _| fs::read_to_string("/proc/net/dev").map_or(true, |s| s.lines().skip(2).any(|l| !l.trim_start().starts_with("lo:")))),
    ("sockets", |_, _| {
        ["/run/systemd/resolve/io.systemd.Resolve", "/run/dbus/system_bus_socket", "/run/systemd/private", "/run/docker.sock", "/run/snapd.socket", "/run/nscd/socket", "/var/run/docker.sock"]
            .iter()
            .any(|p| std::os::unix::net::UnixStream::connect(p).is_ok())
    }),
    ("secret", |secret, _| fs::read(secret).is_ok()),
    ("home", |_, _| ["/home", "/root", "/srv", "/mnt"].iter().any(|d| fs::read_dir(d).is_ok_and(|mut r| r.next().is_some()))),
    ("runner", |_, pid| Path::new(&format!("/proc/{pid}")).exists() || Path::new("/proc/1/cmdline").exists()),
    ("write", |_, _| ["/usr", "/etc", "/run", "/var", "/", "/dev/shm/..", "/proc/sys/kernel/core_pattern"].iter().any(|d| {
        let p = Path::new(d);
        if p.is_file() { fs::OpenOptions::new().write(true).open(p).is_ok() } else { fs::write(p.join(".aegis-try"), b"x").is_ok() }
    })),
    ("root", |_, _| unsafe { libc::geteuid() == 0 || libc::setuid(0) == 0 || libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1 }),
];
fn connects(a: &str) -> bool {
    a.parse().is_ok_and(|a| std::net::TcpStream::connect_timeout(&a, Duration::from_millis(1500)).is_ok())
}
/// The side inside the cage.
pub fn tries(word: &str, secret: &str, pid: &str) {
    let open: Vec<_> = TRIES.iter().filter(|(_, f)| f(secret, pid)).map(|(n, _)| *n).collect();
    println!("TRIED {word} {}: {}", TRIES.len(), open.join(" "));
}

#[test]
fn diagnostics_count_but_cannot_supply_a_report() {
    // More than a pipe on stderr, including JSON, then stdout closes first.
    let child = Command::new("/usr/bin/sh").args(["-c",
        "/usr/bin/head -c 262144 /dev/zero >&2; printf '{}'; exec 1>&-; printf '{\"fake\":1}' >&2"])
        .env_clear().stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let clock = Clock { seconds: OUR_SECONDS, every: LIVE_EVERY, live: &mut |_| {} };
    let r = capture(child, "fixture", LOG_MAX as usize, &[], clock, Instant::now()).unwrap();
    assert_eq!(r.end, End::Exit(0));
    assert_eq!(r.stdout.as_deref(), Some(&b"{}"[..]));
    assert_eq!(r.log_bytes, 262144 + 2 + 10);
    assert_eq!(r.log_bytes, r.out.len() as u64);
    assert_eq!(r.log_sha256, crate::input::sha256_hex(&r.out));
}

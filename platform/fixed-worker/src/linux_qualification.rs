//! This computer's own qualification on Linux (docs/design/node-pairing-shared-v1.md
//! 4A.2): what the platform reads, and where the record lies. Every decision
//! is in connect_adapter's node_qualification, one for all platforms.
use crate::hex;
use aegis_node_connect_adapter::node_qualification::{derive, never_began, Blocked, Here, Os, Stored, Verdict, DEFAULT_MAX_AGE_MS};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

pub const METHOD: &str = "linux-rlimit-reap/v1";
pub const TOOL: &str = "aegis-node-qualify";
/// What runs, what works and what measured: the list of the package must name them as they are.
const FILES: [&str; 3] = ["./bin/resident_host", "./bin/aegis-node-cpu-worker", "./bin/aegis-node-qualify"];
const RUNS: usize = 5;
const TRIES: usize = 20;
const PAUSE: Duration = Duration::from_secs(20);

fn digest(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}
fn small(p: &Path, max: u64) -> Option<Vec<u8>> {
    let f = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(p).ok()?;
    let m = f.metadata().ok()?;
    let mut b = Vec::new();
    (m.is_file() && m.len() <= max).then_some(())?;
    f.take(max + 1).read_to_end(&mut b).ok()?;
    (b.len() as u64 <= max).then_some(b)
}
/// The build is the sha256 of SHA256SUMS, as in the signed release, and only
/// when the three programs beside it are the ones it names.
pub fn own_build(package: &Path) -> Option<String> {
    let raw = small(&package.join("SHA256SUMS"), 1 << 20)?;
    let text = std::str::from_utf8(&raw).ok()?;
    FILES.iter().all(|f| {
        let mut named = text.lines().filter_map(|l| l.split_once("  ")).filter(|(_, n)| n == f);
        let (Some((sum, _)), None) = (named.next(), named.next()) else { return false };
        small(&package.join(f), 64 << 20).is_some_and(|b| hex(&digest(&b)) == sum)
    }).then(|| hex(&digest(&raw)))
}
/// The name of the computer never leaves it: a hash with a purpose of its own.
fn host_id() -> Option<String> {
    let id = String::from_utf8(small(Path::new("/etc/machine-id"), 64)?).ok()?;
    let id = id.trim();
    (id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()) && id.bytes().any(|b| b != b'0'))
        .then(|| hex(&digest(format!("aegis.linux.cpu-qualification.host.v1:{id}").as_bytes())))
}
fn os_build() -> Option<String> {
    let s = String::from_utf8(small(Path::new("/proc/sys/kernel/osrelease"), 256)?).ok()?;
    let s: String = s.trim().chars().take(64).collect();
    (!s.is_empty()).then_some(s)
}
pub fn here(package: &Path) -> Option<Here> {
    // SAFETY: sysconf has no memory arguments.
    let processors = u32::try_from(unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) }).ok().filter(|n| (1..=64).contains(n))?;
    Some(Here { platform: Os::Linux, build_manifest_sha256: own_build(package)?, method: METHOD.into(), host_id: host_id()?, processors, os_build: os_build()? })
}
/// record.json and its raw reports, only from a folder that nobody else can write.
pub fn load(dir: &Path, package: &Path, now: u64) -> Option<Stored> {
    let m = fs::symlink_metadata(dir).ok()?;
    // SAFETY: no arguments, can not fail.
    (m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o077 == 0).then_some(())?;
    let record = small(&dir.join("record.json"), 16_384)?;
    let reports: Vec<Vec<u8>> = (1..=RUNS).map(|i| small(&dir.join(format!("report-{i}.json")), 65_536)).collect::<Option<_>>()?;
    Stored::open(&record, &reports, &here(package)?, now, digest)
}
fn write(p: &Path, b: &[u8]) -> std::io::Result<()> {
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(p)?;
    f.write_all(b)?;
    f.sync_all()
}
/// One run of the measuring program. None: stopped, or no report.
fn one(tool: &Path, package: &Path, stop: &mut impl FnMut() -> bool) -> Option<Vec<u8>> {
    use std::os::unix::process::CommandExt;
    let mut c = Command::new(tool);
    c.arg("--package").arg(package).env("LC_ALL", "C").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    // The owner's Stop ends us: then the run and its unit end too.
    // SAFETY: one async-signal-safe call between fork and exec.
    unsafe {
        c.pre_exec(|| if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) });
    }
    let mut child = c.spawn().ok()?;
    let out = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut b = Vec::new();
        out.take(65_537).read_to_end(&mut b).ok().map(|_| b)
    });
    let ok = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s.success(),
            // Its unit has the parent's death as a signal, so it ends with it.
            Ok(None) if !stop() => std::thread::sleep(Duration::from_millis(100)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };
    let b = reader.join().ok()??;
    (ok && !b.is_empty() && b.len() <= 65_536).then_some(b)
}
/// Five runs one after another, about two and a half minutes, then the record.
/// Never a Hub call, never a permission. `dir` is replaced as a whole.
pub fn measure(dir: &Path, package: &Path, now: impl Fn() -> u64, mut progress: impl FnMut(usize), mut stop: impl FnMut() -> bool) -> &'static str {
    let Some(h) = here(package) else { return "package_not_its_manifest" };
    let tool = package.join("bin").join(TOOL);
    let mut raw: Vec<Vec<u8>> = Vec::new();
    for _ in 0..TRIES {
        if raw.len() == RUNS { break; }
        progress(raw.len() + 1);
        let Some(b) = one(&tool, package, &mut stop) else { return "measurement_failed" };
        if never_began(&b) {
            for _ in 0..20 {
                if stop() { return "measurement_failed"; }
                std::thread::sleep(PAUSE / 20);
            }
            continue;
        }
        raw.push(b);
    }
    if raw.len() < RUNS { return "computer_too_busy_to_measure"; }
    let at = now();
    let Some(record) = derive(&raw, &h, at, DEFAULT_MAX_AGE_MS, digest) else { return "measurement_not_accepted" };
    let new = dir.with_extension("new");
    let _ = fs::remove_dir_all(&new);
    let put = || -> std::io::Result<()> {
        fs::DirBuilder::new().mode(0o700).create(&new)?;
        for (i, b) in raw.iter().enumerate() { write(&new.join(format!("report-{}.json", i + 1)), b)?; }
        write(&new.join("record.json"), &serde_json::to_vec(&record)?)?;
        match fs::remove_dir_all(dir) { Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e), _ => {} }
        fs::rename(&new, dir)
    };
    // Read back exactly as the turn will read it.
    if put().is_err() || load(dir, package, at).is_none() { return "measurement_failed"; }
    if record.result == Verdict::PASS { "measured_pass" } else { Blocked::Failed(record.reason).code() }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_build_is_its_list_and_the_programs_it_names() {
        let p = std::env::temp_dir().join(format!("aegis-qual-{}", std::process::id()));
        fs::create_dir_all(p.join("bin")).unwrap();
        let mut sums = String::new();
        for f in FILES { fs::write(p.join(f), f).unwrap(); sums += &format!("{}  {f}\n", hex(&digest(f.as_bytes()))); }
        fs::write(p.join("SHA256SUMS"), &sums).unwrap();
        assert_eq!(own_build(&p), Some(hex(&digest(sums.as_bytes()))));
        let h = here(&p).unwrap();
        assert!(h.host_id.len() == 64 && !h.host_id.contains(fs::read_to_string("/etc/machine-id").unwrap().trim()));
        assert!(load(&p.join("none"), &p, 1).is_none());
        fs::write(p.join(FILES[1]), "another worker").unwrap();
        assert_eq!(own_build(&p), None);
        fs::write(p.join(FILES[1]), FILES[1]).unwrap();
        fs::write(p.join("SHA256SUMS"), format!("{sums}{sums}")).unwrap();
        assert_eq!(own_build(&p), None, "a name twice");
        fs::remove_dir_all(&p).unwrap();
    }
}

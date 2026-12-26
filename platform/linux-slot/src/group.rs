//! The unit's own control group. Idle priority counts only between programs of
//! ONE group: against an owner's program in another group the idle child took
//! half of the processor (measured 2026-12-22). So the child gets a group
//! beside the owner's programs, with the lowest weight. Only the user's own
//! systemd is asked; no right is needed that the user does not have.
use std::{
    fs,
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// How the child gives way while it runs. The caller reports it; without a
/// group only `OwnerWatch` protects the owner against a unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GiveWay {
    /// Own group with the lowest weight, read back from the kernel.
    Group,
    /// Idle priority only: no user systemd or no processor control here.
    PriorityOnly,
}
/// Asking and moving together. The child does nothing during this time.
const WITHIN: Duration = Duration::from_secs(1);
const STEP: Duration = Duration::from_millis(2);

pub(crate) struct Group(PathBuf);
impl Group {
    /// Moves the child into its own group. None: it stays where it was.
    pub(crate) fn of(pid: u32) -> Option<Self> {
        let end = Instant::now() + WITHIN;
        let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_nanos();
        let name = format!("aegis-node-unit-{pid}-{since}.scope");
        // SAFETY: no arguments, can not fail.
        let run = std::env::var_os("XDG_RUNTIME_DIR").unwrap_or_else(|| format!("/run/user/{}", unsafe { libc::getuid() }).into());
        let mut ask = Command::new("/usr/bin/busctl")
            .args(["--user", "--quiet", "call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager"])
            .args(["StartTransientUnit", "ssa(sv)a(sa(sv))", &name, "fail", "3"])
            .args(["PIDs", "au", "1", &pid.to_string(), "CPUWeight", "t", "1", "CollectMode", "s", "inactive-or-failed", "0"])
            .env_clear()
            .env("XDG_RUNTIME_DIR", run)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let answered = loop {
            match ask.try_wait() {
                Ok(Some(s)) => break s.success(),
                Ok(None) if Instant::now() < end => std::thread::sleep(STEP),
                _ => {
                    let _ = ask.kill();
                    let _ = ask.wait();
                    break false;
                }
            }
        };
        while answered && Instant::now() < end {
            let now = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
            if let Some(path) = now.lines().find_map(|l| l.strip_prefix("0::/")).filter(|p| p.ends_with(&name)) {
                let g = Self(PathBuf::from("/sys/fs/cgroup").join(path));
                // Newer kernels know a weight below 1. Older ones keep the 1.
                let _ = fs::write(g.0.join("cpu.idle"), "1");
                let is_one = |f| fs::read_to_string(g.0.join(f)).is_ok_and(|v| v.trim() == "1");
                return (is_one("cpu.idle") || is_one("cpu.weight")).then_some(g);
            }
            std::thread::sleep(STEP);
        }
        None
    }
    /// Right before the kill: an ending process needs a processor too. At the
    /// lowest weight that took up to 0.8 s, with a normal one 7 ms.
    pub(crate) fn raise(&self) {
        let _ = fs::write(self.0.join("cpu.idle"), "0");
        let _ = fs::write(self.0.join("cpu.weight"), "100");
    }
}

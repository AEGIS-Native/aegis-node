//! How a unit gives way on Linux: one place for the real worker and for the
//! program that measures it, so that the measured thing is the used thing.
use crate::{group::Group, owner_watch::OwnerWatch};

pub(crate) struct Guard {
    pid: u32,
    group: Option<Group>,
    watch: OwnerWatch,
}
impl Guard {
    /// Call while the child still waits for its input. None: idle priority
    /// can not be set, or this computer does not tell how busy it is. Then
    /// the unit must not run.
    pub(crate) fn of(pid: u32) -> Option<Self> {
        let p = libc::sched_param { sched_priority: 0 };
        // SAFETY: our own child, not reaped yet, so the number is still its own.
        if unsafe { libc::sched_setscheduler(pid as libc::pid_t, libc::SCHED_IDLE, &p) } != 0 {
            return None;
        }
        let group = Group::of(pid);
        Some(Self { pid, group, watch: OwnerWatch::new()? })
    }
    /// The owner needs the computer: end the unit now.
    pub(crate) fn owner_active(&mut self) -> bool {
        // No answer about our own use counts as none: then the owner's share looks larger, never smaller.
        let own = cpu_us(self.pid).unwrap_or(0);
        self.watch.active(own)
    }
    /// Right before the kill: an ending process needs a processor too.
    pub(crate) fn before_kill(&self) {
        if let Some(g) = &self.group {
            g.raise();
        }
    }
    #[cfg(test)]
    pub(crate) fn has_group(&self) -> bool {
        self.group.is_some()
    }
}
/// No fixed worker of this user lives, whoever started it. In doubt: one does.
pub fn no_worker_lives() -> bool {
    // SAFETY: no arguments, can not fail.
    let me = unsafe { libc::geteuid() };
    let Ok(all) = std::fs::read_dir("/proc") else { return false };
    all.flatten().filter(|e| e.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit())).all(|e| {
        use std::os::unix::fs::MetadataExt;
        if !e.metadata().is_ok_and(|m| m.uid() == me) { return true; }
        std::fs::read_link(e.path().join("exe")).map_or(true, |p| !p.to_string_lossy().contains("aegis-node-cpu-worker"))
    })
}
/// CPU time so far of our own living child.
fn cpu_us(pid: u32) -> Option<u64> {
    // SAFETY: both calls write into valid values; the child is not reaped yet.
    unsafe {
        let (mut clock, mut t) = (0, std::mem::zeroed::<libc::timespec>());
        (libc::clock_getcpuclockid(pid as libc::pid_t, &mut clock) == 0 && libc::clock_gettime(clock, &mut t) == 0)
            .then(|| t.tv_sec as u64 * 1_000_000 + t.tv_nsec as u64 / 1000)
    }
}

#[cfg(test)]
#[test]
fn a_unit_gives_way_and_still_ends_at_once() {
    let mut child = std::process::Command::new("/bin/sh").args(["-c", "while :; do :; done"]).spawn().unwrap();
    let g = Guard::of(child.id()).unwrap();
    // SAFETY: reads the policy of our own living child.
    assert_eq!(unsafe { libc::sched_getscheduler(child.id() as libc::pid_t) }, libc::SCHED_IDLE);
    println!("own group: {}", g.has_group());
    if g.has_group() {
        let at = std::fs::read_to_string(format!("/proc/{}/cgroup", child.id())).unwrap();
        assert!(at.contains("aegis-node-unit-"), "{at}");
    }
    let t = std::time::Instant::now();
    g.before_kill();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(t.elapsed() < std::time::Duration::from_secs(1), "{:?}", t.elapsed());
    assert!(Guard::of(child.id()).is_none(), "no child, no guard");
}

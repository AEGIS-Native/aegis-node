//! Windows read-only host CPU observation. Diagnostic only: not a grant,
//! worker containment, reservation, proof, or prediction of future capacity.
//! GetSystemTimes reports 100ns units; kernel time INCLUDES idle.
//! https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-getsystemtimes
use crate::admission::{Availability, Observation, JSON_SAFE_MAX};

#[derive(Clone, Copy, Debug)]
struct Sample {
    idle: u64,
    kernel: u64,
    user: u64,
    groups: u16,
    cpus: u32,
    wall_ms: u64,
    mono_ms: u64,
}

// Single processor group only. Never extrapolate one group to the host.
// Reject reset, topology change, clock discontinuity and implausible counts.
fn project(a: Sample, b: Sample) -> Option<Observation> {
    if a.groups != 1 || b.groups != 1 || a.cpus != b.cpus ||
        !(1..=64).contains(&a.cpus) || a.wall_ms == 0 ||
        b.wall_ms > JSON_SAFE_MAX - 1000 || a.idle > a.kernel || b.idle > b.kernel {
        return None;
    }
    let elapsed = b.mono_ms.checked_sub(a.mono_ms)?;
    let wall = b.wall_ms.checked_sub(a.wall_ms)?;
    if !(100..=2000).contains(&elapsed) || elapsed.abs_diff(wall) > 100 {
        return None;
    }
    let idle = b.idle.checked_sub(a.idle)?;
    let kernel = b.kernel.checked_sub(a.kernel)?;
    let user = b.user.checked_sub(a.user)?;
    let total = kernel.checked_add(user)?;
    if idle > kernel || total == 0 { return None; }
    // 100ns counter units. Permit bounded sampling/accounting jitter, then
    // discard that full margin from measured idle; never mint capacity from it.
    let ceiling = elapsed.checked_mul(10_000)?.checked_mul(u64::from(a.cpus))?;
    let margin = 100u64.checked_mul(10_000)?.checked_mul(u64::from(a.cpus))?;
    if total.abs_diff(ceiling) > margin { return None; }
    let us = idle.saturating_sub(margin).min(ceiling) / 10;
    if us == 0 || us > JSON_SAFE_MAX { return None; }
    Some(Observation { availability: Availability::Available(us),
        observed_at_ms: b.wall_ms, expires_at_ms: b.wall_ms + 1000 })
}

// The final safety callback can block on the OS. Use both clocks at
// completion; never renew the original sample's validity window.
fn completion_is_fresh(b: Sample, o: Observation, wall_ms: u64, mono_ms: u64) -> bool {
    let Some(wall_age) = wall_ms.checked_sub(b.wall_ms) else { return false; };
    let Some(mono_age) = mono_ms.checked_sub(b.mono_ms) else { return false; };
    let Some(ttl) = o.expires_at_ms.checked_sub(b.wall_ms) else { return false; };
    o.observed_at_ms == b.wall_ms && ttl == 1000 &&
        mono_age < ttl && wall_age.abs_diff(mono_age) <= 100 && o.valid_at(wall_ms)
}

#[cfg(windows)]
mod native {
    use super::*;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    #[repr(C)]
    #[derive(Default)]
    struct FileTime { low: u32, high: u32 }
    impl FileTime {
        fn ticks(&self) -> u64 { (u64::from(self.high) << 32) | u64::from(self.low) }
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemTimes(idle: *mut FileTime, kernel: *mut FileTime, user: *mut FileTime) -> i32;
        fn GetActiveProcessorGroupCount() -> u16;
        fn GetActiveProcessorCount(group: u16) -> u32;
    }
    fn topology() -> Option<(u16,u32)> {
        let groups = unsafe { GetActiveProcessorGroupCount() };
        if groups != 1 { return None; }
        let cpus = unsafe { GetActiveProcessorCount(0) };
        if !(1..=64).contains(&cpus) { return None; }
        Some((groups,cpus))
    }
    fn sample(start: Instant) -> Option<Sample> {
        let before = start.elapsed();
        let (groups,cpus) = topology()?;
        let (mut idle,mut kernel,mut user) = (FileTime::default(),FileTime::default(),FileTime::default());
        if unsafe { GetSystemTimes(&mut idle,&mut kernel,&mut user) } == 0 { return None; }
        if topology()? != (groups,cpus) { return None; }
        let wall_ms = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_millis()).ok()?;
        let after = start.elapsed();
        // The old bound covered only GetSystemTimes, not topology or clock reads.
        if after.checked_sub(before)? > Duration::from_millis(20) { return None; }
        let mono_ms = u64::try_from(after.as_millis()).ok()?;
        Some(Sample { idle:idle.ticks(), kernel:kernel.ticks(), user:user.ticks(), groups,cpus,wall_ms,mono_ms })
    }
    // One caller-triggered sample pair. No service, timer loop, worker or
    // credentials. The caller's safety predicate can only deny observation.
    pub fn observe(mut safe: impl FnMut() -> bool) -> Option<Observation> {
        if !safe() { return None; }
        let start = Instant::now();
        let a = sample(start)?;
        for _ in 0..15 {
            std::thread::sleep(Duration::from_millis(100));
            if !safe() { return None; }
        }
        let b = sample(start)?;
        if !safe() { return None; }
        let observation = project(a,b)?;
        let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_millis()).ok()?;
        let mono_now = u64::try_from(start.elapsed().as_millis()).ok()?;
        if !completion_is_fresh(b, observation, now, mono_now) { return None; }
        Some(observation)
    }
}
#[cfg(windows)]
pub use native::observe;

#[cfg(test)]
mod tests {
    use super::*;
    fn pair() -> (Sample,Sample) {
        let a = Sample { idle:10_000_000,kernel:20_000_000,user:30_000_000,
            groups:1,cpus:2,wall_ms:1000,mono_ms:100 };
        let b = Sample { idle:30_000_000,kernel:43_000_000,user:37_000_000,
            wall_ms:2500,mono_ms:1600,..a };
        (a,b)
    }
    #[test] fn same_unit_no_double_count_of_idle() {
        let (a,b)=pair();
        let o=project(a,b).unwrap();
        assert_eq!(o.availability,Availability::Available(1_800_000));
        assert_eq!((o.observed_at_ms,o.expires_at_ms),(2500,3500));
        assert!(o.valid_at(2500)); assert!(!o.valid_at(3500));
    }
    #[test] fn invalid_topology_reset_or_clock_denied() {
        let (a,b)=pair();
        for bad in [
            Sample{groups:2,..b},Sample{cpus:3,..b},Sample{cpus:0,..b},
            Sample{idle:a.idle-1,..b},Sample{kernel:a.kernel-1,..b},
            Sample{user:a.user-1,..b},Sample{wall_ms:999,..b},
            Sample{wall_ms:2800,..b},Sample{mono_ms:199,..b},
            Sample{mono_ms:2101,..b},Sample{wall_ms:JSON_SAFE_MAX,..b},
        ] { assert!(project(a,bad).is_none(),"{bad:?}"); }
        assert!(project(Sample{groups:0,..a},b).is_none());
        assert!(project(Sample{cpus:65,..a},Sample{cpus:65,..b}).is_none());
    }
    #[test] fn inconsistent_counter_or_zero_idle_denied() {
        let (a,b)=pair();
        for bad in [
            Sample{idle:a.idle,..b},
            Sample{idle:a.idle+1_000_000,..b},
            Sample{idle:b.kernel+1,..b},
            Sample{idle:34_000_000,..b},
            Sample{kernel:b.kernel+10_000_000,..b},
            Sample{kernel:a.kernel,user:a.user,idle:a.idle,..b},
            Sample{kernel:a.kernel+1,user:u64::MAX,..b},
        ] { assert!(project(a,bad).is_none(),"{bad:?}"); }
    }
    #[test] fn completion_never_renews_sample_or_ignores_monotonic_expiry() {
        let (a,b)=pair();
        let o=project(a,b).unwrap();
        for (wall,mono,expected) in [
            (2500,1600,true), (3499,2599,true), (2600,1800,true),
            (2599,1800,false), (3500,2600,false),
            (3400,2600,false), (2500,2600,false),
            (2499,1600,false), (2500,1599,false),
            (2601,1600,false), (u64::MAX,2600,false),
        ] {
            assert_eq!(completion_is_fresh(b,o,wall,mono),expected,"wall={wall} mono={mono}");
        }
        assert!(!completion_is_fresh(b,Observation{expires_at_ms:3501,..o},2500,1600));
        assert!(!completion_is_fresh(b,Observation{observed_at_ms:2499,..o},2500,1600));
    }
    #[cfg(windows)]
    #[test] fn native_stop_refuses_before_sampling() {
        assert!(observe(||false).is_none());
    }
}

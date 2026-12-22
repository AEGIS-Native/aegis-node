//! Is the owner using this computer? (design 4B.2, decision 47770)
//! CPU use by OTHER programs above half of the processors, seen twice in a
//! row. The unit's own CPU time over the same interval is subtracted, so a
//! unit never ends because of itself, also on a computer with two processors.
use std::time::{Duration, Instant};

pub const EVERY: Duration = Duration::from_millis(250);
const IN_A_ROW: u32 = 2;

#[derive(Clone, Copy)]
struct Seen {
    at: Instant,
    busy_us: u64,
    own_us: u64,
}
pub struct OwnerWatch {
    processors: u64,
    tick_us: u64,
    last: Option<Seen>,
    over: u32,
}
/// user, nice, system, irq and softirq of the first line of /proc/stat, in
/// ticks. Not idle, not iowait, not steal: a neighbour of a rented machine is
/// not the owner. Guest time is already inside user and nice.
fn busy_ticks(stat: &str) -> Option<u64> {
    let mut f = stat.lines().next()?.split_ascii_whitespace();
    if f.next()? != "cpu" {
        return None;
    }
    let v: Vec<u64> = f.take(8).map(|s| s.parse().ok()).collect::<Option<_>>()?;
    (v.len() == 8).then(|| v[0] + v[1] + v[2] + v[5] + v[6])
}
impl OwnerWatch {
    /// Make it right before `run_pack`: the first look compares with now.
    /// None when this computer does not tell how busy it is: then nothing runs.
    pub fn new() -> Option<Self> {
        // SAFETY: sysconf has no memory arguments.
        let (n, hz) = unsafe { (libc::sysconf(libc::_SC_NPROCESSORS_ONLN), libc::sysconf(libc::_SC_CLK_TCK)) };
        if n < 1 || !(1..=1_000_000).contains(&hz) {
            return None;
        }
        let (at, tick_us) = (Instant::now(), 1_000_000 / hz as u64);
        let busy_us = busy_ticks(&std::fs::read_to_string("/proc/stat").ok()?)? * tick_us;
        Some(Self { processors: n as u64, tick_us, last: Some(Seen { at, busy_us, own_us: 0 }), over: 0 })
    }
    /// Call as often as you like with the unit's CPU time so far; it looks
    /// every 250 ms. True: the owner needs the computer, end the unit now. A
    /// computer that stops answering counts as in use.
    pub fn active(&mut self, own_us: u64) -> bool {
        let at = Instant::now();
        if self.last.is_some_and(|l| at - l.at < EVERY) {
            return self.over >= IN_A_ROW;
        }
        match std::fs::read_to_string("/proc/stat").ok().and_then(|s| busy_ticks(&s)) {
            Some(t) => self.look(Seen { at, busy_us: t * self.tick_us, own_us }),
            None => self.over = IN_A_ROW,
        }
        self.over >= IN_A_ROW
    }
    fn look(&mut self, now: Seen) {
        if let Some(l) = self.last {
            let wall = (now.at - l.at).as_micros() as u64;
            let own = now.own_us.saturating_sub(l.own_us);
            let other = now.busy_us.saturating_sub(l.busy_us).saturating_sub(own);
            self.over = if other * 2 > wall * self.processors { self.over + 1 } else { 0 };
        }
        self.last = Some(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// `steps`: (busy ms of the computer, own ms of the unit) per 250 ms.
    fn run(processors: u64, steps: &[(u64, u64)]) -> Vec<bool> {
        let start = Instant::now();
        let mut w = OwnerWatch { processors, tick_us: 10_000, last: None, over: 0 };
        let (mut busy, mut own) = (5_000_000, 0);
        w.look(Seen { at: start, busy_us: busy, own_us: own });
        steps.iter().zip(1..).map(|((b, o), n)| {
            busy += b * 1000;
            own += o * 1000;
            w.look(Seen { at: start + EVERY * n, busy_us: busy, own_us: own });
            w.over >= IN_A_ROW
        }).collect()
    }
    #[test]
    fn the_unit_never_ends_because_of_itself() {
        // one full core of two, of one, and of eight: only the unit is working
        for n in [1, 2, 8] {
            assert_eq!(run(n, &[(250, 250); 4]), [false; 4], "{n}");
        }
    }
    #[test]
    fn half_of_the_processors_is_the_line() {
        // eight processors, unit on one: others may use four, not five
        assert_eq!(run(8, &[(1250, 250); 4]), [false; 4]);
        assert_eq!(run(8, &[(1500, 250); 3]), [false, true, true]);
        // two processors: others may use one
        assert_eq!(run(2, &[(500, 250); 3]), [false; 3]);
        assert_eq!(run(2, &[(500, 100); 3]), [false, true, true]);
    }
    #[test]
    fn one_short_peak_is_not_the_owner() {
        assert_eq!(run(4, &[(1000, 0), (100, 0), (1000, 0), (100, 0), (1000, 0), (1000, 0)]), [false, false, false, false, false, true]);
    }
    #[test]
    fn the_line_of_the_system_is_read_exactly() {
        assert_eq!(busy_ticks("cpu  10 20 30 400 50 6 7 80 9 9\ncpu0 1 1"), Some(73));
        for bad in ["", "cpu0 1 2 3 4 5 6 7 8", "cpu 1 2 3", "cpu a 2 3 4 5 6 7 8"] {
            assert_eq!(busy_ticks(bad), None);
        }
        assert!(OwnerWatch::new().is_some());
    }
}

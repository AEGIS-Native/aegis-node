//! What Linux tells about the owner's use of the computer. The rule itself is
//! `aegis_node_program_slot::owner`, one for every platform.
use aegis_node_program_slot::owner;
use std::time::Instant;

pub struct OwnerWatch {
    tick_us: u64,
    rule: owner::OwnerWatch,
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
fn busy_us(tick_us: u64) -> Option<u64> {
    Some(busy_ticks(&std::fs::read_to_string("/proc/stat").ok()?)? * tick_us)
}
impl OwnerWatch {
    /// Make it right before `run_pack`. None when this computer does not tell
    /// how busy it is: then nothing runs.
    pub fn new() -> Option<Self> {
        // SAFETY: sysconf has no memory arguments.
        let (n, hz) = unsafe { (libc::sysconf(libc::_SC_NPROCESSORS_ONLN), libc::sysconf(libc::_SC_CLK_TCK)) };
        if n < 1 || !(1..=1_000_000).contains(&hz) {
            return None;
        }
        let tick_us = 1_000_000 / hz as u64;
        Some(Self { tick_us, rule: owner::OwnerWatch::new(n as u64, Instant::now(), busy_us(tick_us))? })
    }
    /// Call as often as you like with the unit's CPU time so far. True: the
    /// owner needs the computer, end the unit now.
    pub fn active(&mut self, own_us: u64) -> bool {
        let tick_us = self.tick_us;
        self.rule.active(Instant::now(), own_us, || busy_us(tick_us))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn the_line_of_the_system_is_read_exactly() {
        assert_eq!(busy_ticks("cpu  10 20 30 400 50 6 7 80 9 9\ncpu0 1 1"), Some(73));
        for bad in ["", "cpu0 1 2 3 4 5 6 7 8", "cpu 1 2 3", "cpu a 2 3 4 5 6 7 8"] {
            assert_eq!(busy_ticks(bad), None);
        }
        assert!(OwnerWatch::new().is_some());
    }
}

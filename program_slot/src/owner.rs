//! Is the owner using this computer? (design 4B.2, decision 47770)
//! CPU use by OTHER programs above half of the processors, seen twice in a
//! row. The unit's own CPU time over the same interval is subtracted, so a
//! unit never ends because of itself, also on a computer with two processors.
//! For the parent on every platform. The platform reads the busy time; there
//! is no clock and no system call in here.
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
    last: Seen,
    over: u32,
}
impl OwnerWatch {
    /// Make it right before the unit starts: the first look compares with now.
    /// `busy_us`: what all processors together have worked since the start of
    /// the computer. None when the computer does not tell, or has no
    /// processor: then nothing runs.
    pub fn new(processors: u64, at: Instant, busy_us: Option<u64>) -> Option<Self> {
        (processors > 0).then_some(())?;
        Some(Self { processors, last: Seen { at, busy_us: busy_us?, own_us: 0 }, over: 0 })
    }
    /// Call as often as you like with the unit's CPU time so far; it looks
    /// every 250 ms, and only then calls `busy_us`. True: the owner needs the
    /// computer, end the unit now. A computer that stops answering counts as
    /// in use, on every platform.
    pub fn active(&mut self, at: Instant, own_us: u64, busy_us: impl FnOnce() -> Option<u64>) -> bool {
        let l = self.last;
        if at.saturating_duration_since(l.at) >= EVERY {
            self.over = match busy_us() {
                None => IN_A_ROW,
                Some(busy_us) => {
                    self.last = Seen { at, busy_us, own_us };
                    let wall = (at - l.at).as_micros() as u64;
                    let own = own_us.saturating_sub(l.own_us);
                    let other = busy_us.saturating_sub(l.busy_us).saturating_sub(own);
                    if other * 2 > wall * self.processors { self.over + 1 } else { 0 }
                }
            };
        }
        self.over >= IN_A_ROW
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// `steps`: (busy ms of the computer, own ms of the unit) per 250 ms.
    fn run(processors: u64, steps: &[(u64, u64)]) -> Vec<bool> {
        let start = Instant::now();
        let (mut busy, mut own) = (5_000_000, 0);
        let mut w = OwnerWatch::new(processors, start, Some(busy)).unwrap();
        steps.iter().zip(1..).map(|((b, o), n)| {
            busy += b * 1000;
            own += o * 1000;
            w.active(start + EVERY * n, own, || Some(busy))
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
    fn it_looks_every_250_ms_and_no_answer_means_in_use() {
        let start = Instant::now();
        let mut w = OwnerWatch::new(4, start, Some(0)).unwrap();
        assert!(!w.active(start + EVERY - Duration::from_millis(1), 0, || panic!("too early to look")));
        assert!(!w.active(start - EVERY, 0, || panic!("a clock that went back is not a look")));
        assert!(w.active(start + EVERY, 0, || None));
        assert!(OwnerWatch::new(4, start, None).is_none() && OwnerWatch::new(0, start, Some(0)).is_none());
    }
}

//! COMPARE (node-compare-v1): one unit after another of the phone's own drawing. Three independent libraries of post-quantum
//! cryptography compute the same fresh cases in the program slot; their `fresh_hash` must be the same. The programs and units lie
//! in the package by hash; the child gets a family and a share of time, and says one line for each finished unit.
use crate::*;
use aegis_node_program_slot::{hex, sha256, Fail, Program, Unit};
use std::cell::RefCell;
use std::io::{Read, Write};

pub const MODE: &str = COMPARE_MODE;
pub struct Target {
    pub name: &'static str,
    /// Cases in one unit.
    pub cases: u32,
    unit: &'static [u8],
}
/// The place of a target here is its number on the pipe; the first three are the family 0, the others 1.
pub const TARGETS: [Target; 6] = [
    Target { name: "ml-kem-512", cases: 16, unit: include_bytes!("../slot/compare/kem-0-16.s1pk") },
    Target { name: "ml-kem-768", cases: 16, unit: include_bytes!("../slot/compare/kem-1-16.s1pk") },
    Target { name: "ml-kem-1024", cases: 16, unit: include_bytes!("../slot/compare/kem-2-16.s1pk") },
    Target { name: "ml-dsa-44", cases: 2, unit: include_bytes!("../slot/compare/dsa-0-2.s1pk") },
    Target { name: "ml-dsa-65", cases: 2, unit: include_bytes!("../slot/compare/dsa-1-2.s1pk") },
    Target { name: "ml-dsa-87", cases: 2, unit: include_bytes!("../slot/compare/dsa-2-2.s1pk") },
];
macro_rules! program {
    ($name:literal) => {
        (include_bytes!(concat!("../slot/compare/", $name, ".program.json")) as &[u8], include_bytes!(concat!("../slot/compare/", $name, ".wasm")) as &[u8])
    };
}
type Files = (&'static [u8], &'static [u8]);
fn files(family: usize) -> [Files; 3] {
    match family {
        0 => [program!("s1-rustcrypto-ml-kem"), program!("s1-libcrux-ml-kem"), program!("s1-fips203")],
        _ => [program!("s1-rustcrypto-ml-dsa"), program!("s1-libcrux-ml-dsa"), program!("s1-fips204")],
    }
}
/// The name of this set: the hash of the hashes of its six programs and six units, in their order. A test holds it.
pub const SET_SHA256: &str = "07214d550f274bee9601d73be5a6158599b2dfc0553cdb4a4ef9cf5c71e287b0";
/// Address space or memory the child may hold; three programs and one instance need under 40 MiB.
pub const MEMORY: u64 = 64 << 20;
/// The child begins no program in the last moment of its time.
const LAST_MS: u64 = 500;

/// How one library ended a unit: its `fresh_hash`, or a word.
fn answer(outcome: Result<String, Fail>) -> String {
    let text = match outcome {
        Ok(t) => t,
        Err(Fail::Fuel) => return "fuel".into(),
        Err(Fail::Trap) => return "trap".into(),
        Err(_) => return "failed".into(),
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { return "failed".into() };
    match v["fresh_hash"].as_str() {
        _ if v["trap"] != 0 => "trap".into(),
        Some(h) if v["fresh"] == 1 && v["cases"] == 1 && v["fail"] == 0 && v["unsupported"] == 0 && is_hash(h) => h.into(),
        _ => "failed".into(),
    }
}
fn is_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
fn is_answer(s: &str) -> bool {
    is_hash(s) || matches!(s, "fuel" | "trap" | "failed")
}
fn agree(a: &[String; 3]) -> bool {
    is_hash(&a[0]) && a[0] == a[1] && a[1] == a[2]
}

/// The share of time the parent asks for, between two programs.
struct Pace {
    parent: u32,
    until: Instant,
    share: u8,
    longest: Duration,
}
impl Pace {
    /// False: the parent is gone, or its word is none of ours.
    fn listen(&mut self) -> bool {
        loop {
            if unsafe { libc::getppid() } != self.parent as libc::pid_t {
                return false;
            }
            let mut b = [0u8; 64];
            let n = unsafe { libc::read(libc::STDIN_FILENO, b.as_mut_ptr().cast(), b.len()) };
            if n == 0 {
                return false;
            }
            if n < 0 {
                match std::io::Error::last_os_error().raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::EAGAIN) => return true,
                    _ => return false,
                }
            }
            for &d in &b[..n as usize] {
                if !valid_duty(d) {
                    return false;
                }
                self.share = d;
            }
        }
    }
    /// Waits as long as the share asks after `worked`; a change of the share counts at once. None: end now. Some(false): no time for one more.
    fn rest(&mut self, worked: Duration) -> Option<bool> {
        self.longest = self.longest.max(worked);
        let from = Instant::now();
        loop {
            if !self.listen() {
                return None;
            }
            if Instant::now() + 2 * self.longest + Duration::from_millis(LAST_MS) >= self.until {
                return Some(false);
            }
            if self.share != 0 && from.elapsed() >= worked * u32::from(100 - self.share) / u32::from(self.share) {
                return Some(true);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

enum Round {
    Done([String; 3]),
    /// The time of this child is over: the unit is dropped.
    Late,
    Gone,
}
fn round(programs: &[Program; 3], target: usize, seed: [u8; 32], second: bool, pace: &mut dyn FnMut(Duration) -> Option<bool>) -> Round {
    let bytes = TARGETS[target].unit;
    let mut out: [String; 3] = Default::default();
    for (program, out) in programs.iter().zip(&mut out) {
        let from = Instant::now();
        *out = answer(program.run_unit(&Unit { bytes, sha256: sha256(bytes), seed: Some(seed) }).outcome);
        match pace(from.elapsed()) {
            Some(true) => {}
            Some(false) => return Round::Late,
            None => return Round::Gone,
        }
    }
    plant(&seed, second, &mut out);
    Round::Done(out)
}
/// Only in a build for the walk: a fault and a miscount that are known before.
#[cfg(feature = "compare-walk")]
fn plant(seed: &[u8; 32], second: bool, a: &mut [String; 3]) {
    if seed[0] == 0 || (seed[0] == 1 && !second) {
        a[2] = "0".repeat(64);
    }
}
#[cfg(not(feature = "compare-walk"))]
fn plant(_: &[u8; 32], _: bool, _: &mut [String; 3]) {}

/// One unit, and a second time from the beginning when the three do not agree. None: no line, the child ends; the word says how.
fn unit(programs: &[Program; 3], target: usize, seed: [u8; 32], pace: &mut dyn FnMut(Duration) -> Option<bool>) -> Result<Event, bool> {
    let first = match round(programs, target, seed, false, pace) {
        Round::Done(a) => a,
        Round::Late => return Err(true),
        Round::Gone => return Err(false),
    };
    if agree(&first) {
        return Ok(Event::Unit(target as u8));
    }
    // This round has no time to lose a find to: it is computed to its end, the parent's wall alone may cut it.
    let again = match round(programs, target, seed, true, &mut |_| Some(true)) {
        Round::Done(a) => a,
        _ => return Err(false),
    };
    Ok(if again == first { Event::Find { target: target as u8, seed: hex(&seed), answers: first } } else { Event::Odd(target as u8) })
}
fn open(family: usize) -> Option<[Program; 3]> {
    let [a, b, c] = files(family).map(|(manifest, wasm)| Program::load(manifest, wasm).ok());
    Some([a?, b?, c?])
}
fn drawn() -> Option<[u8; 32]> {
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom").ok()?.read_exact(&mut seed).ok()?;
    Some(seed)
}

/// The child: limits first, then units until its time is nearly over.
pub fn child(parent: u32, guard: u32, memory: u64, wall_ms: u64, family: &str) -> i32 {
    let family = match family {
        "0" => 0,
        "1" => 1,
        _ => return 20,
    };
    let rc = child_limits(parent, guard, memory, wall_ms);
    if rc != 0 {
        return rc;
    }
    if !set_nonblocking(libc::STDIN_FILENO) {
        return 22;
    }
    let mut pace = Pace { parent, until: Instant::now() + Duration::from_millis(wall_ms), share: 0, longest: Duration::ZERO };
    let (Some(programs), Some(start)) = (open(family), drawn()) else { return 24 };
    // Where the round of three sizes begins is drawn too: a child that is ended early does not always leave out the last.
    let mut next = usize::from(start[0]);
    match pace.rest(Duration::ZERO) {
        Some(true) => {}
        Some(false) => return 0,
        None => return 24,
    }
    loop {
        let target = family * 3 + next % 3;
        next += 1;
        let Some(seed) = drawn() else { return 24 };
        match unit(&programs, target, seed, &mut |worked| pace.rest(worked)) {
            Ok(event) => {
                if std::io::stdout().write_all(event.line().as_bytes()).is_err() {
                    return 24;
                }
            }
            Err(true) => return 0,
            Err(false) => return 24,
        }
    }
}

/// What a child says of one unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Unit(u8),
    /// The phone computed the same unit twice with two answers.
    Odd(u8),
    Find { target: u8, seed: String, answers: [String; 3] },
}
impl Event {
    pub fn line(&self) -> String {
        match self {
            Event::Unit(t) => format!("u{t}\n"),
            Event::Odd(t) => format!("o{t}\n"),
            Event::Find { target, seed, answers } => format!("f{target} {seed} {}\n", answers.join(" ")),
        }
    }
    /// Exactly one of our lines, without its end, and of this family.
    pub fn parse(line: &str, family: usize) -> Option<Event> {
        let target = |s: &str| s.parse::<u8>().ok().filter(|t| s.len() == 1 && usize::from(*t) / 3 == family);
        match line.as_bytes().first()? {
            b'u' => Some(Event::Unit(target(&line[1..])?)),
            b'o' => Some(Event::Odd(target(&line[1..])?)),
            b'f' => {
                let v: Vec<&str> = line[1..].split(' ').collect();
                let [t, seed, a, b, c] = v[..] else { return None };
                let answers = [a, b, c].map(String::from);
                (is_hash(seed) && answers.iter().all(|a| is_answer(a)) && !agree(&answers)).then_some(())?;
                Some(Event::Find { target: target(t)?, seed: seed.into(), answers })
            }
            _ => None,
        }
    }
}
/// The longest line is that of a find.
const LONGEST_LINE: usize = 2 + 4 * 65 + 1;
struct Lines<R> {
    pipe: Option<R>,
    part: Vec<u8>,
    family: usize,
    wrong: bool,
}
impl<R: Read> Lines<R> {
    /// Everything that is there now. A line of another form ends the listening, and with it the child.
    fn take(&mut self, each: &mut dyn FnMut(Event)) {
        let mut b = [0u8; 4096];
        while !self.wrong {
            let n = match self.pipe.as_mut().map(|p| p.read(&mut b)) {
                Some(Ok(n)) if n > 0 => n,
                Some(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                _ => return,
            };
            for &byte in &b[..n] {
                if byte != b'\n' {
                    self.part.push(byte);
                    self.wrong |= self.part.len() > LONGEST_LINE;
                } else {
                    match std::str::from_utf8(&self.part).ok().and_then(|l| Event::parse(l, self.family)) {
                        Some(event) => each(event),
                        None => self.wrong = true,
                    }
                    self.part.clear();
                }
                if self.wrong {
                    return;
                }
            }
        }
    }
}
/// The parent: the watcher of every other child, and the lines as they come. True: the child ended by itself and in order.
pub fn run(dir: &Path, family: usize, wall_ms: u64, mut safe: impl FnMut() -> bool, duty: impl FnMut() -> u8, mut each: impl FnMut(Event), failure: &mut ProbeDiagnostic) -> bool {
    if family > 1 {
        return false;
    }
    failure.phase = 4;
    let lines = RefCell::new(Lines { pipe: None, part: Vec::new(), family, wrong: false });
    let each = RefCell::new(&mut each as &mut dyn FnMut(Event));
    let hear = || {
        let mut l = lines.borrow_mut();
        l.take(&mut **each.borrow_mut());
        !l.wrong
    };
    // One processor for all of its time, and the second of the guard.
    let reserved = (wall_ms + 2_000) * 1_000;
    let word = if family == 0 { "0" } else { "1" };
    let mut begun = false;
    let watched = || {
        // Work without rest is watched without rest too: 25 looks a second are enough for a Stop and cost the phone little.
        if begun {
            std::thread::sleep(Duration::from_millis(30));
        }
        begun = true;
        hear() && safe()
    };
    let (result, _) = run_child(dir, reserved, wall_ms, MEMORY, &[MODE, word], watched, Some(duty), failure, |child| {
        use std::os::fd::AsRawFd;
        let pipe = child.stdout.take().filter(|p| set_nonblocking(p.as_raw_fd()));
        let there = pipe.is_some();
        lines.borrow_mut().pipe = pipe;
        let hear = &hear;
        move || (there && hear()).then_some([0; 32])
    });
    // A child that was stopped has said what it finished.
    let clean = hear();
    clean && matches!(result, CpuWorkerResult::Completed { .. })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn set() -> String {
        let mut all = String::new();
        for (_, wasm) in [files(0), files(1)].concat() {
            all += &hex(&sha256(wasm));
        }
        for t in &TARGETS {
            all += &hex(&sha256(t.unit));
        }
        hex(&sha256(all.as_bytes()))
    }
    #[test]
    fn the_set_has_the_name_it_says() {
        assert_eq!(set(), SET_SHA256);
    }
    #[test]
    fn three_libraries_agree_on_every_target_and_a_unit_says_so() {
        let mut asked = 0;
        for family in 0..2 {
            let programs = open(family).unwrap();
            for size in 0..3 {
                let got = unit(&programs, family * 3 + size, [7; 32], &mut |_| {
                    asked += 1;
                    Some(true)
                });
                assert_eq!(got, Ok(Event::Unit((family * 3 + size) as u8)));
            }
        }
        assert_eq!(asked, 18); // the share of time is asked after every program
    }
    #[test]
    fn a_wrong_library_is_a_find_and_the_end_of_time_is_none() {
        // The program of another family can not compute the unit: it answers, and not with a hash.
        let [a, b, _] = open(0).unwrap();
        let [other, _, _] = open(1).unwrap();
        let mixed = [a, b, other];
        match unit(&mixed, 1, [9; 32], &mut |_| Some(true)) {
            Ok(Event::Find { target: 1, seed, answers }) => {
                assert_eq!(seed, "09".repeat(32));
                assert!(is_hash(&answers[0]) && answers[0] == answers[1] && !is_hash(&answers[2]), "{answers:?}");
            }
            x => panic!("{x:?}"),
        }
        assert_eq!(unit(&mixed, 1, [9; 32], &mut |_| Some(false)), Err(true));
        assert_eq!(unit(&mixed, 1, [9; 32], &mut |_| None), Err(false));
    }
    #[test]
    fn only_our_own_lines_are_read() {
        let find = Event::Find { target: 4, seed: "ab".repeat(32), answers: ["11".repeat(32), "11".repeat(32), "trap".into()] };
        for (e, family) in [(Event::Unit(2), 0), (Event::Odd(5), 1), (find.clone(), 1)] {
            let l = e.line();
            assert!(l.len() <= LONGEST_LINE + 1);
            assert_eq!(Event::parse(l.trim_end(), family), Some(e.clone()));
            assert_eq!(Event::parse(l.trim_end(), 1 - family), None);
        }
        let same = format!("f4 {} {h} {h} {h}", "ab".repeat(32), h = "11".repeat(32));
        for bad in ["", "u", "u6", "u+1", "u01", "x1", "u1 ", "f4", "f4 ab cd ef gh", &same, "ü1"] {
            assert_eq!(Event::parse(bad, 0).or(Event::parse(bad, 1)), None, "{bad}");
        }
    }
    #[test]
    fn a_line_in_pieces_is_one_line_and_a_wrong_one_ends_it() {
        struct Pieces(Vec<&'static [u8]>);
        impl Read for Pieces {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                if self.0.is_empty() {
                    return Err(std::io::ErrorKind::WouldBlock.into());
                }
                let p = self.0.remove(0);
                b[..p.len()].copy_from_slice(p);
                Ok(p.len())
            }
        }
        let mut got = vec![];
        let mut l = Lines { pipe: Some(Pieces(vec![b"u", b"1\nu", b"2\nu0"])), part: vec![], family: 0, wrong: false };
        l.take(&mut |e| got.push(e));
        assert_eq!((got.as_slice(), l.wrong), ([Event::Unit(1), Event::Unit(2)].as_slice(), false));
        l.pipe = Some(Pieces(vec![b"\nhello\nu1\n"]));
        l.take(&mut |e| got.push(e));
        assert_eq!((got.len(), l.wrong), (3, true)); // nothing after the wrong line counts
        let mut long = Lines { pipe: Some(Pieces(vec![&[b'a'; 400]])), part: vec![], family: 0, wrong: false };
        long.take(&mut |_| panic!());
        assert!(long.wrong);
    }
    /// AEGIS_WORKER_DIR=/folder cargo test the_real_child_compares -- --ignored --nocapture : the whole way with its limits and the pipe.
    #[test]
    #[ignore]
    fn the_real_child_compares_and_a_stop_ends_it() {
        let dir = std::path::PathBuf::from(std::env::var("AEGIS_WORKER_DIR").unwrap());
        for (family, share) in [(0, 100), (1, 100), (0, 50), (0, 25)] {
            let (mut n, mut f, t) = ([0u32; 6], ProbeDiagnostic::new(), Instant::now());
            let ok = run(&dir, family, 12_000, || true, || share, |e| match e {
                Event::Unit(t) => n[usize::from(t)] += 1,
                x => panic!("{x:?}"),
            }, &mut f);
            println!("family {family} share {share}: {n:?} in {:?}, processor {:?} us", t.elapsed(), f.measured_us);
            assert!(ok, "{f:?}");
        }
        let (from, mut last) = (Instant::now(), Instant::now());
        assert!(!run(&dir, 1, 30_000, || { last = Instant::now(); from.elapsed().as_millis() < 3_000 }, || 100, |_| {}, &mut ProbeDiagnostic::new()));
        println!("stopped {:?} after the word", last.elapsed());
        assert!(last.elapsed().as_millis() < 500);
    }
}

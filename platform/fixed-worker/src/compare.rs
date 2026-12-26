//! COMPARE (node-compare-v1): one unit after another of the phone's own drawing. Three independent libraries of post-quantum
//! cryptography compute the same fresh cases in the program slot; their `fresh_hash` must be the same. The programs and units lie
//! in the package by hash; the child gets a family and a share of time, and says one line for each finished unit.
use crate::*;
#[path = "codes.rs"]
mod codes;
use aegis_node_program_slot::{hex, sha256, Fail, Program, Unit};
use std::cell::RefCell;
use std::io::{Read, Write};

pub const MODE: &str = COMPARE_MODE;
pub struct Target {
    pub name: &'static str,
    /// Cases in one unit.
    pub cases: u32,
    /// All Nodes together need no more than so many (node-compare-v1 section 4).
    pub end: u64,
    unit: &'static [u8],
}
/// The place of a target here is its number on the pipe; the first three are the family 0, the others 1.
pub const TARGETS: [Target; 6] = [
    Target { name: "ml-kem-512", cases: 16, end: 100_000_000, unit: include_bytes!("../slot/compare/kem-0-16.s1pk") },
    Target { name: "ml-kem-768", cases: 16, end: 100_000_000, unit: include_bytes!("../slot/compare/kem-1-16.s1pk") },
    Target { name: "ml-kem-1024", cases: 16, end: 100_000_000, unit: include_bytes!("../slot/compare/kem-2-16.s1pk") },
    Target { name: "ml-dsa-44", cases: 2, end: 10_000_000, unit: include_bytes!("../slot/compare/dsa-0-2.s1pk") },
    Target { name: "ml-dsa-65", cases: 2, end: 10_000_000, unit: include_bytes!("../slot/compare/dsa-1-2.s1pk") },
    Target { name: "ml-dsa-87", cases: 2, end: 10_000_000, unit: include_bytes!("../slot/compare/dsa-2-2.s1pk") },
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
/// Kept free at the end of a child's time.
const LAST_MS: u64 = 500;
/// Programs of one round.
const ROUND: u32 = 3;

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
/// Two libraries came to their end and do not say the same: only that is a difference. A library that ended without an answer says nothing about the others.
fn differ(a: &[String; 3]) -> bool {
    let mut done = a.iter().filter(|s| is_hash(s));
    done.next().is_some_and(|first| done.any(|other| other != first))
}
/// What one unit was. `again` computes it a second time and is asked only when two answers differ; None: it could not be computed.
/// None: no line. Trouble of the phone or of ours, never a difference; the child ends, and one without any unit counts as such.
fn settle(target: u8, seed: &[u8; 32], first: [String; 3], again: impl FnOnce() -> Option<[String; 3]>) -> Option<Event> {
    if agree(&first) {
        return Some(Event::Unit(target));
    }
    if !differ(&first) {
        return None;
    }
    let second = again()?;
    Some(if second == first { Event::Find { target, seed: hex(seed), answers: first } } else { Event::Odd(target) })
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
    fn room(&self, left: u32) -> bool {
        let round = self.longest * left * 100 / u32::from(self.share.max(25));
        Instant::now() + round + self.longest * ROUND + Duration::from_millis(LAST_MS) < self.until
    }
    /// Waits as long as the share asks after `worked`; a change of the share counts at once. None: end now. Some(false): the time is
    /// over. `left`: programs of this round still to come. Behind them there is always room for the second round of a difference, which
    /// does not rest: a find is not lost to the end of a child.
    fn rest(&mut self, worked: Duration, left: u32) -> Option<bool> {
        self.longest = self.longest.max(worked);
        let from = Instant::now();
        loop {
            if !self.listen() {
                return None;
            }
            if !self.room(left) {
                return Some(false);
            }
            if self.share != 0 && from.elapsed() >= worked * u32::from(100 - self.share) / u32::from(self.share) {
                return Some(true);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// What is asked after every program: how long it worked, and how many of its round are still to come.
type Ask<'a> = &'a mut dyn FnMut(Duration, u32) -> Option<bool>;
enum Round {
    /// Its three answers, and whether there is time for one more unit.
    Done([String; 3], bool),
    /// The time of this child is over: the unit is dropped.
    Late,
    Gone,
}
fn round(programs: &[Program; 3], target: usize, seed: [u8; 32], second: bool, pace: Ask) -> Round {
    let bytes = TARGETS[target].unit;
    let mut out: [String; 3] = Default::default();
    let mut more = true;
    for (i, (program, out)) in programs.iter().zip(&mut out).enumerate() {
        let from = Instant::now();
        *out = answer(program.run_unit(&Unit { bytes, sha256: sha256(bytes), seed: Some(seed) }).outcome);
        let left = ROUND - 1 - i as u32;
        match pace(from.elapsed(), if left == 0 { ROUND } else { left }) {
            Some(true) => {}
            // Three answers are there: they are compared before the child ends.
            Some(false) if left == 0 => more = false,
            Some(false) => return Round::Late,
            None => return Round::Gone,
        }
    }
    plant(&seed, second, &mut out);
    Round::Done(out, more)
}
/// Only in a build for the walk: a fault and a miscount that are known before. The word is there for the app's build, which refuses such a worker for people.
#[cfg(feature = "compare-walk")]
#[used]
static MARK: [u8; 27] = *b"AEGIS-COMPARE-WALK-PLANTED1";
#[cfg(feature = "compare-walk")]
fn plant(seed: &[u8; 32], second: bool, a: &mut [String; 3]) {
    if seed[0] == 0 || (seed[0] == 1 && !second) {
        a[2] = "0".repeat(64);
    }
}
#[cfg(not(feature = "compare-walk"))]
fn plant(_: &[u8; 32], _: bool, _: &mut [String; 3]) {}

/// One unit, and a second time from the beginning when the three do not agree; with it, whether there is time for one more.
/// Err: no line, the child ends; true when its time was over.
fn unit(programs: &[Program; 3], target: usize, seed: [u8; 32], pace: Ask) -> Result<(Event, bool, String), bool> {
    let (first, more) = match round(programs, target, seed, false, pace) {
        Round::Done(a, more) => (a, more),
        Round::Late => return Err(true),
        Round::Gone => return Err(false),
    };
    let hash = first[0].clone(); // of use only for a unit on which all three agree
    // This round has no time to lose a find to: it is computed to its end, the parent's wall alone may cut it.
    let event = settle(target as u8, &seed, first, || match round(programs, target, seed, true, &mut |_, _| Some(true)) {
        Round::Done(a, _) => Some(a),
        _ => None,
    });
    match event {
        // After a second round the child ends: its time was counted without one.
        Some(event) => Ok((event.clone(), more && matches!(event, Event::Unit(_)), hash)),
        None => Err(false),
    }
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

/// Targets of one family by their numbers, each once and in order: "012", "35".
fn wanted(word: &str) -> Option<Vec<usize>> {
    let t: Vec<usize> = word.bytes().map(|b| usize::from(b.wrapping_sub(b'0'))).collect();
    let one_family = t.first().is_some_and(|f| t.iter().all(|x| *x < TARGETS.len() && x / 3 == f / 3));
    (one_family && t.windows(2).all(|w| w[0] < w[1])).then_some(t)
}
/// A block that the Hub can check (node-work-xp-v1, NX-START, NX-BLOCK): its start of the day, and the numbers `from..to` that are still to be computed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Prove {
    start: String,
    from: u64,
    to: u64,
}
/// A block holds 1,000 units, a day's blocks of one target have numbers below 1,000.
const LAST_NUMBER: u64 = 1_000_000;
/// The seed that nobody chooses: one ASCII text, hashed.
fn proven_seed(start: &str, target: usize, number: u64) -> [u8; 32] {
    sha256(format!("{start}|{}|{number}", TARGETS[target].name).as_bytes())
}
/// What the parent asks for: targets of one family with seeds of the child's own drawing, or one target with the numbers of a block: "1@<start>@<from>@<to>".
fn asked(word: &str) -> Option<(Vec<usize>, Option<Prove>)> {
    let part: Vec<&str> = word.split('@').collect();
    match part[..] {
        [targets] => Some((wanted(targets)?, None)),
        [target, start, from, to] => {
            let number = |s: &str| s.parse::<u64>().ok().filter(|n| *n <= LAST_NUMBER && n.to_string() == s);
            let (t, from, to) = (wanted(target)?, number(from)?, number(to)?);
            (t.len() == 1 && is_hash(start) && from < to && to - from <= 1000).then_some((t, Some(Prove { start: start.into(), from, to })))
        }
        _ => None,
    }
}
// An empty target vector is reserved for a validated codes request.
fn request(s: &str) -> Option<(Vec<usize>, Option<Prove>)> {
    if codes::cell(s).is_some() { Some((vec![], None)) } else { asked(s) }
}
/// The child: limits first, then units until its time is nearly over.
pub fn child(parent: u32, guard: u32, memory: u64, wall_ms: u64, targets: &str) -> i32 {
    let cell = codes::cell(targets);
    let Some((targets, prove)) = request(targets) else { return 20 };
    let rc = child_limits(parent, guard, memory, wall_ms);
    if rc != 0 {
        return rc;
    }
    if !set_nonblocking(libc::STDIN_FILENO) {
        return 22;
    }
    let mut pace = Pace { parent, until: Instant::now() + Duration::from_millis(wall_ms), share: 0, longest: Duration::ZERO };
    if let Some(bytes) = cell { return codes::work(pace, bytes).unwrap_or(24); }
    let (Some(programs), Some(start)) = (open(targets[0] / 3), drawn()) else { return 24 };
    // Where the round of the sizes begins is drawn too: a child that is ended early does not always leave out the last.
    let mut next = usize::from(start[0]);
    match pace.rest(Duration::ZERO, ROUND) {
        Some(true) => {}
        Some(false) => return 0,
        None => return 24,
    }
    let mut number = prove.as_ref().map_or(0, |p| p.from);
    loop {
        let target = targets[next % targets.len()];
        next += 1;
        let seed = match &prove {
            Some(p) => proven_seed(&p.start, target, number),
            None => match drawn() {
                Some(seed) => seed,
                None => return 24,
            },
        };
        match unit(&programs, target, seed, &mut |worked, left| pace.rest(worked, left)) {
            Ok((event, more, hash)) => {
                // A unit of a block is told with its number and its answer; an odd one and a find as ever, and the parent decides what of the block.
                let event = match (&prove, event) {
                    (Some(_), Event::Unit(t)) => Event::Proven { target: t, number, hash },
                    (_, event) => event,
                };
                let more = more && prove.as_ref().is_none_or(|p| number + 1 < p.to);
                number += 1;
                if std::io::stdout().write_all(event.line().as_bytes()).is_err() {
                    return 24;
                }
                if !more {
                    return 0;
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
    Code(Vec<u32>),
    Unit(u8),
    /// A unit of a block, with its number and the answer of the three.
    Proven { target: u8, number: u64, hash: String },
    /// The phone computed the same unit twice with two answers.
    Odd(u8),
    Find { target: u8, seed: String, answers: [String; 3] },
}
impl Event {
    pub fn line(&self) -> String {
        match self {
            Event::Code(words) => format!("c{}\n", serde_json::to_string(words).unwrap()),
            Event::Unit(t) => format!("u{t}\n"),
            Event::Proven { target, number, hash } => format!("p{target} {number} {hash}\n"),
            Event::Odd(t) => format!("o{t}\n"),
            Event::Find { target, seed, answers } => format!("f{target} {seed} {}\n", answers.join(" ")),
        }
    }
    /// Exactly one of our lines, without its end, about a target that was asked for.
    pub fn parse(line: &str, asked: &[usize]) -> Option<Event> {
        let target = |s: &str| s.parse::<u8>().ok().filter(|t| s.len() == 1 && asked.contains(&usize::from(*t)));
        match line.as_bytes().first()? {
            b'c' if asked.is_empty() => {
                let v: Vec<u32> = serde_json::from_str(&line[1..]).ok()?;
                (1..=64).contains(&v.len()).then_some(Event::Code(v))
            }
            b'u' => Some(Event::Unit(target(&line[1..])?)),
            b'o' => Some(Event::Odd(target(&line[1..])?)),
            b'p' => {
                let v: Vec<&str> = line[1..].split(' ').collect();
                let [t, number, hash] = v[..] else { return None };
                let n = number.parse::<u64>().ok().filter(|n| *n < LAST_NUMBER && n.to_string() == number)?;
                is_hash(hash).then_some(())?;
                Some(Event::Proven { target: target(t)?, number: n, hash: hash.into() })
            }
            b'f' => {
                let v: Vec<&str> = line[1..].split(' ').collect();
                let [t, seed, a, b, c] = v[..] else { return None };
                let answers = [a, b, c].map(String::from);
                (is_hash(seed) && answers.iter().all(|a| is_answer(a)) && differ(&answers)).then_some(())?;
                Some(Event::Find { target: target(t)?, seed: seed.into(), answers })
            }
            _ => None,
        }
    }
}
/// Up to 64 unsigned decimal masks with delimiters.
const CODE_LINE: usize = 3 + 64 * 11;
const LONGEST_LINE: usize = 2 + 4 * 65 + 1;
struct Lines<'a, R> {
    pipe: Option<R>,
    part: Vec<u8>,
    asked: &'a [usize],
    wrong: bool,
}
impl<R: Read> Lines<'_, R> {
    /// Everything that is there now. A line of another form, or one that could not be kept, ends the listening, and with it the child.
    fn take(&mut self, each: &mut dyn FnMut(Event) -> bool) {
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
                    self.wrong |= self.part.len() > if self.asked.is_empty() { CODE_LINE } else { LONGEST_LINE };
                } else {
                    match std::str::from_utf8(&self.part).ok().and_then(|l| Event::parse(l, self.asked)) {
                        Some(event) => self.wrong = !each(event),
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
/// How a child ended. The processor time it was measured with stands in the diagnostic, also when it was stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum Ended {
    /// By itself and in order.
    InOrder = 0,
    /// Stopped by the phone's limits or by us, or it failed; it is gone.
    Stopped = 1,
    /// Nobody can say that it is gone.
    Unknown = 2,
}
/// The parent: the watcher of every other child, and the lines as they come. `each` says whether it kept the line; if not, the child ends.
pub fn run(dir: &Path, targets: &str, wall_ms: u64, mut safe: impl FnMut() -> bool, duty: impl FnMut() -> u8, mut each: impl FnMut(Event) -> bool, failure: &mut ProbeDiagnostic) -> Ended {
    let Some((asked, _)) = self::request(targets) else { return Ended::Stopped };
    failure.phase = 4;
    let lines = RefCell::new(Lines { pipe: None, part: Vec::new(), asked: &asked, wrong: false });
    let each = RefCell::new(&mut each as &mut dyn FnMut(Event) -> bool);
    let hear = || {
        let mut l = lines.borrow_mut();
        l.take(&mut **each.borrow_mut());
        !l.wrong
    };
    // One processor for all of its time, and the second of the guard.
    let reserved = (wall_ms + 2_000) * 1_000;
    let mut begun = false;
    let watched = || {
        // Work without rest is watched without rest too: 25 looks a second are enough for a Stop and cost the phone little.
        if begun {
            std::thread::sleep(Duration::from_millis(30));
        }
        begun = true;
        hear() && safe()
    };
    let (result, _) = run_child(dir, reserved, wall_ms, MEMORY, &[MODE, targets], watched, Some(duty), failure, |child| {
        use std::os::fd::AsRawFd;
        let pipe = child.stdout.take().filter(|p| set_nonblocking(p.as_raw_fd()));
        let there = pipe.is_some();
        lines.borrow_mut().pipe = pipe;
        let hear = &hear;
        move || (there && hear()).then_some([0; 32])
    });
    // A child that was stopped has said what it finished.
    let clean = hear();
    match result {
        CpuWorkerResult::Completed { .. } if clean => Ended::InOrder,
        CpuWorkerResult::Uncertain => Ended::Unknown,
        _ => Ended::Stopped,
    }
}

/// What the app has to know of this set, once: its name, and for each target name, cases in a unit and the end.
#[cfg(any(target_os = "android", test))]
fn facts() -> String {
    let targets: Vec<_> = TARGETS.iter().map(|t| serde_json::json!({"name": t.name, "cases": t.cases, "end": t.end})).collect();
    serde_json::json!({"set": SET_SHA256, "targets": targets, "codes": hex(&sha256(codes::WASM))}).to_string()
}
/// One child for the app. `request`: {"native_dir","targets","wall_ms"}, or {"facts":true}, answered with 27. The app answers 17 (may it go on), 19 (share of time), keeps each
/// line it is given with 25, and hears with 26 the processor time in microseconds, also of a child that was stopped. The answer: `Ended`, or -1.
///
/// # Safety
/// `context` and `request` must be valid for the duration of the call; `call` must be a synchronous non-unwinding callback.
#[cfg(any(target_os = "android", test))]
#[no_mangle]
pub unsafe extern "C" fn aegis_node_android_compare_v1(context: *mut std::ffi::c_void, call: Option<aegis_node_connect_adapter::android_turn_wire::Call>, request: *const u8, n: usize) -> i32 {
    let (Some(call), false, 1..=4096) = (call, context.is_null() || request.is_null(), n) else { return -1 };
    let host = aegis_node_connect_adapter::android_turn_wire::Host { context, call };
    let bytes = unsafe { std::slice::from_raw_parts(request, n) };
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
        if v["facts"] == true {
            return host.op(27, facts().as_bytes(), 0).ok().map(|_| 0);
        }
        let (dir, targets, wall) = (v["native_dir"].as_str()?, v["targets"].as_str().filter(|t| self::request(t).is_some())?, v["wall_ms"].as_u64().filter(|w| (1..=60_000).contains(w))?);
        let mut how = ProbeDiagnostic::new();
        let ended = run(
            Path::new(dir),
            targets,
            wall,
            || host.stop_clear(),
            || host.op(19, &[], 1).ok().and_then(|b| b.first().copied()).unwrap_or(0),
            |event| host.op(25, event.line().trim_end().as_bytes(), 0).is_ok(),
            &mut how,
        );
        let _ = host.op(26, &how.measured_us.unwrap_or(0).to_le_bytes(), 0);
        Some(ended as i32)
    }))
    .ok()
    .flatten()
    .unwrap_or(-1)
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
        let mut asked = vec![];
        for family in 0..2 {
            let programs = open(family).unwrap();
            for size in 0..3 {
                let got = unit(&programs, family * 3 + size, [7; 32], &mut |_, left| {
                    asked.push(left);
                    Some(true)
                });
                assert_eq!(got.map(|(event, more, _)| (event, more)), Ok((Event::Unit((family * 3 + size) as u8), true)));
            }
        }
        assert_eq!(asked, [2, 1, 3].repeat(6)); // the share of time is asked after every program
    }
    #[test]
    fn only_two_finished_answers_that_differ_are_a_difference() {
        let (h, o) = ("11".repeat(32), "22".repeat(32));
        let three = |a: &str, b: &str, c: &str| [a, b, c].map(String::from);
        let seed = [9; 32];
        let never = || -> Option<[String; 3]> { panic!("a second round where nothing differs") };
        assert_eq!(settle(4, &seed, three(&h, &h, &h), never), Some(Event::Unit(4)));
        // Three times the same failure, three failures, two that fail, one that fails beside two that agree: trouble, no line.
        for a in [three("failed", "failed", "failed"), three("trap", "trap", "trap"), three("fuel", "fuel", "fuel"), three("trap", "fuel", "failed"), three(&h, "failed", "failed"), three("trap", &h, "trap"), three(&h, &h, "trap"), three("failed", &h, &h)] {
            assert_eq!(settle(4, &seed, a.clone(), never), None, "{a:?}");
        }
        // Two answer unlike, the third agrees with one or fails: a find when it comes twice, a miscount when it does not, nothing when the second round could not run.
        for a in [three(&h, &h, &o), three(&h, &o, "trap"), three("failed", &h, &o)] {
            assert_eq!(settle(4, &seed, a.clone(), || Some(a.clone())), Some(Event::Find { target: 4, seed: "09".repeat(32), answers: a.clone() }));
            assert_eq!(settle(4, &seed, a.clone(), || Some(three(&h, &h, &h))), Some(Event::Odd(4)));
            assert_eq!(settle(4, &seed, a, || None), None);
        }
    }
    #[test]
    fn a_library_that_can_not_answer_is_trouble_and_the_end_of_time_is_none() {
        // The program of another family can not compute the unit: it answers, and not with a hash.
        let [a, b, _] = open(0).unwrap();
        let [other, _, _] = open(1).unwrap();
        let mixed = [a, b, other];
        // The time is over after the third program: the three answers are compared all the same.
        assert_eq!(unit(&mixed, 1, [9; 32], &mut |_, left| Some(left != 3)), Err(false));
        // None of the three can compute it.
        assert_eq!(unit(&open(1).unwrap(), 1, [9; 32], &mut |_, _| Some(true)), Err(false));
        // The same three, whole: a unit, and no time for one more.
        assert_eq!(unit(&open(0).unwrap(), 1, [9; 32], &mut |_, left| Some(left != 3)).map(|(event, more, _)| (event, more)), Ok((Event::Unit(1), false)));
        assert_eq!(unit(&mixed, 1, [9; 32], &mut |_, _| Some(false)), Err(true));
        assert_eq!(unit(&mixed, 1, [9; 32], &mut |_, _| None), Err(false));
    }
    #[test]
    fn a_block_is_asked_with_its_start_and_numbers_and_its_seeds_are_the_hubs() {
        let start = "0f".repeat(32);
        assert_eq!(asked(&format!("4@{start}@2000@3000")), Some((vec![4], Some(Prove { start: start.clone(), from: 2000, to: 3000 }))));
        assert_eq!(asked("012"), Some((vec![0, 1, 2], None)));
        for bad in [format!("01@{start}@0@1"), format!("1@{start}@1@1"), format!("1@{start}@0@1001"), format!("1@{start}@00@1"), format!("1@{start}@0"), format!("1@{}@0@1", &start[2..]), format!("1@{start}@-1@1"), format!("1@{start}@999999@1000001")] {
            assert_eq!(asked(&bad), None, "{bad}");
        }
        // seedOf of shared/node-xp.mjs on the Hub: the same bytes.
        assert_eq!(hex(&proven_seed(&start, 1, 5)), "6f9d2058b6b01db501ef30ee3cdda14bea9e9fddf90245e46960ca09481f85d1");
        let line = Event::Proven { target: 1, number: 2999, hash: "ab".repeat(32) };
        assert_eq!(Event::parse(line.line().trim_end(), &[1]), Some(line.clone()));
        assert_eq!(Event::parse(line.line().trim_end(), &[0]), None);
        for bad in ["p1 5", "p1 05 ", "p1 -1 x"] {
            assert_eq!(Event::parse(bad, &[1]), None, "{bad}");
        }
    }
    #[test]
    fn a_block_of_this_phone_has_the_proof_that_the_hubs_own_computer_finds() {
        // hashOf of scripts/node-xp-check.mjs on the Hub: start 0f.., block 2, three units, the same with each of its three programs.
        for (target, want) in [(1, "d2fdbabe7999544fd1a09f8d01ff907132709e6e8b67a1ba59f9d03dccb6eadd"), (3, "2247622dd83c4ebb06df10e6933d09fc7b9e1f317bd7e18ddc407e7e7f7e5393")] {
            let programs = open(target / 3).unwrap();
            let mut all = vec![];
            for number in 6..9 {
                let (event, _, hash) = unit(&programs, target, proven_seed(&"0f".repeat(32), target, number), &mut |_, _| Some(true)).unwrap();
                assert_eq!(event, Event::Unit(target as u8));
                all.extend((0..32).map(|i| u8::from_str_radix(&hash[2 * i..2 * i + 2], 16).unwrap()));
            }
            assert_eq!(hex(&sha256(&all)), want);
        }
    }
    #[test]
    fn targets_are_asked_for_by_their_numbers() {
        for (word, t) in [("012", vec![0, 1, 2]), ("35", vec![3, 5]), ("4", vec![4])] {
            assert_eq!(wanted(word), Some(t));
        }
        for bad in ["", "6", "23", "21", "11", "0 1", "x", "012345"] {
            assert_eq!(wanted(bad), None, "{bad}");
        }
    }
    #[test]
    fn the_app_hears_the_facts_and_a_wrong_question_starts_nothing() {
        unsafe extern "C" fn keep(c: *mut std::ffi::c_void, op: u32, b: *const u8, n: usize, _: *mut u8, _: usize) -> i32 {
            unsafe { (*c.cast::<Vec<(u32, Vec<u8>)>>()).push((op, std::slice::from_raw_parts(b, n).to_vec())) };
            0
        }
        let mut heard: Vec<(u32, Vec<u8>)> = vec![];
        let mut ask = |q: &str| unsafe { aegis_node_android_compare_v1((&raw mut heard).cast(), Some(keep), q.as_ptr(), q.len()) };
        for bad in ["{", "{}", r#"{"native_dir":"/x","targets":"23","wall_ms":1000}"#, r#"{"native_dir":"/x","targets":"0","wall_ms":60001}"#] {
            assert_eq!(ask(bad), -1, "{bad}");
        }
        assert_eq!(ask(r#"{"facts":true}"#), 0);
        assert_eq!(ask(r#"{"native_dir":"/none","targets":"0","wall_ms":1000}"#), Ended::Stopped as i32);
        let v: serde_json::Value = serde_json::from_slice(&heard[0].1).unwrap();
        assert_eq!((heard[0].0, v["set"].as_str(), v["targets"][3]["name"].as_str(), v["targets"][3]["end"].as_u64()), (27, Some(SET_SHA256), Some("ml-dsa-44"), Some(10_000_000)));
        assert_eq!(heard.last(), Some(&(26, vec![0; 8]))); // no child, no processor time
    }
    #[test]
    fn only_our_own_lines_are_read() {
        let find = Event::Find { target: 4, seed: "ab".repeat(32), answers: ["11".repeat(32), "22".repeat(32), "trap".into()] };
        for (e, asked) in [(Event::Unit(2), &[0, 2][..]), (Event::Odd(5), &[3, 4, 5]), (find.clone(), &[4])] {
            let l = e.line();
            assert!(l.len() <= LONGEST_LINE + 1);
            assert_eq!(Event::parse(l.trim_end(), asked), Some(e.clone()));
            assert_eq!(Event::parse(l.trim_end(), &[1, 3]), None);
        }
        let same = format!("f4 {} {h} {h} {h}", "ab".repeat(32), h = "11".repeat(32));
        let (failed, one) = (format!("f4 {} failed failed failed", "ab".repeat(32)), format!("f4 {} {h} {h} trap", "ab".repeat(32), h = "11".repeat(32)));
        for bad in ["", "u", "u6", "u+1", "u01", "x1", "u1 ", "f4", "f4 ab cd ef gh", &same, &failed, &one, "ü1"] {
            assert_eq!(Event::parse(bad, &[0, 1, 2, 3, 4, 5]), None, "{bad}");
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
        let mut l = Lines { pipe: Some(Pieces(vec![b"u", b"1\nu", b"2\nu0"])), part: vec![], asked: &[0, 1, 2], wrong: false };
        l.take(&mut |e| { got.push(e); true });
        assert_eq!((got.as_slice(), l.wrong), ([Event::Unit(1), Event::Unit(2)].as_slice(), false));
        l.pipe = Some(Pieces(vec![b"\nhello\nu1\n"]));
        l.take(&mut |e| { got.push(e); true });
        assert_eq!((got.len(), l.wrong), (3, true)); // nothing after the wrong line counts
        let mut unkept = Lines { pipe: Some(Pieces(vec![b"u1\nu2\n"])), part: vec![], asked: &[0, 1, 2], wrong: false };
        let mut given = 0;
        unkept.take(&mut |_| { given += 1; false });
        assert_eq!((given, unkept.wrong), (1, true)); // a line that could not be kept is the last one
        let mut long = Lines { pipe: Some(Pieces(vec![&[b'a'; 400]])), part: vec![], asked: &[0, 1, 2], wrong: false };
        long.take(&mut |_| panic!());
        assert!(long.wrong);
    }
    #[test]
    fn a_difference_always_has_the_time_for_its_second_round() {
        // Two seconds a program at a quarter: 24 s of work with its rests, 6 s for a second round, half a second at the end.
        let me = std::os::unix::process::parent_id();
        for (seconds, more) in [(31, true), (30, false)] {
            let p = Pace { parent: me, until: Instant::now() + Duration::from_secs(seconds), share: 25, longest: Duration::from_secs(2) };
            assert_eq!(p.room(ROUND), more, "{seconds}");
        }
    }
    /// AEGIS_WORKER_DIR=/folder cargo test the_real_child_compares -- --ignored --nocapture : the whole way with its limits and the pipe.
    #[test]
    #[ignore]
    fn the_real_child_compares_and_a_stop_ends_it() {
        let dir = std::path::PathBuf::from(std::env::var("AEGIS_WORKER_DIR").unwrap());
        for (targets, share) in [("012", 100), ("345", 100), ("02", 50), ("1", 25)] {
            let (mut n, mut f, t) = ([0u32; 6], ProbeDiagnostic::new(), Instant::now());
            let ended = run(&dir, targets, 12_000, || true, || share, |e| match e {
                Event::Unit(t) => { n[usize::from(t)] += 1; true }
                x => panic!("{x:?}"),
            }, &mut f);
            println!("targets {targets} share {share}: {n:?} in {:?}, processor {:?} us", t.elapsed(), f.measured_us);
            assert_eq!(ended, Ended::InOrder, "{f:?}");
        }
        let (from, mut last) = (Instant::now(), Instant::now());
        let mut f = ProbeDiagnostic::new();
        assert_eq!(run(&dir, "345", 30_000, || { if from.elapsed().as_millis() < 3_000 { last = Instant::now(); true } else { false } }, || 100, |_| true, &mut f), Ended::Stopped);
        println!("stopped {:?} after the word, processor {:?} us", last.elapsed(), f.measured_us);
        assert!(f.measured_us.unwrap() > 1_000_000); // its time is known although it was stopped
        assert!(last.elapsed().as_millis() < 500);
    }
}

//! The bundled constant-weight search uses the same monitored child as the other slot jobs.
use super::*;

pub(super) const WASM: &[u8] = include_bytes!("../slot/codes/codes.wasm");
const MANIFEST: &[u8] = include_bytes!("../slot/codes/codes.program.json");

pub(super) fn cell(s: &str) -> Option<[u8; 4]> {
    let v = s.strip_prefix("cw:")?.split(':').map(str::parse::<u8>).collect::<Result<Vec<_>, _>>().ok()?;
    let [n, d, w, k] = v.try_into().ok()?;
    (n <= 32 && w > 0 && w <= n / 2 && d >= 2 && d % 2 == 0 && d <= 2 * w && (2..=64).contains(&k)).then_some([n,d,w,k])
}

fn checked([n,d,w,_]: [u8;4], words: &[u32]) -> bool {
    (1..=64).contains(&words.len()) && words.iter().enumerate().all(|(i, &v)| {
        u64::from(v) < (1u64 << n) && v.count_ones() == u32::from(w) &&
        words[..i].iter().all(|&u| u < v && (u ^ v).count_ones() >= u32::from(d))
    })
}

fn search(p: &Program, bytes: [u8;4], seed: [u8;32]) -> Option<Event> {
    let result = p.run_unit(&Unit { bytes: &bytes, sha256: sha256(&bytes), seed: Some(seed) }).outcome.ok()?;
    let words: Vec<u32> = serde_json::from_str(&result).ok()?;
    checked(bytes, &words).then_some(Event::Code(words))
}

pub(super) fn work(mut pace: Pace, bytes: [u8;4]) -> Option<i32> {
    let p = Program::load(MANIFEST, WASM).ok()?;
    let mut worked = Duration::ZERO;
    while pace.rest(worked, 1)? {
        let start = Instant::now();
        let event = search(&p, bytes, drawn()?)?;
        std::io::stdout().write_all(event.line().as_bytes()).ok()?;
        worked = start.elapsed();
    }
    Some(0)
}

#[test]
fn slot_search_and_wire() {
    let p = Program::load(MANIFEST, WASM).unwrap();
    for s in ["cw:27:8:5:32","cw:29:12:8:23","cw:32:16:13:26"] {
        let event = search(&p, cell(s).unwrap(), [0;32]).unwrap();
        assert_eq!(Event::parse(event.line().trim(), &[]), Some(event.clone()));
        assert!(Event::parse(event.line().trim(), &[0]).is_none());
    }
    for bad in ["cw:33:8:5:32","cw:32:7:5:32","cw:32:8:255:32","cw:32:8:5:65","cw:1"] {
        assert!(cell(bad).is_none());
    }
    assert!(!checked([4,4,2,2], &[3,5]));
    assert!(!checked([4,4,2,2], &[3,3]));
    assert!(checked([4,4,2,2], &[3,12]));
}

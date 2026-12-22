#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use aegis_node_linux_slot::{run_pack, Limits, PackRun, UnitInput};
use aegis_node_program_slot::{bundle::*, *};
use std::{cell::Cell, fs::File, time::{Duration, Instant}};
const WASM: &[u8] = include_bytes!("../../../program_slot/tests/data/s1-rustcrypto-ml-kem.wasm");
const UNIT1: &[u8] = include_bytes!("../../../program_slot/tests/data/s1-u1-mlkem768-nist.s1pk");
const EXPECT: &str = include_str!("../../../program_slot/tests/data/s1-u1-mlkem768-nist.zero-seed.json");

fn manifest(wasm: &[u8], seeded: bool, fuel: u64, wall: u64) -> String {
    serde_json::json!({"schema":SCHEMA,"name":"t","version":"1","program_sha256":hex(&sha256(wasm)),"source_url":"https://example.invalid/s",
        "source_commit":"c","licence":"Apache-2.0","abi":ABI,"seeded":seeded,"memory_bytes":MAX_MEMORY,"output_bytes":512,
        "engine":ENGINE,"engine_version":ENGINE_VERSION,"fuel_per_unit_max":fuel,"cpu_us_per_unit_max":1_000_000,"wall_ms_per_unit_max":wall,"native":{}}).to_string()
}
fn tiny(body: &str) -> Vec<u8> {
    wat::parse_str(format!(r#"(module (memory (export "memory") 2) (global (export "SLOT_REC_PTR") i32 (i32.const 0)) (global (export "SLOT_REC_LEN") i32 (i32.const 4))
        (data (i32.const 64) "ok") (func (export "slot_alloc") (param i32) (result i32) (i32.const 1024))
        (func (export "slot_run") (param $u i32) (param $ul i32) (param $p i32) (param $pl i32) (param $r i32) (result i64) {body}))"#)).unwrap()
}
const OK: &str = "(i64.const 274877906946)";
const SPIN: &str = "(loop $l (br $l)) (unreachable)";
fn child() -> File {
    File::open(env!("CARGO_BIN_EXE_aegis-node-slot-child")).unwrap()
}
fn unit(n: usize) -> Option<UnitInput> {
    let bytes = vec![n as u8 + 1];
    Some(UnitInput { sha256: sha256(&bytes), bytes, seed: None })
}
fn go(wasm: &[u8], fuel: u64, wall: u64, count: usize, cpu: u64, stop: impl FnMut() -> Option<End>) -> PackRun {
    let l = Limits { cpu_us_reserved: cpu, until: Instant::now() + Duration::from_secs(60) };
    run_pack(&child(), manifest(wasm, false, fuel, wall).as_bytes(), wasm, count, &l, unit, stop, |_| false).unwrap()
}
fn done(s: &Status) -> bool {
    matches!(s, Status::Done { output, .. } if output == "ok")
}

#[test]
fn the_real_program_runs_a_pack_inside_the_filter() {
    let m = manifest(WASM, true, 400_000_000, 2000);
    let l = Limits { cpu_us_reserved: 30_000_000, until: Instant::now() + Duration::from_secs(60) };
    let u = |n: usize| Some(UnitInput { bytes: UNIT1.to_vec(), sha256: sha256(UNIT1), seed: Some([n as u8 / 2; 32]) });
    // At idle priority a busy machine may not give a unit its CPU within 2 s.
    // That ends a pack by design (OWNER_ACTIVE), so a busy test machine tries again.
    let mut r = run_pack(&child(), m.as_bytes(), WASM, 6, &l, u, || None, |_| false).unwrap();
    for _ in 0..12 {
        if r.end != End::OwnerActive { break; }
        println!("SLOT busy machine: {} CPU us before the 2 s were over", r.cpu_us);
        let l = Limits { cpu_us_reserved: 30_000_000, until: Instant::now() + Duration::from_secs(60) };
        r = run_pack(&child(), m.as_bytes(), WASM, 6, &l, u, || None, |_| false).unwrap();
    }
    println!("SLOT real pack: end {:?}, cpu_us {}, 6 units", r.end, r.cpu_us);
    assert_eq!(r.end, End::Complete, "{:?}", r.units);
    let out: Vec<&str> = r.units.iter().map(|s| if let Status::Done { output, .. } = s { output.as_str() } else { panic!("{s:?}") }).collect();
    assert_eq!(out[0], EXPECT.trim_end());
    assert!(out[0] == out[1] && out[2] == out[3] && out[0] != out[2], "same seed same result, other seed other result");
    assert!(r.cpu_us > 0 && r.cpu_us < 30_000_000);
}
#[test]
fn traps_resume_and_memory_grows_inside_the_filter() {
    let once = "(if (i32.eqz (local.get $r)) (then (i32.store (i32.const 0) (i32.const 4)) (i32.store (i32.const 4) (i32.const 4)) (unreachable))) (i64.const 274877906946)";
    let r = go(&tiny(once), 1_000_000, 2000, 2, 5_000_000, || None);
    assert_eq!(r.end, End::Complete);
    assert!(r.units.iter().all(|s| done(s) && matches!(s, Status::Done { resumes: 1, .. })), "{:?}", r.units);
    // to 64 MiB in 62 MiB steps of one page, then writes the last byte
    let grow = "(loop $l (br_if $l (i32.ne (memory.grow (i32.const 1)) (i32.const -1)))) (if (i32.ne (memory.size) (i32.const 1024)) (then (return (i64.const 0)))) (i32.store8 (i32.const 67108863) (i32.const 1)) (i64.const 274877906946)";
    let r = go(&tiny(grow), 1_000_000_000, 2000, 3, 9_000_000, || None);
    assert!(r.end == End::Complete && r.units.iter().all(done), "{r:?}");
}
#[test]
fn the_owner_ends_a_running_unit_and_keeps_the_finished_ones() {
    // the third unit spins: its first byte is 3
    let w = tiny("(if (i32.eq (i32.load8_u (local.get $u)) (i32.const 3)) (then (loop $l (br $l)))) (i64.const 274877906946)");
    let (asked, start, at) = (Cell::new(0), Instant::now(), Cell::new(None));
    let r = go(&w, 1 << 40, 2000, 5, 9_000_000, || {
        asked.set(asked.get() + 1);
        (start.elapsed() > Duration::from_millis(600)).then(|| { at.set(at.get().or(Some(Instant::now()))); End::OwnerActive })
    });
    let late = at.get().unwrap().elapsed();
    println!("SLOT stop to reaped: {late:?}, asked {} times", asked.get());
    assert_eq!(r.end, End::OwnerActive);
    assert!(done(&r.units[0]) && done(&r.units[1]), "{:?}", r.units);
    assert_eq!(r.units[2..], [Status::Interrupted, Status::NotStarted, Status::NotStarted]);
    assert!(late < Duration::from_secs(1) && asked.get() > 20);
    assert!(consistent(r.end, &r.units));
}
/// A busy test machine takes the processor from a unit (OWNER_ACTIVE): try again.
fn calm(run: impl Fn() -> PackRun) -> PackRun {
    (0..12).map(|_| run()).find(|r| r.end != End::OwnerActive).expect("this machine stayed busy 12 times")
}
#[test]
fn time_and_cpu_limits_end_the_pack_below_the_reservation() {
    let w = tiny(SPIN);
    let r = calm(|| go(&w, 1 << 40, 300, 3, 9_000_000, || None));
    assert_eq!((r.end, &r.units[0]), (End::TimeUp, &Status::Interrupted), "wall time of one unit");
    let r = calm(|| go(&w, 1 << 40, 2000, 3, 1_100_000, || None));
    println!("SLOT cpu limit: used {} of 1100000", r.cpu_us);
    assert_eq!((r.end, &r.units[0]), (End::TimeUp, &Status::Interrupted));
    assert!(r.cpu_us <= 1_100_000, "a bundle above the reservation is refused: {}", r.cpu_us);
    // about 0.3 s per unit: the pack stops before a unit that might not fit
    let r = calm(|| go(&tiny(SPIN), 300_000_000, 2000, 50, 2_000_000, || None));
    assert!(matches!(r.end, End::UnitFailures | End::TimeUp) && r.cpu_us <= 2_000_000, "{r:?}");
}
#[test]
fn failures_are_named_and_three_in_a_row_end_the_pack() {
    let r = go(&tiny(SPIN), 100_000, 2000, 5, 5_000_000, || None);
    assert_eq!(r.end, End::UnitFailures);
    assert!(matches!(r.units[2], Status::Failed { reason: Fail::Fuel, .. }) && r.units[3] == Status::NotStarted);
    assert!(consistent(r.end, &r.units));
    let l = Limits { cpu_us_reserved: 5_000_000, until: Instant::now() + Duration::from_secs(30) };
    let w = tiny(OK);
    let bad = |n: usize| unit(n).map(|u| if n == 1 { UnitInput { sha256: [9; 32], ..u } } else { u });
    let r = run_pack(&child(), manifest(&w, false, 100_000, 2000).as_bytes(), &w, 3, &l, bad, || None, |_| false).unwrap();
    assert!(r.end == End::Complete && done(&r.units[0]) && done(&r.units[2]));
    assert!(matches!(r.units[1], Status::Failed { reason: Fail::Input, .. }), "a unit that is not the named one");
    let r = run_pack(&child(), manifest(&w, false, 100_000, 2000).as_bytes(), &w, 3, &l, |n| if n == 1 { None } else { unit(n) }, || None, |_| false).unwrap();
    assert_eq!((r.end, &r.units[1]), (End::NodeError, &Status::NotStarted), "a unit the parent can not give");
}
#[test]
fn a_wrong_program_or_a_wrong_start_runs_nothing() {
    let (w, other) = (tiny(OK), tiny(SPIN));
    let l = Limits { cpu_us_reserved: 5_000_000, until: Instant::now() + Duration::from_secs(30) };
    let m = manifest(&w, false, 100_000, 2000);
    let r = run_pack(&child(), m.as_bytes(), &other, 2, &l, unit, || None, |_| false).unwrap();
    assert_eq!((r.end, r.units), (End::NodeError, vec![Status::NotStarted; 2]));
    assert!(run_pack(&child(), b"{}", &w, 2, &l, unit, || None, |_| false).is_err());
    assert!(run_pack(&child(), m.as_bytes(), &w, 2, &l, unit, || Some(End::OwnerActive), |_| false).is_err(), "the owner is here: nothing starts");
    assert!(run_pack(&child(), m.as_bytes(), &w, 0, &l, unit, || None, |_| false).is_err());
    // started by hand, without the parent's pipes or with a wrong parent: refused before any work
    for args in [vec!["1", "5", "65536"], vec!["99999999", "5", "65536"], vec![], vec!["2", "5", "999999999999"]] {
        let s = std::process::Command::new(env!("CARGO_BIN_EXE_aegis-node-slot-child")).args(&args).stdin(std::process::Stdio::null()).output().unwrap();
        assert!(matches!(s.status.code(), Some(21 | 22)) && s.stdout.is_empty(), "{args:?} {:?}", s.status);
    }
}
#[test]
fn a_run_becomes_a_body_the_pack_accepts() {
    let w = tiny(OK);
    let m = manifest(&w, false, 100_000, 2000);
    let units: Vec<_> = (0..3).map(|n| serde_json::json!({"unit_sha256": hex(&unit(n).unwrap().sha256), "seed": null})).collect();
    let raw = serde_json::json!({"schema":PACK_SCHEMA,"issue_id":"i","lease_id":"l","program_sha256":hex(&sha256(&w)),"program_manifest_sha256":hex(&sha256(m.as_bytes())),"cpu_us_reserved":5_000_000,"expires_at_ms":1,"units":units}).to_string();
    let pack = Pack::parse(raw.as_bytes(), 512, false).unwrap();
    let l = Limits { cpu_us_reserved: pack.cpu_us_reserved, until: Instant::now() + Duration::from_secs(30) };
    let r = run_pack(&child(), m.as_bytes(), &w, 3, &l, unit, || None, |_| false).unwrap();
    let text = body(&pack, raw.as_bytes(), &"a".repeat(64), r.end, r.cpu_us, &r.units).unwrap();
    assert!(text.contains(r#""end":"COMPLETE""#) && text.matches(r#""status":"done","output":"ok""#).count() == 3, "{text}");
}

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! The owner starts to use the whole computer while a unit runs.
use aegis_node_linux_slot::{owner::OwnerWatch, run_pack, Limits, PackRun, UnitInput};
use aegis_node_program_slot::{bundle::*, *};
use std::{fs::File, io::Write, sync::{atomic::{AtomicBool, Ordering}, Arc}, time::{Duration, Instant}};
fn spin(seconds: u64, active: impl FnMut(u64) -> bool, stop: impl FnMut() -> Option<End>) -> (PackRun, Instant) {
    let w = wat::parse_str(r#"(module (memory (export "memory") 2) (global (export "SLOT_REC_PTR") i32 (i32.const 0)) (global (export "SLOT_REC_LEN") i32 (i32.const 0))
        (func (export "slot_alloc") (param i32) (result i32) (i32.const 1024)) (func (export "slot_run") (param i32 i32 i32 i32 i32) (result i64) (loop $l (br $l)) (unreachable)))"#).unwrap();
    let m = serde_json::json!({"schema":SCHEMA,"name":"t","version":"1","program_sha256":hex(&sha256(&w)),"source_url":"https://example.invalid/s","source_commit":"c","licence":"Apache-2.0",
        "abi":ABI,"seeded":false,"memory_bytes":1<<20,"output_bytes":64,"engine":ENGINE,"engine_version":ENGINE_VERSION,"fuel_per_unit_max":1u64<<40,"cpu_us_per_unit_max":1_000_000,"wall_ms_per_unit_max":2000,"native":{}}).to_string();
    let l = Limits { cpu_us_reserved: 5_000_000, until: Instant::now() + Duration::from_secs(seconds) };
    let r = run_pack(&File::open(env!("CARGO_BIN_EXE_aegis-node-slot-child")).unwrap(), m.as_bytes(), &w, 2, &l, |n| { let bytes = vec![n as u8 + 1]; Some(UnitInput { sha256: sha256(&bytes), bytes, seed: None }) }, stop, active).unwrap();
    (r, Instant::now())
}
fn busy_all<T>(f: impl FnOnce(Instant) -> T) -> T {
    let stop = Arc::new(AtomicBool::new(false));
    let n = std::thread::available_parallelism().unwrap().get();
    let hs: Vec<_> = (0..n).map(|_| { let s = stop.clone(); std::thread::spawn(move || while !s.load(Ordering::Relaxed) { for i in 0..10_000u64 { std::hint::black_box(i * i); } }) }).collect();
    let r = f(Instant::now());
    stop.store(true, Ordering::Relaxed);
    for h in hs { h.join().unwrap(); }
    r
}
#[test]
fn the_unit_is_stopped_within_a_second_of_full_use() {
    let (decided, gone, extra) = busy_all(|t0| {
        let mut w = OwnerWatch::new().unwrap();
        let (mut at, mut own_then) = (None, 0);
        let (r, end) = spin(20, |own| { let a = w.active(own); if a && at.is_none() { at = Some(Instant::now()); own_then = own; } a }, || None);
        assert_eq!((r.end, &r.units[0], &r.units[1]), (End::OwnerActive, &Status::Interrupted, &Status::NotStarted), "{r:?}");
        (at.unwrap() - t0, end - t0, r.cpu_us - own_then)
    });
    let o = std::io::stdout();
    writeln!(o.lock(), "SLOT full use: killed after {} ms, reaped after {} ms, cpu used after the kill {extra} us", decided.as_millis(), gone.as_millis()).unwrap();
    // From the kill on not one more instruction of the unit runs. Reaping can
    // take longer: at idle priority even its end waits for a free processor.
    assert!(decided < Duration::from_secs(1) && gone < Duration::from_secs(5), "{decided:?} {gone:?}");
    assert!(extra < 50_000, "{extra}");
}
#[test]
fn a_unit_that_gets_no_cpu_in_its_time_gave_way_to_the_owner() {
    // without the watch: the wall limit alone must name the same reason
    let r = busy_all(|_| spin(20, |_| false, || None).0);
    // a very quick machine may still give the unit half of its time: then its own limit ended it
    assert!(r.end == End::OwnerActive || r.cpu_us > 900_000, "{r:?}");
    assert_eq!(r.units[0], Status::Interrupted);
}

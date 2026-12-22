#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Programs that try to use more of the computer than their manifest allows.
use aegis_node_linux_slot::{run_pack, Limits, PackRun, UnitInput};
use aegis_node_program_slot::{bundle::*, *};
use std::{fs::File, time::{Duration, Instant}};
fn go(wasm: &[u8]) -> Result<PackRun, String> {
    let m = serde_json::json!({"schema":SCHEMA,"name":"t","version":"1","program_sha256":hex(&sha256(wasm)),"source_url":"https://example.invalid/s",
        "source_commit":"c","licence":"Apache-2.0","abi":ABI,"seeded":false,"memory_bytes":MAX_MEMORY,"output_bytes":512,
        "engine":ENGINE,"engine_version":ENGINE_VERSION,"fuel_per_unit_max":2_000_000_000u64,"cpu_us_per_unit_max":1_000_000,"wall_ms_per_unit_max":2000,"native":{}}).to_string();
    let l = Limits { cpu_us_reserved: 8_000_000, until: Instant::now() + Duration::from_secs(30) };
    let u = |n: usize| { let bytes = vec![n as u8 + 1]; Some(UnitInput { sha256: sha256(&bytes), bytes, seed: None }) };
    run_pack(&File::open(env!("CARGO_BIN_EXE_aegis-node-slot-child")).unwrap(), m.as_bytes(), wasm, 2, &l, u, || None, |_| false).map_err(str::to_owned)
}
fn module(extra: &str, body: &str) -> Vec<u8> {
    wat::parse_str(format!(r#"(module (memory (export "memory") 2) {extra} (global (export "SLOT_REC_PTR") i32 (i32.const 0)) (global (export "SLOT_REC_LEN") i32 (i32.const 0))
        (data (i32.const 64) "okno") (func (export "slot_alloc") (param i32) (result i32) (i32.const 1024))
        (func (export "slot_run") (param $u i32) (param $ul i32) (param $p i32) (param $pl i32) (param $r i32) (result i64) {body} (i64.const 274877906946)))"#)).unwrap()
}
/// "ok" when the program was refused what it asked for, "no" when it got it.
fn refused(ask: &str) -> String {
    format!("(if (i32.ne {ask} (i32.const -1)) (then (return (i64.const 283467841538))))")
}
fn output(w: &[u8]) -> String {
    match &go(w).unwrap().units[0] { Status::Done { output, .. } => output.clone(), other => format!("{other:?}") }
}
/// The child refuses the program itself: no unit runs.
fn never_starts(w: &[u8]) -> bool {
    let r = go(w).unwrap();
    r.end == End::NodeError && r.units == vec![Status::NotStarted; 2]
}
#[test]
fn a_program_gets_one_memory_and_a_small_table() {
    assert_eq!(output(&module("", "")), "ok");
    // the control: a growth inside the limit succeeds, so "no" really means "got it"
    assert_eq!(output(&module("", &refused("(memory.grow (i32.const 100))"))), "no");
    assert_eq!(output(&module("(table $t 1 funcref)", &refused("(table.grow $t (ref.null func) (i32.const 1000))"))), "no");
    assert_eq!(output(&module("", &refused("(memory.grow (i32.const 1023))"))), "ok");
    assert_eq!(output(&module("(table $t 1 funcref)", &refused("(table.grow $t (ref.null func) (i32.const 40000000))"))), "ok");
    assert!(never_starts(&module("(memory $b 1)", "")), "a second memory");
    let big = go(&module("(table $t 30000000 funcref)", "")).unwrap();
    assert!(big.units.iter().all(|u| matches!(u, Status::Failed { reason: Fail::Start, .. })), "{big:?}");
}
#[test]
fn a_program_with_floating_point_is_refused() {
    assert!(never_starts(&module("", "(drop (f64.sqrt (f64.const -1)))")));
}
#[test]
fn one_unit_never_gets_more_than_its_cpu() {
    for w in [module("(func $s (loop $l (br $l))) (start $s)", ""), module("", "(loop $l (br $l))")] {
        let r = go(&w).unwrap();
        println!("SLOT endless unit: cpu {} of 1000000", r.cpu_us);
        // on a busy computer the unit gave way before its share was used up
        assert!(matches!(r.end, End::TimeUp | End::OwnerActive) && r.units[0] == Status::Interrupted && r.cpu_us < 1_150_000, "{r:?}");
    }
    let deep = go(&module("(func $f (call $f))", "(call $f)")).unwrap();
    assert!(deep.units.iter().all(|u| matches!(u, Status::Failed { reason: Fail::Trap, .. })), "{deep:?}");
}

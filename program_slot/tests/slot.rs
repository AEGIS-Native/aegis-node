use aegis_node_program_slot::*;
const WASM: &[u8] = include_bytes!("data/s1-rustcrypto-ml-kem.wasm");
const UNIT1: &[u8] = include_bytes!("data/s1-u1-mlkem768-nist.s1pk");
const EXPECT: &str = include_str!("data/s1-u1-mlkem768-nist.zero-seed.json");

fn manifest(wasm: &[u8], seeded: bool, fuel: u64) -> serde_json::Value {
    serde_json::json!({"schema":SCHEMA,"name":"t","version":"1","program_sha256":hex(&sha256(wasm)),"source_url":"https://example.invalid/s",
        "source_commit":"c","licence":"Apache-2.0","abi":ABI,"seeded":seeded,"memory_bytes":MAX_MEMORY,"output_bytes":MAX_OUTPUT,
        "engine":ENGINE,"engine_version":ENGINE_VERSION,"fuel_per_unit_max":fuel,"cpu_us_per_unit_max":1_000_000,"wall_ms_per_unit_max":2000,"native":{}})
}
fn load(wasm: &[u8], seeded: bool, fuel: u64) -> Result<Program, LoadError> {
    Program::load(manifest(wasm, seeded, fuel).to_string().as_bytes(), wasm)
}
/// A tiny program: `body` is the code of slot_run and must leave an i64.
fn tiny(body: &str) -> Vec<u8> {
    wat::parse_str(format!(r#"(module (memory (export "memory") 2) (global (export "SLOT_REC_PTR") i32 (i32.const 0)) (global (export "SLOT_REC_LEN") i32 (i32.const 4))
        (data (i32.const 64) "ok\ff") (func (export "slot_alloc") (param i32) (result i32) (i32.const 1024))
        (func (export "slot_run") (param $u i32) (param $ul i32) (param $p i32) (param $pl i32) (param $r i32) (result i64) {body}))"#)).unwrap()
}
const OK: &str = "(i64.const 274877906946)"; // (64 << 32) | 2 = "ok"
fn one(body: &str, fuel: u64) -> UnitResult {
    let w = tiny(body);
    let p = load(&w, false, fuel).unwrap();
    p.run_unit(&Unit { bytes: b"u", sha256: sha256(b"u"), seed: None })
}

#[test]
fn s1_unit_one_gives_the_committed_result() {
    let p = load(WASM, true, 400_000_000).unwrap();
    let u = |seed| Unit { bytes: UNIT1, sha256: sha256(UNIT1), seed: Some(seed) };
    let a = p.run_unit(&u([0; 32]));
    assert_eq!(a.outcome.as_deref(), Ok(EXPECT.trim_end()));
    assert_eq!(a.resumes, 0);
    assert!(a.fuel > 100_000_000 && a.peak_memory < 4 << 20, "{a:?}");
    let b = p.run_unit(&u([0; 32]));
    assert_eq!((&a.outcome, a.fuel), (&b.outcome, b.fuel), "same input, same output and same fuel");
    // the first unit of a fresh process costs the same as a later copy
    let fresh = load(WASM, true, 400_000_000).unwrap().run_unit(&u([0; 32]));
    assert_eq!(fresh.fuel, b.fuel);
    let c = p.run_unit(&u([7; 32]));
    assert!(c.outcome.is_ok() && c.outcome != a.outcome, "another seed must change the result");
}
#[test]
fn only_the_named_program_without_imports_loads() {
    let ok = tiny(OK);
    assert!(load(&ok, false, 1000).is_ok());
    let mut other = ok.clone();
    other.push(0);
    assert_eq!(Program::load(manifest(&ok, false, 1000).to_string().as_bytes(), &other).err(), Some(LoadError::Hash));
    let imp = wat::parse_str(r#"(module (import "env" "clock" (func)) (memory (export "memory") 1))"#).unwrap();
    assert_eq!(load(&imp, false, 1000).err(), Some(LoadError::Program("imports")));
    let none = wat::parse_str(r#"(module (memory (export "memory") 1))"#).unwrap();
    assert_eq!(load(&none, false, 1000).err(), Some(LoadError::Program("exports")));
}
#[test]
fn a_manifest_outside_v1_is_refused() {
    let w = tiny(OK);
    let base = manifest(&w, false, 1000);
    for (key, value) in [("schema", serde_json::json!("aegis.node.program/v2")), ("abi", serde_json::json!("slot/2")), ("engine", serde_json::json!("wasmtime")), ("engine_version", serde_json::json!("2.0.7")), ("memory_bytes", serde_json::json!(MAX_MEMORY + 1)),
        ("output_bytes", serde_json::json!(MAX_OUTPUT + 1)), ("fuel_per_unit_max", serde_json::json!(0)), ("cpu_us_per_unit_max", serde_json::json!(1_000_001)),
        ("wall_ms_per_unit_max", serde_json::json!(2001)), ("licence", serde_json::json!("")), ("program_sha256", serde_json::json!("ABC")), ("extra", serde_json::json!(1))] {
        let mut m = base.clone();
        m[key] = value;
        assert!(matches!(Program::load(m.to_string().as_bytes(), &w), Err(LoadError::Manifest(_))), "{key}");
    }
}
#[test]
fn a_unit_cannot_exceed_its_limits() {
    assert_eq!(one(OK, 100_000).outcome.as_deref(), Ok("ok"));
    let spin = one("(loop $l (br $l)) (unreachable)", 100_000);
    assert_eq!(spin.outcome, Err(Fail::Fuel));
    assert!(spin.fuel <= 100_000);
    assert_eq!(one("(i64.const 1025)", 100_000).outcome, Err(Fail::Output), "too long");
    assert_eq!(one("(i64.const -4294967295)", 100_000).outcome, Err(Fail::Output), "outside memory");
    assert_eq!(one("(i64.const 274877906947)", 100_000).outcome, Err(Fail::Output), "not UTF-8");
    // growing past the limit fails inside the program; it returns ok only when the growth was refused
    let grow = "(if (result i64) (i32.eq (memory.grow (i32.const 1023)) (i32.const -1)) (then (i64.const 274877906946)) (else (i64.const 0)))";
    let g = one(grow, 10_000_000);
    assert_eq!(g.outcome.as_deref(), Ok("ok"));
    assert!(g.peak_memory <= MAX_MEMORY);
}
#[test]
fn a_trap_resumes_with_its_record_and_shares_the_fuel() {
    // writes 5 into the record and traps; the resumed run reads it back from prior
    let once = "(if (i32.eqz (local.get $r)) (then (i32.store (i32.const 0) (i32.const 4)) (i32.store (i32.const 4) (i32.const 4)) (unreachable))) (i64.const 274877906946)";
    let r = one(once, 100_000);
    assert_eq!((r.outcome.as_deref(), r.resumes), (Ok("ok"), 1));
    let always = one("(unreachable)", 100_000_000);
    assert_eq!((always.outcome, always.resumes), (Err(Fail::Trap), MAX_RESUMES));
    // 64 attempts of 3000 steps do not fit in the fuel of one unit
    let burn = "(local $i i32) (loop $l (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $l (i32.lt_u (local.get $i) (i32.const 3000)))) (unreachable)";
    let b = one(burn, 200_000);
    assert_eq!(b.outcome, Err(Fail::Fuel));
    assert!(b.resumes > 0 && b.fuel <= 200_000, "{b:?}");
}
#[test]
fn input_must_match_its_hash_and_the_seed_rule() {
    let p = load(WASM, true, 1000).unwrap();
    for u in [Unit { bytes: UNIT1, sha256: [0; 32], seed: Some([0; 32]) }, Unit { bytes: UNIT1, sha256: sha256(UNIT1), seed: None }, Unit { bytes: b"", sha256: sha256(b""), seed: Some([0; 32]) }] {
        assert_eq!(p.run_unit(&u).outcome, Err(Fail::Input));
    }
}
#[test]
fn a_pack_hands_over_each_result_and_stops_after_three_failures() {
    let w = tiny("(if (i32.eq (i32.load8_u (local.get $u)) (i32.const 120)) (then (loop $l (br $l)))) (i64.const 274877906946)");
    let p = load(&w, false, 50_000).unwrap();
    let run = |s: &str, stop_at: usize| {
        let units: Vec<Vec<u8>> = s.bytes().map(|b| vec![b]).collect();
        let units: Vec<Unit> = units.iter().map(|b| Unit { bytes: b, sha256: sha256(b), seed: None }).collect();
        let mut seen = String::new();
        let n = p.run_pack(&units, |r| { seen.push(match &r.outcome { Ok(_) => 'o', Err(Fail::NotStarted) => '-', Err(_) => 'x' }); seen.len() < stop_at });
        (n, seen)
    };
    assert_eq!(run("axaxxa", 99), (6, "oxoxxo".into()));
    assert_eq!(run("axxxa", 99), (4, "oxxx-".into()));
    assert_eq!(run("aaaa", 2), (2, "oo--".into()));
}

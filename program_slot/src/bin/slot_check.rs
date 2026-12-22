//! Runs a program on units and prints each result, for reproduction and for
//! measuring a platform. Not the Node's worker: it takes no lease.
//! usage: aegis-node-slot-check MANIFEST PROGRAM.wasm SEED_HEX64|none UNIT...
use aegis_node_program_slot::{hex, sha256, Program, Unit};
use std::time::Instant;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 5 {
        eprintln!("usage: aegis-node-slot-check MANIFEST PROGRAM.wasm SEED_HEX64|none UNIT...");
        std::process::exit(2);
    }
    let read = |p: &String| std::fs::read(p).unwrap_or_else(|e| { eprintln!("{p}: {e}"); std::process::exit(2) });
    let seed = match a[3].as_str() {
        "none" => None,
        s if s.len() == 64 && s.is_ascii() => {
            let mut out = [0u8; 32];
            for (i, b) in out.iter_mut().enumerate() {
                *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap_or_else(|_| { eprintln!("bad seed"); std::process::exit(2) });
            }
            Some(out)
        }
        _ => { eprintln!("bad seed"); std::process::exit(2) }
    };
    let program = match Program::load(&read(&a[1]), &read(&a[2])) {
        Ok(p) => p,
        Err(e) => { eprintln!("refused: {e:?}"); std::process::exit(3) }
    };
    let bytes: Vec<Vec<u8>> = a[4..].iter().map(read).collect();
    let units: Vec<Unit> = bytes.iter().map(|b| Unit { bytes: b, sha256: sha256(b), seed }).collect();
    let mut at = Instant::now();
    let mut bad = false;
    let ran = program.run_pack(&units, |r| {
        match &r.outcome {
            Ok(s) => println!("{s}"),
            Err(f) => { bad = true; println!("FAILED {f:?}") }
        }
        eprintln!("unit={} wall_ms={} fuel={} resumes={} peak_memory={}", &hex(&r.unit_sha256)[..12], at.elapsed().as_millis(), r.fuel, r.resumes, r.peak_memory);
        at = Instant::now();
        true
    });
    if bad || ran != units.len() { std::process::exit(1) }
}

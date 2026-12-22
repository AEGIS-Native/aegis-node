//! Node program slot v1: one WebAssembly program with zero imports, run unit
//! by unit in the interpreter, the same on Linux, Windows and Android.
//! Contract: docs/program_slot_v1.md. This module only computes: no network,
//! no files, no clock, no signature. The parent process owns the lease, the
//! OS limits, the wall clock and the owner's stop; it ends this process.
pub mod bundle;
pub mod owner;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use wasmi::{errors::ErrorKind, CompilationMode, Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder, TrapCode, Val};

pub const SCHEMA: &str = "aegis.node.program/v1";
pub const ABI: &str = "slot/1";
/// Fuel is counted by one engine at one version; a manifest measured with
/// another one is refused (FORGE MAIL-51304B76).
pub const ENGINE: &str = "wasmi";
pub const ENGINE_VERSION: &str = "2.0.6";
pub const MAX_MEMORY: usize = 64 << 20;
pub const MAX_OUTPUT: usize = 1024;
/// Function pointers of one program; S1 needs a few hundred.
pub const MAX_TABLE: usize = 65_536;
pub const MAX_RESUMES: u32 = 64;
pub const MAX_UNIT: usize = 4 << 20;
pub const MAX_PROGRAM: usize = 8 << 20;
pub const MAX_FUEL: u64 = 1 << 40;
/// A pack stops after this many failed units in a row.
pub const MAX_FAILED_IN_A_ROW: u32 = 3;

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}
pub fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}
fn is_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    /// The manifest is not exactly the v1 shape or a limit is outside v1.
    Manifest(&'static str),
    /// The program bytes are not the ones the manifest names.
    Hash,
    /// Not a valid module, or it imports something, or an export is missing.
    Program(&'static str),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeFile {
    pub sha256: String,
    pub compiler: String,
    pub compiler_version: String,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: String,
    pub name: String,
    pub version: String,
    pub program_sha256: String,
    pub source_url: String,
    pub source_commit: String,
    pub licence: String,
    pub abi: String,
    pub seeded: bool,
    pub memory_bytes: usize,
    pub output_bytes: usize,
    pub engine: String,
    pub engine_version: String,
    pub fuel_per_unit_max: u64,
    pub cpu_us_per_unit_max: u64,
    pub wall_ms_per_unit_max: u64,
    pub native: std::collections::BTreeMap<String, NativeFile>,
}
impl Manifest {
    pub fn parse(raw: &[u8]) -> Result<Self, LoadError> {
        if raw.is_empty() || raw.len() > 16384 {
            return Err(LoadError::Manifest("size"));
        }
        let m: Self = serde_json::from_slice(raw).map_err(|_| LoadError::Manifest("shape"))?;
        let text = |s: &str| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control);
        if m.schema != SCHEMA || m.abi != ABI || m.engine != ENGINE || m.engine_version != ENGINE_VERSION {
            return Err(LoadError::Manifest("version"));
        }
        if ![&m.name, &m.version, &m.source_url, &m.source_commit, &m.licence].iter().all(|s| text(s)) {
            return Err(LoadError::Manifest("text"));
        }
        if !is_hash(&m.program_sha256) || !m.native.values().all(|n| is_hash(&n.sha256)) {
            return Err(LoadError::Manifest("hash"));
        }
        if m.memory_bytes == 0
            || m.memory_bytes > MAX_MEMORY
            || m.output_bytes == 0
            || m.output_bytes > MAX_OUTPUT
            || m.fuel_per_unit_max == 0
            || m.fuel_per_unit_max > MAX_FUEL
            || m.cpu_us_per_unit_max == 0
            || m.cpu_us_per_unit_max > 1_000_000
            || m.wall_ms_per_unit_max == 0
            || m.wall_ms_per_unit_max > 2_000
        {
            return Err(LoadError::Manifest("limit"));
        }
        Ok(m)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fail {
    /// The unit used all its fuel, over all attempts.
    Fuel,
    /// More than MAX_RESUMES traps, or a trap without a readable record.
    Trap,
    /// Too long, outside memory, or not UTF-8.
    Output,
    /// The unit bytes do not match their hash, are too large, or the seed is
    /// missing or not expected.
    Input,
    /// The program refused to start or to allocate its input.
    Start,
    /// The pack ended before this unit. A result lists every unit of its pack,
    /// so nothing can be left out unseen.
    NotStarted,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitResult {
    pub unit_sha256: [u8; 32],
    pub outcome: Result<String, Fail>,
    pub fuel: u64,
    pub resumes: u32,
    pub peak_memory: usize,
}
/// `sha256` names the unit file alone. The seed is joined only in memory, so
/// two owners name the same unit.
pub struct Unit<'a> {
    pub bytes: &'a [u8],
    pub sha256: [u8; 32],
    pub seed: Option<[u8; 32]>,
}

struct Names {
    alloc: &'static str,
    run: &'static str,
    rec_ptr: &'static str,
    rec_len: &'static str,
}
const NAMES: [Names; 2] = [
    Names { alloc: "slot_alloc", run: "slot_run", rec_ptr: "SLOT_REC_PTR", rec_len: "SLOT_REC_LEN" },
    // S1 was built before the neutral names; v1 accepts both.
    Names { alloc: "s1_alloc", run: "s1_run", rec_ptr: "S1_REC_PTR", rec_len: "S1_REC_LEN" },
];

pub struct Program {
    engine: Engine,
    module: Module,
    names: &'static Names,
    pub manifest: Manifest,
    pub manifest_sha256: [u8; 32],
}
enum Attempt {
    Done(String),
    Trapped(Vec<u8>),
    Failed(Fail),
}
impl Program {
    pub fn load(manifest_raw: &[u8], wasm: &[u8]) -> Result<Self, LoadError> {
        let manifest = Manifest::parse(manifest_raw)?;
        if wasm.len() > MAX_PROGRAM || hex(&sha256(wasm)) != manifest.program_sha256 {
            return Err(LoadError::Hash);
        }
        let mut config = Config::default();
        config.consume_fuel(true);
        // Translate everything at load. Lazily, the first unit of a process
        // would pay fuel that later copies of the same unit do not.
        config.compilation_mode(CompilationMode::Eager);
        // One memory of the manifest's size is all a program gets. What is left
        // out here would let it take more, or give two honest computers
        // different results: floating point has more than one valid NaN.
        config.wasm_multi_memory(false).wasm_memory64(false).floats(false);
        let engine = Engine::new(&config);
        let module = Module::new(&engine, wasm).map_err(|_| LoadError::Program("invalid module"))?;
        // This is the sandbox: nothing is linked in, so nothing can be reached.
        if module.imports().count() != 0 {
            return Err(LoadError::Program("imports"));
        }
        let has = |n: &str| module.exports().any(|e| e.name() == n);
        let names = NAMES
            .iter()
            .find(|n| [n.alloc, n.run, n.rec_ptr, n.rec_len].iter().all(|x| has(x)))
            .ok_or(LoadError::Program("exports"))?;
        if !has("memory") {
            return Err(LoadError::Program("memory"));
        }
        Ok(Self { engine, module, names, manifest, manifest_sha256: sha256(manifest_raw) })
    }

    /// One unit. Traps resume in a fresh instance with the progress record;
    /// every attempt counts against the same fuel.
    pub fn run_unit(&self, unit: &Unit<'_>) -> UnitResult {
        let mut r = UnitResult { unit_sha256: unit.sha256, outcome: Err(Fail::Input), fuel: 0, resumes: 0, peak_memory: 0 };
        if unit.bytes.is_empty()
            || unit.bytes.len() > MAX_UNIT
            || sha256(unit.bytes) != unit.sha256
            || unit.seed.is_some() != self.manifest.seeded
        {
            return r;
        }
        let mut input = Vec::with_capacity(unit.bytes.len() + 32);
        if let Some(seed) = unit.seed {
            input.extend_from_slice(&seed);
        }
        input.extend_from_slice(unit.bytes);
        let mut prior = Vec::new();
        loop {
            match self.attempt(&input, &prior, r.resumes > 0, &mut r) {
                Attempt::Done(out) => {
                    r.outcome = Ok(out);
                    return r;
                }
                Attempt::Failed(f) => {
                    r.outcome = Err(f);
                    return r;
                }
                Attempt::Trapped(record) => {
                    if r.resumes == MAX_RESUMES {
                        r.outcome = Err(Fail::Trap);
                        return r;
                    }
                    r.resumes += 1;
                    prior = record;
                }
            }
        }
    }

    fn attempt(&self, input: &[u8], prior: &[u8], resumed: bool, r: &mut UnitResult) -> Attempt {
        let limits: StoreLimits = StoreLimitsBuilder::new().memory_size(self.manifest.memory_bytes).memories(1).instances(1).tables(1).table_elements(MAX_TABLE).build();
        let mut store = Store::new(&self.engine, limits);
        store.limiter(|l| l);
        let budget = self.manifest.fuel_per_unit_max.saturating_sub(r.fuel);
        if budget == 0 || store.set_fuel(budget).is_err() {
            return Attempt::Failed(Fail::Fuel);
        }
        let out = self.attempt_in(&mut store, input, prior, resumed, &mut r.peak_memory);
        r.fuel += budget - store.get_fuel().unwrap_or(0).min(budget);
        out
    }

    fn attempt_in(&self, store: &mut Store<StoreLimits>, input: &[u8], prior: &[u8], resumed: bool, peak: &mut usize) -> Attempt {
        let start = |e: &wasmi::Error| if out_of_fuel(e) { Fail::Fuel } else { Fail::Start };
        let inst = match Linker::new(&self.engine).instantiate_and_start(&mut *store, &self.module) {
            Ok(i) => i,
            Err(e) => return Attempt::Failed(start(&e)),
        };
        let (Some(mem), Ok(alloc), Ok(run)) = (
            inst.get_memory(&*store, "memory"),
            inst.get_typed_func::<i32, i32>(&*store, self.names.alloc),
            inst.get_typed_func::<(i32, i32, i32, i32, i32), i64>(&*store, self.names.run),
        ) else {
            return Attempt::Failed(Fail::Start);
        };
        let place = |store: &mut Store<StoreLimits>, data: &[u8]| -> Result<i32, Fail> {
            let ptr = alloc.call(&mut *store, data.len() as i32).map_err(|e| start(&e))?;
            mem.write(&mut *store, ptr as u32 as usize, data).map_err(|_| Fail::Start)?;
            Ok(ptr)
        };
        let a = match place(store, input) {
            Ok(p) => p,
            Err(f) => return Attempt::Failed(f),
        };
        let b = match place(store, prior) {
            Ok(p) => p,
            Err(f) => return Attempt::Failed(f),
        };
        let res = run.call(&mut *store, (a, input.len() as i32, b, prior.len() as i32, resumed as i32));
        *peak = (*peak).max(mem.data(&*store).len());
        match res {
            Ok(v) => {
                let (ptr, len) = ((v as u64 >> 32) as usize, (v as u64 & 0xffff_ffff) as usize);
                if len > self.manifest.output_bytes {
                    return Attempt::Failed(Fail::Output);
                }
                let mut out = vec![0u8; len];
                if mem.read(&*store, ptr, &mut out).is_err() {
                    return Attempt::Failed(Fail::Output);
                }
                match String::from_utf8(out) {
                    Ok(s) => Attempt::Done(s),
                    Err(_) => Attempt::Failed(Fail::Output),
                }
            }
            Err(e) if out_of_fuel(&e) => Attempt::Failed(Fail::Fuel),
            Err(_) => {
                let word = |name: &str| -> Option<usize> {
                    let Val::I32(at) = inst.get_global(&*store, name)?.get(&*store) else { return None };
                    let mut w = [0u8; 4];
                    mem.read(&*store, at as u32 as usize, &mut w).ok()?;
                    Some(u32::from_le_bytes(w) as usize)
                };
                let (Some(ptr), Some(len)) = (word(self.names.rec_ptr), word(self.names.rec_len)) else {
                    return Attempt::Failed(Fail::Trap);
                };
                if len > MAX_UNIT {
                    return Attempt::Failed(Fail::Trap);
                }
                let mut record = vec![0u8; len];
                match mem.read(&*store, ptr, &mut record) {
                    Ok(()) => Attempt::Trapped(record),
                    Err(_) => Attempt::Failed(Fail::Trap),
                }
            }
        }
    }

    /// Units one after another. `each` receives every result as soon as it
    /// exists, so a finished unit survives the end of this process; it returns
    /// false to stop. Units after a stop are handed over as NotStarted. When
    /// the parent ends this process it lists the missing units the same way.
    /// Returns how many units ran.
    pub fn run_pack(&self, units: &[Unit<'_>], mut each: impl FnMut(&UnitResult) -> bool) -> usize {
        let mut failed = 0;
        for (n, unit) in units.iter().enumerate() {
            let r = self.run_unit(unit);
            failed = if r.outcome.is_ok() { 0 } else { failed + 1 };
            if !each(&r) || failed == MAX_FAILED_IN_A_ROW {
                for rest in &units[n + 1..] {
                    each(&UnitResult { unit_sha256: rest.sha256, outcome: Err(Fail::NotStarted), fuel: 0, resumes: 0, peak_memory: 0 });
                }
                return n + 1;
            }
        }
        units.len()
    }
}
fn out_of_fuel(e: &wasmi::Error) -> bool {
    matches!(e.kind(), ErrorKind::TrapCode(TrapCode::OutOfFuel))
}

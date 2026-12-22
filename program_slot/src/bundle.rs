//! Pack result body and the line the device key signs, v1. Format and test
//! vectors: docs/node_pack_result_v1.md, tests/data/pack_vectors.json. Pure
//! text building: no clock, no key, no signature here.
use super::{hex, sha256, Fail};
use serde::{Deserialize, Serialize};

pub const PACK_SCHEMA: &str = "aegis.node.pack/v1";
pub const RESULT_SCHEMA: &str = "aegis.node.pack_result/v1";
pub const SIGN_DOMAIN: &str = "aegis-node-pack-result/v1";
pub const MAX_UNITS: usize = 1200;
pub const MAX_BODY: usize = 4 << 20;
const JSON_SAFE_MAX: u64 = (1 << 53) - 1;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackUnit {
    pub unit_sha256: String,
    pub seed: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pack {
    pub schema: String,
    pub issue_id: String,
    pub lease_id: String,
    pub program_sha256: String,
    pub program_manifest_sha256: String,
    pub cpu_us_reserved: u64,
    pub expires_at_ms: u64,
    pub units: Vec<PackUnit>,
}
impl Pack {
    /// `output_bytes` and `seeded` come from the program manifest.
    pub fn parse(raw: &[u8], output_bytes: usize, seeded: bool) -> Option<Self> {
        let p: Self = serde_json::from_slice(raw).ok()?;
        let hash = |s: &str| super::is_hash(s);
        let id = |s: &str| !s.is_empty() && s.len() <= 256 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b));
        let size = p.units.len().checked_mul(output_bytes.checked_mul(6)?.checked_add(400)?)?;
        let mut seen = std::collections::BTreeSet::new();
        (p.schema == PACK_SCHEMA
            && id(&p.issue_id)
            && id(&p.lease_id)
            && hash(&p.program_sha256)
            && hash(&p.program_manifest_sha256)
            && (1..=JSON_SAFE_MAX).contains(&p.cpu_us_reserved)
            && (1..=JSON_SAFE_MAX).contains(&p.expires_at_ms)
            && (1..=MAX_UNITS).contains(&p.units.len())
            && size <= MAX_BODY
            && p.units.iter().all(|u| hash(&u.unit_sha256) && u.seed.is_some() == seeded && u.seed.as_deref().map_or(true, hash) && seen.insert(&u.unit_sha256)))
        .then_some(p)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum End {
    Complete,
    OwnerActive,
    Stopped,
    TimeUp,
    UnitFailures,
    NodeError,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Done { output: String, fuel: u64, resumes: u32 },
    Failed { reason: Fail, fuel: u64, resumes: u32 },
    Interrupted,
    NotStarted,
}

#[derive(Serialize)]
struct Row<'a> {
    unit_sha256: &'a str,
    seed: Option<&'a str>,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    output: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fuel: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resumes: Option<u32>,
}
#[derive(Serialize)]
struct Body<'a> {
    schema: &'static str,
    pack_sha256: String,
    program_sha256: &'a str,
    program_manifest_sha256: &'a str,
    engine: &'static str,
    engine_version: &'static str,
    build_manifest_sha256: &'a str,
    end: End,
    cpu_us: u64,
    units: Vec<Row<'a>>,
}
/// True when `end` and the order of the units say the same thing.
pub fn consistent(end: End, units: &[Status]) -> bool {
    let ran = units.iter().take_while(|s| matches!(s, Status::Done { .. } | Status::Failed { .. })).count();
    if units.iter().skip(ran + 1).any(|s| *s != Status::NotStarted) || (ran == units.len()) != (end == End::Complete) {
        return false;
    }
    end != End::UnitFailures || (units[ran] == Status::NotStarted && ran >= 3 && units[ran - 3..ran].iter().all(|s| matches!(s, Status::Failed { .. })))
}
/// The body text. None when the parts do not fit together: a node never
/// signs a body the Hub must refuse.
pub fn body(pack: &Pack, pack_raw: &[u8], build_manifest_sha256: &str, end: End, cpu_us: u64, units: &[Status]) -> Option<String> {
    if units.len() != pack.units.len() || cpu_us > pack.cpu_us_reserved || !super::is_hash(build_manifest_sha256) || !consistent(end, units) {
        return None;
    }
    let rows = pack.units.iter().zip(units).map(|(u, s)| {
        let mut r = Row { unit_sha256: &u.unit_sha256, seed: u.seed.as_deref(), status: "not_started", output: None, reason: None, fuel: None, resumes: None };
        let mut ran = |status, fuel, resumes| {
            r.status = status;
            r.fuel = Some(fuel);
            r.resumes = Some(resumes);
        };
        match s {
            Status::Done { output, fuel, resumes } => {
                ran("done", *fuel, *resumes);
                r.output = Some(output);
            }
            Status::Failed { reason, fuel, resumes } => {
                ran("failed", *fuel, *resumes);
                r.reason = Some(match reason {
                    Fail::Fuel => "fuel",
                    Fail::Trap => "trap",
                    Fail::Output => "output",
                    Fail::Input => "input",
                    Fail::Start => "start",
                    Fail::NotStarted => return None,
                });
            }
            Status::Interrupted => r.status = "interrupted",
            Status::NotStarted => {}
        }
        Some(r)
    });
    let text = serde_json::to_string(&Body {
        schema: RESULT_SCHEMA,
        pack_sha256: hex(&sha256(pack_raw)),
        program_sha256: &pack.program_sha256,
        program_manifest_sha256: &pack.program_manifest_sha256,
        engine: super::ENGINE,
        engine_version: super::ENGINE_VERSION,
        build_manifest_sha256,
        end,
        cpu_us,
        units: rows.collect::<Option<_>>()?,
    })
    .ok()?;
    (text.len() <= MAX_BODY).then_some(text)
}
/// The one line the enrolled key signs.
#[allow(clippy::too_many_arguments)]
pub fn signed_line(origin: &str, owner: &str, agent: &str, pack: &Pack, node: &str, key_generation: u64, body: &str, issued_at_ms: u64) -> Option<String> {
    let line = serde_json::to_string(&(SIGN_DOMAIN, origin, owner, agent, &pack.issue_id, &pack.lease_id, node, key_generation, hex(&sha256(body.as_bytes())), issued_at_ms)).ok()?;
    (line.len() <= 1024).then_some(line)
}

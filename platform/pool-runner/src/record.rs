//! RP-RECORD: what a run was, in our words; and what the project said, marked
//! as the project's.
use crate::{
    cage::{End, Ran},
    input::{Input, KIND},
    Stop,
};
use serde_json::{json, Value};

pub const VERSION: &str = concat!("pool-runner/", env!("CARGO_PKG_VERSION"));
const MAX_TESTS: usize = 200;
const MAX_NAME: usize = 120;

/// Text of a stranger for a person or an AI to read: no control signs, no
/// signs that turn the direction of writing or stand there unseen.
pub fn plain(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw)
        .chars()
        .filter(|&c| c == '\n' || c == '\t' || !(c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')))
        .collect()
}
/// The last part, at most `max` bytes, cut between signs.
fn end_of(s: &str, max: usize) -> &str {
    let mut at = s.len().saturating_sub(max);
    while !s.is_char_boundary(at) {
        at += 1;
    }
    &s[at..]
}
/// The tests at the outermost level of node's TAP report. What the project
/// prints itself stands there behind a `#`, so it can not pass for a line.
pub fn tests(tap: &[u8]) -> Vec<(String, bool)> {
    let s = String::from_utf8_lossy(tap);
    s.lines()
        .filter_map(|l| {
            let (ok, rest) = l.strip_prefix("ok ").map(|r| (true, r)).or_else(|| l.strip_prefix("not ok ").map(|r| (false, r)))?;
            let (n, name) = rest.split_once(" - ")?;
            n.parse::<u32>().ok()?;
            Some((plain(name.as_bytes()).chars().take(MAX_NAME).collect(), ok))
        })
        .collect()
}
fn base(i: &Input, started_at_ms: u64, took_ms: u64) -> Value {
    json!({"v": "aegis-pool-record/v1", "ask_id": i.ask_id, "input_sha256": i.input_sha256, "kind": KIND, "runner_version": VERSION, "outcome": null, "reason": null,
        "exit_code": null, "limit": null, "tests": null, "log_tail": "", "log_sha256": null, "log_bytes": 0, "started_at_ms": started_at_ms, "took_ms": took_ms, "machine": "aegis-labs"})
}
pub fn stopped(i: &Input, s: Stop, started_at_ms: u64, took_ms: u64) -> Value {
    let mut v = base(i, started_at_ms, took_ms);
    v["outcome"] = json!(if s.machine() { "MACHINE_FAILED" } else { "NOT_STARTED" });
    v["reason"] = json!(s.word());
    v
}
pub fn ran(i: &Input, r: &Ran, tap: &[u8], started_at_ms: u64, took_ms: u64) -> Value {
    let mut v = base(i, started_at_ms, took_ms);
    let found = tests(tap);
    let (outcome, code, limit) = match &r.end {
        End::Exit(0) if found.is_empty() => ("NO_TESTS", Some(0), None),
        End::Exit(0) => ("ENDED_OK", Some(0), None),
        End::Exit(n) => ("ENDED_ERROR", Some(*n), None),
        End::Signal => ("ENDED_ERROR", None, None),
        End::Limit(l) => ("STOPPED_AT_LIMIT", None, Some(*l)),
        End::NoCage => return stopped(i, Stop::CageFailed, started_at_ms, took_ms),
    };
    v["outcome"] = json!(outcome);
    v["exit_code"] = json!(code);
    v["limit"] = json!(limit);
    if !found.is_empty() {
        v["tests"] = found.iter().take(MAX_TESTS).map(|(n, ok)| json!({"name": n, "ok": ok})).collect();
    }
    v["log_tail"] = json!(end_of(&plain(&r.out), crate::cage::LOG_TAIL));
    v["log_sha256"] = json!(r.log_sha256);
    v["log_bytes"] = json!(r.log_bytes);
    v
}

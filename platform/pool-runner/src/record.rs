//! RP-RECORD: what a run was, in our words; and what the project said, marked
//! as the project's.
use crate::{
    cage::{End, Ran},
    input::{Input, KIND},
    Stop,
};
use serde_json::{json, Value};
use std::collections::HashSet;

pub const VERSION: &str = concat!("pool-runner/", env!("CARGO_PKG_VERSION"));
const MAX_TESTS: usize = 200;
/// Bytes, not signs: with 200 names of nothing but quotes a record still fits
/// into the 64 KB that the machine hands out.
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
fn start_of(s: &str, max: usize) -> &str {
    let mut at = s.len().min(max);
    while !s.is_char_boundary(at) {
        at -= 1;
    }
    &s[..at]
}
/// The tests at the outermost level of node's TAP report. What the project
/// prints itself stands there behind a `#`, so it can not pass for a line.
/// Only what ran is a test: not a test that is skipped or for later, not a
/// suite without a test in it, and not the line `ok` that node writes for a
/// whole file (`files`: their names) when no test stands in it.
pub fn tests(tap: &[u8], files: &HashSet<String>) -> Vec<(String, bool)> {
    let s = String::from_utf8_lossy(tap);
    let lines: Vec<&str> = s.lines().collect();
    let (mut found, mut inner) = (Vec::new(), 0usize);
    for (at, line) in lines.iter().enumerate() {
        let l = line.trim_start_matches(' ');
        let deep = l.len() != line.len();
        let Some((ok, rest)) = l.strip_prefix("ok ").map(|r| (true, r)).or_else(|| l.strip_prefix("not ok ").map(|r| (false, r))) else { continue };
        let Some((n, name)) = rest.split_once(" - ") else { continue };
        if n.parse::<u32>().is_err() {
            continue;
        }
        // In a name node writes `\#`; a bare one begins its own word.
        let ran = !name.contains(" # SKIP") && !name.contains(" # TODO");
        let suite = lines[at + 1..].iter().map(|l| l.trim()).take_while(|l| *l != "..." && !l.starts_with("ok ") && !l.starts_with("not ok ")).any(|l| l == "type: 'suite'");
        if deep {
            inner += usize::from(ran && !suite);
            continue;
        }
        let held = std::mem::take(&mut inner);
        if ran && !(suite && ok && held == 0) && !(ok && files.contains(name)) {
            found.push((start_of(&plain(name.as_bytes()), MAX_NAME).to_string(), ok));
        }
    }
    found
}
/// The end of a log as who asked may read it, in the record and while it runs.
pub fn log_tail(raw: &[u8]) -> String {
    end_of(&plain(raw), crate::cage::LOG_TAIL).to_string()
}
fn base(i: &Input, started_at_ms: u64, took_ms: u64) -> Value {
    json!({"v": "aegis-pool-record/v1", "ask_id": i.ask_id, "input_sha256": i.input_sha256, "kind": KIND, "runner_version": VERSION, "outcome": null, "reason": null,
        "exit_code": null, "limit": null, "tests": null, "tests_seen": null, "tests_ok": null, "log_tail": "", "log_sha256": null, "log_bytes": 0, "started_at_ms": started_at_ms, "took_ms": took_ms, "machine": "aegis-labs"})
}
pub fn stopped(i: &Input, s: Stop, started_at_ms: u64, took_ms: u64) -> Value {
    let mut v = base(i, started_at_ms, took_ms);
    v["outcome"] = json!(if s.machine() { "MACHINE_FAILED" } else { "NOT_STARTED" });
    v["reason"] = json!(s.word());
    v
}
pub fn ran(i: &Input, r: &Ran, found: &[(String, bool)], started_at_ms: u64, took_ms: u64) -> Value {
    let mut v = base(i, started_at_ms, took_ms);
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
        // Over all of them; only the first names are kept.
        v["tests_seen"] = json!(found.len());
        v["tests_ok"] = json!(found.iter().filter(|(_, ok)| *ok).count());
        v["tests"] = found.iter().take(MAX_TESTS).map(|(n, ok)| json!({"name": n, "ok": ok})).collect();
    }
    v["log_tail"] = json!(log_tail(&r.out));
    v["log_sha256"] = json!(r.log_sha256);
    v["log_bytes"] = json!(r.log_bytes);
    v
}

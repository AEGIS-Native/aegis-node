//! RP-RECORD: what a run was, in our words; and what the project said, marked
//! as the project's.
use crate::{
    cage::{End, Ran},
    input::Input,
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
    without_colours(&String::from_utf8_lossy(raw))
        .chars()
        .filter(|&c| c == '\n' || c == '\t' || !(c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')))
        .collect()
}
/// `ESC [ ... letter` is colour or movement for a terminal, no word.
fn without_colours(s: &str) -> String {
    let mut parts = s.split("\u{1b}[");
    let mut out = parts.next().unwrap_or_default().to_string();
    for p in parts {
        let end = p.char_indices().take(20).find(|(_, c)| !matches!(c, '0'..='9' | ';' | '?'));
        out.push_str(match end {
            Some((at, c)) if ('@'..='~').contains(&c) => &p[at + 1..],
            _ => p,
        });
    }
    out
}
/// node's own report says that no test ran, and no other of its reports in this
/// log says something else. The command itself ends without an error then.
pub fn none_ran(log: &[u8]) -> bool {
    let mut counts = plain(log).lines().filter_map(|l| l.trim().strip_prefix("\u{2139} tests ").or(l.trim().strip_prefix("# tests ")).and_then(|n| n.parse::<u64>().ok())).collect::<Vec<_>>();
    counts.dedup();
    counts == [0]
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
    json!({"v": "aegis-pool-record/v1", "ask_id": i.ask_id, "input_sha256": i.input_sha256, "kind": i.kind, "runner_version": VERSION, "outcome": null, "reason": null,
        "exit_code": null, "limit": null, "tests": null, "tests_seen": null, "tests_ok": null, "log_tail": "", "log_sha256": null, "log_bytes": 0, "started_at_ms": started_at_ms, "took_ms": took_ms, "machine": "aegis-labs"})
}
/// PJ-RECORD: what the kind `node-project/1` says besides. What was not reached
/// is none.
#[derive(Debug, Default, Clone)]
pub struct Project {
    /// The text of the project's own command, when it has one.
    pub own: Option<String>,
    pub scripts_set_back: Option<bool>,
    pub parts_changed: Option<bool>,
    pub parts: Option<usize>,
    pub parts_unbuilt: Option<usize>,
    pub known: bool,
}
impl Project {
    pub fn add(&self, v: &mut Value) {
        v["command"] = json!(self.known.then_some(if self.own.is_some() { "npm test" } else { "node --test" }));
        v["command_text"] = json!(self.own.as_ref().map(|t| start_of(&plain(t.as_bytes()), 200).to_string()));
        v["scripts_set_back"] = json!(self.scripts_set_back);
        v["parts_changed"] = json!(self.parts_changed);
        v["parts"] = json!(self.parts);
        v["parts_unbuilt"] = json!(self.parts_unbuilt);
    }
}
pub fn stopped(i: &Input, s: Stop, started_at_ms: u64, took_ms: u64) -> Value {
    let mut v = base(i, started_at_ms, took_ms);
    v["outcome"] = json!(if s.machine() { "MACHINE_FAILED" } else { "NOT_STARTED" });
    v["reason"] = json!(s.word());
    v
}
/// `found`: None when the project reports its tests in a way of its own.
pub fn ran(i: &Input, r: &Ran, found: Option<&[(String, bool)]>, started_at_ms: u64, took_ms: u64) -> Value {
    let mut v = base(i, started_at_ms, took_ms);
    let forge = i.kind == crate::input::KIND_FOUNDRY;
    let report = if forge && matches!(r.end, End::Exit(_)) && r.log_bytes == r.out.len() as u64 {
        r.stdout.as_deref().and_then(forge_tests)
    } else { None };
    let found = if forge { report.as_deref() } else { found };
    let (outcome, code, limit) = match &r.end {
        // A contradictory or unreadable success is a report error. No usable exit code.
        End::Exit(0) if forge && found.is_none_or(|rows| rows.iter().any(|(_, ok)| !ok)) => ("ENDED_ERROR", None, None),
        End::Exit(0) if found.map_or_else(|| none_ran(&r.out), <[_]>::is_empty) => ("NO_TESTS", Some(0), None),
        End::Exit(0) => ("ENDED_OK", Some(0), None),
        End::Exit(n) => ("ENDED_ERROR", Some(*n), None),
        End::Signal => ("ENDED_ERROR", None, None),
        End::Limit(l) => ("STOPPED_AT_LIMIT", None, Some(*l)),
        End::NoCage => return stopped(i, Stop::CageFailed, started_at_ms, took_ms),
    };
    v["outcome"] = json!(outcome);
    v["exit_code"] = json!(code);
    v["limit"] = json!(limit);
    if let Some(found) = found.filter(|f| !f.is_empty()) {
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

/// Count only completed Forge tests. Ignore unrelated report fields, never
/// accept a prefix, a partial log, or an unknown test state as a clean run.
fn forge_tests(raw: &[u8]) -> Option<Vec<(String, bool)>> {
    if raw.trim_ascii() == b"Nothing to compile" {
        return Some(Vec::new());
    }
    // Bound the tree allocated by serde_json independently of the cage's log cap.
    if raw.len() > 4 * 1024 * 1024 {
        return None;
    }
    let report: Value = serde_json::from_slice(raw).ok()?;
    let mut found = Vec::new();
    for (suite, body) in report.as_object()? {
        for (test, row) in body.get("test_results")?.as_object()? {
            let ok = match row.get("status")?.as_str()? {
                "Success" => true,
                "Failure" => false,
                "Skipped" => continue,
                _ => return None,
            };
            let name = format!("{} · {}", start_of(test, MAX_NAME), start_of(suite, MAX_NAME));
            found.push((start_of(&plain(name.as_bytes()), MAX_NAME).to_owned(), ok));
        }
    }
    Some(found)
}

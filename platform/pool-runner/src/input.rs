//! RP-INPUT: the text that was handed in, its hash, and the one diff in it.
use crate::Stop;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const MAX_TEXT: usize = 32 * 1024;
pub const MAX_FILES: usize = 64;
/// `node --test`, and nothing else.
pub const KIND: &str = "node-test/1";
/// The project's own test command, with the parts of its lock file.
pub const KIND_PROJECT: &str = "node-project/1";
/// The same project as it is, without any change: asked by the Hub alone.
pub const KIND_BASE: &str = "node-project-base/1";
pub const KIND_FOUNDRY: &str = "foundry-test/1";

pub fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b).iter().map(|v| format!("{v:02x}")).collect()
}
fn hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
fn name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 100 && s != "." && s != ".." && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}
/// `owner/name` on GitHub, and nothing that could be read as another address.
pub fn repository(s: &str) -> bool {
    matches!(s.split_once('/'), Some((o, n)) if name(o) && name(n))
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    pub ask_id: String,
    pub kind: String,
    pub repository: String,
    pub commit: String,
    pub text: String,
    pub input_sha256: String,
}
pub fn input_sha256(repository: &str, commit: &str, text: &str) -> String {
    // Only plain signs stand in it, so JSON.stringify writes the same bytes.
    let line = json!(["aegis-pool-input/v1", repository, commit, sha256_hex(text.as_bytes())]);
    sha256_hex(line.to_string().as_bytes())
}
impl Input {
    /// The project's own command, with a change or without.
    pub fn project(&self) -> bool {
        matches!(self.kind.as_str(), KIND_PROJECT | KIND_BASE)
    }
    /// What the starter hands over. A wrong form or hash is no run at all.
    pub fn parse(raw: &[u8]) -> Option<Self> {
        if raw.len() > 8 * MAX_TEXT {
            return None;
        }
        let v: Value = serde_json::from_slice(raw).ok()?;
        let o = v.as_object()?;
        if o.len() != 6 {
            return None;
        }
        let s = |k: &str| o.get(k)?.as_str().map(str::to_string);
        let (ask_id, kind) = (s("ask_id")?, s("kind")?);
        let i = Input { ask_id, kind, repository: s("repository")?, commit: s("commit")?, text: s("text")?, input_sha256: s("input_sha256")? };
        let ask = !i.ask_id.is_empty() && i.ask_id.len() <= 96 && i.ask_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
        (ask && matches!(i.kind.as_str(), KIND | KIND_PROJECT | KIND_BASE | KIND_FOUNDRY) && i.text.is_empty() == (i.kind == KIND_BASE) && repository(&i.repository) && hex(&i.commit, 40) && i.text.len() <= MAX_TEXT
            && i.input_sha256 == input_sha256(&i.repository, &i.commit, &i.text))
        .then_some(i)
    }
}

/// A path of the repository: every printable name. The cage is the wall, not
/// the name; here it only has to stay inside.
pub fn tree_path(p: &str) -> bool {
    !p.is_empty() && p.len() <= 1000 && !p.chars().any(char::is_control)
        && p.split('/').all(|x| !x.is_empty() && x.len() <= 255 && x != "." && x != ".." && !x.eq_ignore_ascii_case(".git"))
}
/// Whether a link at `at` leads to something inside the project, read as it is
/// written. Over other links it may lead elsewhere: so the runner follows none.
pub fn leads_inside(at: &str, target: &str) -> bool {
    let mut deep = at.split('/').count() - 1;
    !target.is_empty() && target.len() <= 1000 && !target.starts_with('/') && !target.chars().any(char::is_control)
        && target.split('/').all(|x| match x {
            "" | "." => true,
            ".." => deep.checked_sub(1).map(|d| deep = d).is_some(),
            _ => {
                deep += 1;
                true
            }
        })
}
/// A path that a diff names. Few signs: git writes others in its own way.
pub fn path(p: &str) -> bool {
    !p.is_empty() && p.len() <= 200
        && p.split('/').all(|x| !x.is_empty() && x != "." && x != ".." && !x.eq_ignore_ascii_case(".git"))
        && p.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'@' | b'/'))
}

/// From the first line that begins with `diff --git ` to the first line that
/// is only three backquotes, or to the end. Inside a diff every line has a
/// sign before it, so a bare fence never belongs to it.
pub fn diff(text: &str) -> Result<String, Stop> {
    let mut out = String::new();
    let mut files = 0;
    // A text that came over Windows has its own ends on every line. Where only
    // the file has them, they belong to it.
    let windows = text.contains("\r\n") && text.split_inclusive('\n').all(|l| !l.ends_with('\n') || l.ends_with("\r\n"));
    for line in text.split_terminator('\n') {
        let line = if windows { line.strip_suffix('\r').unwrap_or(line) } else { line };
        if out.is_empty() && !line.starts_with("diff --git ") {
            continue;
        }
        if line.trim_end() == "```" {
            break;
        }
        if let Some(rest) = line.strip_prefix("diff --git ") {
            files += 1;
            let (a, b) = rest.split_once(' ').ok_or(Stop::Path)?;
            let ok = |x: &str, side: &str| x.strip_prefix(side).is_some_and(path);
            if !ok(a, "a/") || !ok(b, "b/") {
                return Err(Stop::Path);
            }
        }
        // Outside of a hunk these are git's own words; inside a hunk a line
        // begins with a sign, so a program's text can not be mistaken for one.
        if line.starts_with("GIT binary patch") || line.starts_with("Binary files ") {
            return Err(Stop::Binary);
        }
        for m in ["new file mode ", "new mode ", "old mode ", "deleted file mode "] {
            if let Some(mode) = line.strip_prefix(m) {
                if !matches!(mode.trim_end(), "100644" | "100755") {
                    return Err(Stop::Link);
                }
            }
        }
        for w in ["rename from ", "rename to ", "copy from ", "copy to "] {
            if line.strip_prefix(w).is_some_and(|p| !path(p.trim_end())) {
                return Err(Stop::Path);
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    if out.is_empty() {
        return Err(Stop::NoDiff);
    }
    if files > MAX_FILES {
        return Err(Stop::TooManyFiles);
    }
    Ok(out)
}
/// The same diff without the empty lines that stand behind the last hunk of a
/// file: git would count them as lines of it when it counts by itself.
pub fn without_empty_ends(diff: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for line in diff.split_terminator('\n') {
        if line.starts_with("diff --git ") {
            while out.last().is_some_and(|l| l.is_empty()) {
                out.pop();
            }
        }
        out.push(line);
    }
    while out.last().is_some_and(|l| l.is_empty()) {
        out.pop();
    }
    out.join("\n") + "\n"
}

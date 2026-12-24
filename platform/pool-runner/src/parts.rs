//! PJ-KIND to PJ-SCRIPTS: the project's own test command, and the parts of
//! others that it needs, by its lock file. We fetch and compare hashes; npm
//! lays them out, and it runs inside the cage like all the rest.
use crate::Stop;
use serde_json::Value;
use sha2::{Digest, Sha512};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const REGISTRY: &str = "https://registry.npmjs.org/";
pub const MAX_PARTS: usize = 3_000;
pub const MAX_BYTES: u64 = 500 << 20;
const MAX_ONE: u64 = 60 << 20;
/// So many at once, so that what can come before it is counted fits on the disk.
const AT_ONCE: usize = 30;
/// npm comes with node; its folder lies at /run/pool/node in the cage.
pub const PATH: &str = "PATH=/run/pool/node/bin:/usr/bin:/bin";
pub const QUIET: [&str; 3] = ["npm_config_update_notifier=false", "npm_config_audit=false", "npm_config_fund=false"];
/// The store is the cage's /tmp/parts. What stands on the line is stronger than
/// an .npmrc of the project.
pub const LAY: [&str; 6] = ["npm", "ci", "--offline", "--no-progress", "--cache=/tmp/parts", "--ignore-scripts"];

/// A file at the root of the project, or None when there is none. The project
/// or the change may have made a link or a folder of it: that is none.
pub fn text(root: &Path, name: &str) -> Result<Option<Vec<u8>>, Stop> {
    let at = root.join(name);
    if !fs::symlink_metadata(&at).is_ok_and(|m| m.is_file()) {
        return Ok(None);
    }
    let mut raw = Vec::new();
    let f = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(&at).map_err(|_| Stop::CageFailed)?;
    f.take(30 << 20).read_to_end(&mut raw).map_err(|_| Stop::CageFailed)?;
    Ok(Some(raw))
}
fn write(root: &Path, name: &str, data: &[u8]) -> Result<(), Stop> {
    let at = root.join(name);
    match fs::symlink_metadata(&at) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(&at).map_err(|_| Stop::CageFailed)?,
        Ok(_) => fs::remove_file(&at).map_err(|_| Stop::CageFailed)?,
        Err(_) => {}
    }
    let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&at).map_err(|_| Stop::CageFailed)?;
    f.write_all(data).map_err(|_| Stop::CageFailed)?;
    fs::set_permissions(&at, fs::Permissions::from_mode(0o666)).map_err(|_| Stop::CageFailed)
}

/// What the base commit says about its own tests, read before the change.
#[derive(Debug, Clone, PartialEq)]
pub struct Own {
    scripts: Value,
    npmrc: Option<Vec<u8>>,
    lock: Option<Vec<u8>>,
}
impl Own {
    /// None: the base names no test command, and `node --test` runs.
    pub fn of(base: &Path) -> Result<Option<Self>, Stop> {
        let scripts = text(base, "package.json")?.and_then(|r| serde_json::from_slice::<Value>(&r).ok()).and_then(|v| v.get("scripts").cloned());
        let own = scripts.filter(|s| s.as_object().is_some_and(|o| o.values().all(Value::is_string)) && s["test"].as_str().is_some_and(|t| !t.trim().is_empty()));
        let Some(scripts) = own else { return Ok(None) };
        Ok(Some(Own { scripts, npmrc: text(base, ".npmrc")?, lock: lock(base)? }))
    }
    pub fn text(&self) -> &str {
        self.scripts["test"].as_str().unwrap_or_default()
    }
    /// After the change: what decides how the tests are called is again that of
    /// the base. True when the change had touched it.
    pub fn set_back(&self, root: &Path) -> Result<bool, Stop> {
        let mut touched = false;
        if text(root, ".npmrc")? != self.npmrc || self.npmrc.is_none() && fs::symlink_metadata(root.join(".npmrc")).is_ok() {
            touched = true;
            write(root, ".npmrc", self.npmrc.as_deref().unwrap_or_default())?;
        }
        // npm would read through a link: gone, and npm says that there is none.
        let at = root.join("package.json");
        if fs::symlink_metadata(&at).is_ok_and(|m| m.file_type().is_symlink()) {
            fs::remove_file(&at).map_err(|_| Stop::CageFailed)?;
            touched = true;
        }
        // One that can not be read any more is the change's fault: npm says so.
        if let Some(Value::Object(mut now)) = text(root, "package.json")?.and_then(|r| serde_json::from_slice(&r).ok()) {
            if now.get("scripts") != Some(&self.scripts) {
                touched = true;
                now.insert("scripts".into(), self.scripts.clone());
                write(root, "package.json", serde_json::to_string_pretty(&now).map_err(|_| Stop::CageFailed)?.as_bytes())?;
            }
        }
        Ok(touched)
    }
    pub fn other_parts(&self, root: &Path) -> Result<bool, Stop> {
        Ok(lock(root)? != self.lock)
    }
    /// The project's own way to its tests. What stands before them may fail:
    /// the tests are asked all the same.
    pub fn command(&self) -> String {
        let has = |n: &str| self.scripts.get(n).is_some();
        let mut c = String::new();
        for n in ["prepare", "build"] {
            if has(n) {
                c += &format!("npm run {n}; ");
            }
        }
        c + "exec npm test"
    }
}
/// npm itself takes the first of the two.
fn lock(root: &Path) -> Result<Option<Vec<u8>>, Stop> {
    Ok(match text(root, "npm-shrinkwrap.json")? {
        Some(l) => Some(l),
        None => text(root, "package-lock.json")?,
    })
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct List {
    /// SHA-512 in hex, and where it lies.
    pub parts: BTreeMap<String, String>,
    pub unbuilt: usize,
}
/// None: the project names no parts and has no lock file.
pub fn list(root: &Path) -> Result<Option<List>, Stop> {
    let Some(raw) = lock(root)? else {
        let p = text(root, "package.json")?.and_then(|r| serde_json::from_slice::<Value>(&r).ok()).unwrap_or_default();
        let named = ["dependencies", "devDependencies", "optionalDependencies", "workspaces"].iter().any(|k| match p.get(k) {
            Some(Value::Object(o)) => !o.is_empty(),
            Some(Value::Array(a)) => !a.is_empty(),
            _ => false,
        });
        return if named { Err(Stop::LockMissing) } else { Ok(None) };
    };
    let v: Value = serde_json::from_slice(&raw).map_err(|_| Stop::LockForm)?;
    if !matches!(v["lockfileVersion"].as_u64(), Some(2 | 3)) {
        return Err(Stop::LockForm);
    }
    let mut l = List::default();
    for (at, p) in v["packages"].as_object().ok_or(Stop::LockForm)? {
        // The project itself, a folder of it, a link to one, or a part inside another.
        if !at.contains("node_modules/") || p["link"] == true || p["inBundle"] == true {
            continue;
        }
        // One for another system is not laid out here.
        let fits = |k: &str, ours: &str| match p[k].as_array() {
            Some(a) => {
                let a: Vec<_> = a.iter().filter_map(Value::as_str).collect();
                !a.contains(&format!("!{ours}").as_str()) && (a.contains(&ours) || a.iter().all(|x| x.starts_with('!')))
            }
            None => true,
        };
        if p["optional"] == true && !(fits("os", "linux") && fits("cpu", "x64") && fits("libc", "glibc")) {
            continue;
        }
        let url = p["resolved"].as_str().filter(|u| place(u)).ok_or(Stop::PartRefused)?;
        let hash = p["integrity"].as_str().and_then(|i| i.split_ascii_whitespace().find_map(|w| w.strip_prefix("sha512-"))).and_then(hex_of).ok_or(Stop::PartRefused)?;
        l.parts.insert(hash, url.to_string());
        l.unbuilt += usize::from(p["hasInstallScript"] == true);
        if l.parts.len() > MAX_PARTS {
            return Err(Stop::PartsTooLarge);
        }
    }
    Ok(Some(l))
}
/// One host, and only signs that no program on the way reads as its own.
fn place(u: &str) -> bool {
    u.len() <= 400
        && u.strip_prefix(REGISTRY).is_some_and(|p| {
            p.ends_with(".tgz") && p.split('/').all(|x| !x.is_empty() && x != "." && x != "..") && p.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'@' | b'~' | b'/'))
        })
}
/// 64 bytes in the form of the lock file (base64) as hex.
fn hex_of(b64: &str) -> Option<String> {
    let b = b64.as_bytes();
    if b.len() != 88 || !b.ends_with(b"==") {
        return None;
    }
    let (mut out, mut hold, mut bits) = (Vec::with_capacity(64), 0u32, 0);
    for &c in &b[..86] {
        let n = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        hold = hold << 6 | u32::from(n);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((hold >> bits) as u8);
            hold &= (1 << bits) - 1;
        }
    }
    (out.len() == 64).then(|| out.iter().map(|v| format!("{v:02x}")).collect())
}

/// Brings the parts into npm's own store on the run's disk, each at the place
/// of its hash. `fresh` is a folder of ours there that the cage does not see.
pub fn fetch(l: &List, fresh: &Path, store: &Path) -> Result<(), Stop> {
    fetch_from(l, fresh, store, "=https")
}
#[doc(hidden)]
pub fn fetch_from(l: &List, fresh: &Path, store: &Path, proto: &str) -> Result<(), Stop> {
    let started = Instant::now();
    fs::create_dir(fresh).map_err(|_| Stop::CageFailed)?;
    let content = store.join("_cacache/content-v2/sha512");
    fs::create_dir(store).and_then(|_| fs::create_dir_all(&content)).map_err(|_| Stop::CageFailed)?;
    for d in [store, &store.join("_cacache"), &store.join("_cacache/content-v2"), &content] {
        open(d)?;
    }
    let all: Vec<_> = l.parts.iter().collect();
    let mut size = 0u64;
    for some in all.chunks(AT_ONCE) {
        let mut left = some.to_vec();
        for n in 0.. {
            for (hash, code) in ask(&left, fresh, proto)? {
                // Gone or never there: asking again does not bring it.
                match code.as_str() {
                    "0 200" => {}
                    c if c.starts_with("63 ") => return Err(Stop::PartsTooLarge),
                    c if [" 404", " 410", " 451", " 301", " 302", " 307", " 308"].iter().any(|x| c.ends_with(x)) => return Err(Stop::PartRefused),
                    _ => {
                        let _ = fs::remove_file(fresh.join(hash));
                    }
                }
            }
            for (hash, _) in &left {
                let at = fresh.join(hash);
                let Ok(mut f) = fs::File::open(&at) else { continue };
                size += f.metadata().map_err(|_| Stop::CageFailed)?.len();
                if size > MAX_BYTES {
                    return Err(Stop::PartsTooLarge);
                }
                let mut h = Sha512::new();
                std::io::copy(&mut f, &mut h).map_err(|_| Stop::CageFailed)?;
                if h.finalize().iter().map(|v| format!("{v:02x}")).collect::<String>() != **hash {
                    return Err(Stop::PartRefused);
                }
                let dir = content.join(&hash[..2]);
                for d in [&dir, &dir.join(&hash[2..4])] {
                    if !d.exists() {
                        fs::create_dir(d).map_err(|_| Stop::CageFailed)?;
                        open(d)?;
                    }
                }
                fs::set_permissions(&at, fs::Permissions::from_mode(0o644)).and_then(|_| fs::rename(&at, dir.join(&hash[2..4]).join(&hash[4..]))).map_err(|_| Stop::CageFailed)?;
            }
            left.retain(|(hash, _)| !content.join(&hash[..2]).join(&hash[2..4]).join(&hash[4..]).exists());
            if left.is_empty() {
                break;
            }
            if n >= 2 || started.elapsed() > Duration::from_secs(120) {
                return Err(Stop::FetchFailed);
            }
            eprintln!("pool-runner: parts, {} of {} asked again", left.len(), some.len());
            std::thread::sleep(Duration::from_millis(500));
        }
    }
    Ok(())
}
fn open(d: &Path) -> Result<(), Stop> {
    fs::set_permissions(d, fs::Permissions::from_mode(0o777)).map_err(|_| Stop::CageFailed)
}
/// curl's own code and the answer's, for each part.
fn ask(some: &[(&String, &String)], fresh: &Path, proto: &str) -> Result<Vec<(String, String)>, Stop> {
    let mut c = Command::new("/usr/bin/curl")
        .args(["--silent", "--fail", "--parallel", "--parallel-max", "30", "--proto", proto, "--max-redirs", "0", "--max-filesize"])
        .arg(MAX_ONE.to_string())
        .args(crate::fetch::PATIENCE)
        .args(["--write-out", "%{filename_effective} %{exitcode} %{http_code}\\n", "--config", "-"])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Stop::FetchFailed)?;
    // Both are signs of ours only: `place`, and hex.
    let asked: String = some.iter().map(|(hash, url)| format!("url = \"{url}\"\noutput = \"{}/{hash}\"\n", fresh.display())).collect();
    c.stdin.take().ok_or(Stop::FetchFailed)?.write_all(asked.as_bytes()).map_err(|_| Stop::FetchFailed)?;
    let said = c.wait_with_output().map_err(|_| Stop::FetchFailed)?;
    Ok(String::from_utf8_lossy(&said.stdout)
        .lines()
        .filter_map(|l| {
            let (file, code) = l.split_once(' ')?;
            Some((Path::new(file).file_name()?.to_str()?.to_string(), code.to_string()))
        })
        .collect())
}

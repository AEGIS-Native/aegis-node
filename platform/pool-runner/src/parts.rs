//! PJ-KIND to PJ-SCRIPTS: the project's own test command, and the parts of
//! others that it needs, by its lock file. We fetch and compare hashes; npm
//! lays them out, and it runs inside the cage like all the rest.
use crate::Stop;
use serde_json::{Map, Value};
use sha2::{Digest, Sha512};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const REGISTRY: &str = "https://registry.npmjs.org/";
pub const MAX_PARTS: usize = 3_000;
pub const MAX_BYTES: u64 = 500 << 20;
const MAX_ONE: u64 = 60 << 20;
/// So many at once, so that what can come before it is counted fits on the disk.
const AT_ONCE: usize = 30;
/// TIMER: a line that moves slowly has no end of its own, a hundred rounds of
/// 90 seconds would outlive the Hub's wait. For every run that fetches parts;
/// no load, one clock looked at before each round. 500 MB fit from 2 MB a second.
pub const FETCH_SECONDS: u64 = 240;
/// npm comes with node; its folder lies at /run/pool/node in the cage.
pub const PATH: &str = "PATH=/run/pool/node/bin:/usr/bin:/bin";
pub const QUIET: [&str; 3] = ["npm_config_update_notifier=false", "npm_config_audit=false", "npm_config_fund=false"];
/// The store is the cage's /tmp/parts. What stands on the line is stronger than
/// an .npmrc of the project.
pub const LAY: [&str; 6] = ["npm", "ci", "--offline", "--no-progress", "--cache=/tmp/parts", "--ignore-scripts"];

/// A file at the root of the project, or None when there is none. The project
/// or the change may have made a link or a folder of it: that is none.
pub fn text(root: &Path, name: impl AsRef<Path>) -> Result<Option<Vec<u8>>, Stop> {
    let at = root.join(name);
    if !fs::symlink_metadata(&at).is_ok_and(|m| m.is_file()) {
        return Ok(None);
    }
    let mut raw = Vec::new();
    let f = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(&at).map_err(|_| Stop::CageFailed)?;
    f.take(30 << 20).read_to_end(&mut raw).map_err(|_| Stop::CageFailed)?;
    Ok(Some(raw))
}
/// A plain file with these bytes at that place, or nothing there.
fn put(root: &Path, name: &Path, data: Option<&[u8]>) -> Result<(), Stop> {
    let at = root.join(name);
    match fs::symlink_metadata(&at) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(&at).map_err(|_| Stop::CageFailed)?,
        Ok(_) => fs::remove_file(&at).map_err(|_| Stop::CageFailed)?,
        Err(_) => {}
    }
    let Some(data) = data else { return Ok(()) };
    let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&at).map_err(|_| Stop::CageFailed)?;
    f.write_all(data).map_err(|_| Stop::CageFailed)?;
    fs::set_permissions(&at, fs::Permissions::from_mode(0o666)).map_err(|_| Stop::CageFailed)
}

/// Everything in the tree with the way to it from the root. No link is followed.
fn walk(root: &Path) -> Result<Vec<(PathBuf, fs::Metadata)>, Stop> {
    let (mut all, mut open) = (Vec::new(), vec![PathBuf::new()]);
    while let Some(dir) = open.pop() {
        for e in fs::read_dir(root.join(&dir)).map_err(|_| Stop::CageFailed)? {
            let e = e.map_err(|_| Stop::CageFailed)?;
            let (at, m) = (dir.join(e.file_name()), e.metadata().map_err(|_| Stop::CageFailed)?);
            if m.is_dir() {
                open.push(at.clone());
            }
            all.push((at, m));
        }
    }
    Ok(all)
}
fn is_foreign(at: &Path) -> bool {
    at.iter().any(|x| x.eq_ignore_ascii_case("node_modules"))
}
/// What lies in any `node_modules`: way, rights, and the hash of what it holds.
/// npm looks there first for every word of a command, and node for every part,
/// so it belongs to the base and to `npm ci`. The tree is asked and not the
/// text of the diff: git also takes a piece that has no `diff --git` line.
pub fn foreign(root: &Path) -> Result<BTreeMap<PathBuf, (u32, Vec<u8>)>, Stop> {
    let mut found = BTreeMap::new();
    for (at, m) in walk(root)?.into_iter().filter(|(at, m)| is_foreign(at) && !m.is_dir()) {
        let mut h = Sha512::new();
        if m.is_symlink() {
            h.update(fs::read_link(root.join(&at)).map_err(|_| Stop::CageFailed)?.as_os_str().as_encoded_bytes());
        } else {
            let mut f = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(root.join(&at)).map_err(|_| Stop::CageFailed)?;
            std::io::copy(&mut f, &mut h).map_err(|_| Stop::CageFailed)?;
        }
        found.insert(at, (m.mode(), h.finalize().to_vec()));
    }
    Ok(found)
}

/// What npm takes from a package.json when it looks for a command: the texts,
/// the values they may name, and under `npx` the project's own programs, which
/// come before every part of others. `__proto__` can lend any of them to
/// whoever copies the object in JavaScript.
const NAMES: [&str; 5] = ["scripts", "config", "directories", "bin", "__proto__"];
fn commands(p: &Map<String, Value>) -> Map<String, Value> {
    // With one program only, the project's name is the name of the command.
    let name = p.get("bin").is_some_and(|b| !b.is_object()).then_some("name");
    NAMES.into_iter().chain(name).filter_map(|n| Some((n.to_string(), p.get(n)?.clone()))).collect()
}
/// A file that npm or node reads as its own settings before it starts a test.
/// `.env` is one only where a command names it. The shell reads none: it is
/// not started by a person, and its home lies outside the project.
fn is_setting(at: &Path, words: &str) -> bool {
    at.file_name().and_then(|n| n.to_str()).is_some_and(|n| matches!(n, ".npmrc" | "node.config.json") || n.starts_with(".env") && words.contains(n))
}
/// npm takes a byte order mark off before it reads.
fn plain(raw: &[u8]) -> &[u8] {
    raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(raw)
}
/// What npm finds at this place, also through a link that stays in the project.
/// None: nothing that it could read there.
fn seen(root: &Path, at: &Path) -> Result<Option<Vec<u8>>, Stop> {
    let whole = fs::canonicalize(root).map_err(|_| Stop::CageFailed)?;
    match fs::canonicalize(root.join(at)).ok().and_then(|p| Some(p.strip_prefix(&whole).ok()?.to_path_buf())) {
        Some(real) => text(root, real),
        None => Ok(None),
    }
}
/// A package.json: its bytes, and what it says about commands. None there: we
/// can not read it. That does not say that npm can not.
#[derive(Debug, Clone, PartialEq)]
struct Package {
    raw: Vec<u8>,
    whole: Option<Map<String, Value>>,
}
impl Package {
    fn at(root: &Path, at: &Path) -> Result<Option<Self>, Stop> {
        Ok(seen(root, at)?.map(|raw| Package { whole: serde_json::from_slice(plain(&raw)).ok(), raw }))
    }
    fn says(&self) -> Option<Map<String, Value>> {
        self.whole.as_ref().map(commands)
    }
}
/// The folder that is at this place, by its real way from the root.
fn folder(root: &Path, at: &Path) -> Result<Option<PathBuf>, Stop> {
    let whole = fs::canonicalize(root).map_err(|_| Stop::CageFailed)?;
    Ok(fs::canonicalize(root.join(at)).ok().filter(|p| p.is_dir()).and_then(|p| Some(p.strip_prefix(&whole).ok()?.to_path_buf())))
}
/// Links to a folder of the project, each with the folder.
fn links<'a>(root: &Path, all: impl Iterator<Item = (&'a PathBuf, &'a fs::Metadata)>) -> Result<BTreeMap<PathBuf, PathBuf>, Stop> {
    let mut found = BTreeMap::new();
    for (at, _) in all.filter(|(_, m)| m.is_symlink()) {
        if let Some(to) = folder(root, at)? {
            found.insert(at.clone(), to);
        }
    }
    Ok(found)
}
fn is_package(at: &Path) -> bool {
    at.ends_with("package.json")
}
/// What the base commit says about its own tests, read before the change.
#[derive(Debug, Clone, PartialEq)]
pub struct Own {
    test: String,
    scripts: Vec<&'static str>,
    /// Of every folder: the command at the root often only calls those below.
    /// None, here and in the settings: a link that leads nowhere in the project.
    packages: BTreeMap<PathBuf, Option<Package>>,
    words: String,
    settings: BTreeMap<PathBuf, Option<Vec<u8>>>,
    /// The folders, by their real way, and the links with the folder they lead to.
    folders: BTreeSet<PathBuf>,
    links: BTreeMap<PathBuf, PathBuf>,
    lock: Option<Vec<u8>>,
}
impl Own {
    /// None: the base names no test command, and `node --test` runs.
    pub fn of(base: &Path) -> Result<Option<Self>, Stop> {
        let scripts = Package::at(base, Path::new("package.json"))?.and_then(|p| p.whole?.get("scripts").cloned());
        let own = scripts.filter(|s| s.as_object().is_some_and(|o| o.values().all(Value::is_string)) && s["test"].as_str().is_some_and(|t| !t.trim().is_empty()));
        let Some(scripts) = own else { return Ok(None) };
        let all: BTreeMap<_, _> = walk(base)?.into_iter().filter(|(at, _)| !is_foreign(at)).collect();
        let files: Vec<_> = all.iter().filter(|(_, m)| !m.is_dir()).map(|(at, _)| at).collect();
        let folders = all.iter().filter(|(_, m)| m.is_dir()).map(|(at, _)| at.clone()).chain([PathBuf::new()]).collect();
        let (mut packages, mut settings) = (BTreeMap::new(), BTreeMap::new());
        for at in files.iter().filter(|at| is_package(at)) {
            packages.insert((*at).clone(), Package::at(base, at)?);
        }
        let words: String = packages.values().flatten().filter_map(|p| p.says()?.get("scripts").map(Value::to_string)).collect();
        for at in files.iter().filter(|at| is_setting(at, &words)) {
            settings.insert((*at).clone(), seen(base, at)?);
        }
        let first = ["prepare", "build"].into_iter().filter(|n| scripts.get(n).is_some()).collect();
        Ok(Some(Own { test: scripts["test"].as_str().unwrap_or_default().into(), scripts: first, packages, words, settings, folders, links: links(base, all.iter())?, lock: lock(base)? }))
    }
    pub fn text(&self) -> &str {
        &self.test
    }
    /// After the change: what decides how the tests are called is again that of
    /// the base, in every folder. True when the change had touched it.
    pub fn set_back(&self, root: &Path) -> Result<bool, Stop> {
        let mut touched = false;
        let now: BTreeMap<_, _> = walk(root)?.into_iter().filter(|(at, _)| !is_foreign(at)).collect();
        for (at, m) in now.iter().filter(|(at, _)| is_setting(at, &self.words)) {
            let had = self.settings.get(at);
            if !m.is_dir() && had == Some(&seen(root, at)?) {
                continue;
            }
            touched = true;
            put(root, at, had.and_then(Option::as_deref))?;
        }
        // Taken away by the change, in a folder that is still there.
        for (at, had) in self.settings.iter().filter(|(at, _)| !now.contains_key(*at)) {
            let dir = at.parent().unwrap_or(Path::new(""));
            if dir == Path::new("") || now.get(dir).is_some_and(fs::Metadata::is_dir) {
                touched = true;
                put(root, at, had.as_deref())?;
            }
        }
        // A folder that the change brings has its own word on its own tests:
        // no command of the base knows the way there. Unless a link of the
        // change leads into a folder that the base had not.
        let led = links(root, now.iter())?.iter().any(|(at, to)| self.links.get(at) != Some(to) || !self.folders.contains(to));
        for (at, _) in now.iter().filter(|(at, m)| is_package(at) && !m.is_dir()) {
            let (had, is) = (self.packages.get(at), Package::at(root, at)?);
            let brought = had.is_none() && !led && !self.folders.contains(at.parent().unwrap_or(Path::new("")));
            if had == Some(&is) || brought {
                continue;
            }
            let base = had.and_then(Option::as_ref);
            let (Some(mut p), Some(says)) = (is.and_then(|p| p.whole), base.map_or(Some(Map::new()), Package::says)) else {
                // We can not read it, now or at the base. Whether npm can is
                // not left open: the base's own, whole, or none.
                touched = true;
                put(root, at, base.map(|b| b.raw.as_slice()))?;
                continue;
            };
            let is = commands(&p);
            if is == says {
                continue;
            }
            touched = true;
            for n in NAMES {
                p.shift_remove(n);
            }
            p.extend(says);
            put(root, at, Some(serde_json::to_string_pretty(&p).map_err(|_| Stop::CageFailed)?.as_bytes()))?;
        }
        Ok(touched)
    }
    pub fn other_parts(&self, root: &Path) -> Result<bool, Stop> {
        Ok(lock(root)? != self.lock)
    }
    /// The project's own way to its tests. What stands before them may fail:
    /// the tests are asked all the same.
    pub fn command(&self) -> String {
        self.scripts.iter().map(|n| format!("npm run {n}; ")).collect::<String>() + "exec npm test"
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
        let p = text(root, "package.json")?.and_then(|r| serde_json::from_slice::<Value>(plain(&r)).ok()).unwrap_or_default();
        let named = ["dependencies", "devDependencies", "optionalDependencies", "workspaces"].iter().any(|k| match p.get(k) {
            Some(Value::Object(o)) => !o.is_empty(),
            Some(Value::Array(a)) => !a.is_empty(),
            _ => false,
        });
        return if named { Err(Stop::LockMissing) } else { Ok(None) };
    };
    let v: Value = serde_json::from_slice(plain(&raw)).map_err(|_| Stop::LockForm)?;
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
    fetch_from(l, fresh, store, "=https", FETCH_SECONDS)
}
#[doc(hidden)]
pub fn fetch_from(l: &List, fresh: &Path, store: &Path, proto: &str, seconds: u64) -> Result<(), Stop> {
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
            let rest = seconds.saturating_sub(started.elapsed().as_secs());
            if rest == 0 {
                return Err(Stop::FetchFailed);
            }
            for (hash, code) in ask(&left, fresh, proto, rest.min(90))? {
                // Moved, gone or closed: the lock file's word, and asking again
                // does not change it. Only 408 and 429 ask for patience.
                let http = code.split_once(' ').and_then(|(_, c)| c.parse::<u16>().ok()).unwrap_or(0);
                match code.as_str() {
                    "0 200" => {}
                    c if c.starts_with("63 ") => return Err(Stop::PartsTooLarge),
                    _ if (300..500).contains(&http) && !matches!(http, 408 | 429) => return Err(Stop::PartRefused),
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
fn ask(some: &[(&String, &String)], fresh: &Path, proto: &str, seconds: u64) -> Result<Vec<(String, String)>, Stop> {
    let mut c = Command::new("/usr/bin/curl")
        .args(["--silent", "--fail", "--parallel", "--parallel-max", "30", "--proto", proto, "--max-redirs", "0", "--max-filesize"])
        .arg(MAX_ONE.to_string())
        .args(crate::fetch::PATIENCE)
        // Of two curl takes the last.
        .args(["--max-time", &seconds.to_string()])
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

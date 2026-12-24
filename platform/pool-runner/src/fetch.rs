//! RP-FETCH: the repository at the commit, from one host, unpacked by us.
//! Nothing of it is started here.
use crate::{input::path, Stop};
use std::{
    collections::HashSet,
    fs,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    process::{Command, Stdio},
};

pub const HOST: &str = "codeload.github.com";
pub const MAX_ARCHIVE: u64 = 100 << 20;
pub const MAX_TREE: u64 = 1 << 30;
pub const MAX_ENTRIES: usize = 100_000;

/// How long one try waits. GitHub begins within half a second, also with 70 MB
/// (seen 2026-12-24): a line that gives nothing for 12 seconds is given up.
pub const PATIENCE: [&str; 8] = ["--connect-timeout", "6", "--speed-limit", "1", "--speed-time", "12", "--max-time", "90"];
const TRIES: usize = 3;

/// The archive of the commit. No redirect is followed, so no other host can
/// be reached; https only.
pub fn archive(repository: &str, commit: &str) -> Result<Vec<u8>, Stop> {
    tries(&format!("https://{HOST}/{repository}/tar.gz/{commit}"), "=https")
}
/// Each try begins with nothing: curl's own second try would write behind what
/// the first one left in the pipe. At most 90 seconds for a try that moves,
/// so all of them end within 3 minutes.
#[doc(hidden)]
pub fn tries(url: &str, proto: &str) -> Result<Vec<u8>, Stop> {
    let started = std::time::Instant::now();
    for n in 1.. {
        match once(url, proto) {
            Err(Stop::FetchFailed) if n < TRIES && started.elapsed().as_secs() < 90 => eprintln!("pool-runner: fetch, try {n} gave nothing after {} ms", started.elapsed().as_millis()),
            other => return other,
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    Err(Stop::FetchFailed)
}
fn once(url: &str, proto: &str) -> Result<Vec<u8>, Stop> {
    let mut child = Command::new("/usr/bin/curl")
        .args(["--silent", "--fail", "--proto", proto, "--max-redirs", "0", "--write-out", "%{stderr}%{http_code}", "--max-filesize"])
        .arg(MAX_ARCHIVE.to_string())
        .args(PATIENCE)
        .arg(url)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| Stop::FetchFailed)?;
    let mut data = Vec::new();
    let read = child.stdout.take().ok_or(Stop::FetchFailed)?.take(MAX_ARCHIVE + 1).read_to_end(&mut data);
    let done = child.wait_with_output().map_err(|_| Stop::FetchFailed)?;
    if data.len() as u64 > MAX_ARCHIVE || done.status.code() == Some(63) {
        return Err(Stop::RepositoryTooLarge);
    }
    // Gone, renamed or closed: asking again does not bring it.
    if matches!(String::from_utf8_lossy(&done.stderr).trim(), "301" | "302" | "307" | "308" | "404" | "410" | "451") {
        return Err(Stop::CommitNotFound);
    }
    if read.is_err() || !done.status.success() || data.is_empty() {
        return Err(Stop::FetchFailed);
    }
    Ok(data)
}

/// Only plain files and folders, only under `to`, and only when the archive
/// says itself that it is this commit.
pub fn unpack(gz: &[u8], commit: &str, to: &Path) -> Result<(), Stop> {
    // The reader ends at the limit, whatever a small archive swells to.
    let plain = flate2::read::GzDecoder::new(gz).take(MAX_TREE + (MAX_ENTRIES as u64) * 1024);
    let mut tar = tar::Archive::new(plain);
    let mut seen = HashSet::new();
    let (mut size, mut entries, mut named) = (0u64, 0usize, false);
    for e in tar.entries().map_err(|_| Stop::FetchFailed)?.raw(true) {
        let mut e = e.map_err(|_| Stop::FetchFailed)?;
        entries += 1;
        size = size.saturating_add(e.header().size().map_err(|_| Stop::FetchFailed)?);
        if entries > MAX_ENTRIES || size > MAX_TREE {
            return Err(Stop::RepositoryTooLarge);
        }
        let kind = e.header().entry_type();
        if kind == tar::EntryType::XGlobalHeader {
            let mut s = String::new();
            e.read_to_string(&mut s).map_err(|_| Stop::FetchFailed)?;
            named = s.contains(&format!("comment={commit}\n"));
            continue;
        }
        if !matches!(kind, tar::EntryType::Regular | tar::EntryType::Directory) {
            // A link, a device, or a name too long for the plain form.
            return Err(Stop::Repository);
        }
        let raw = e.path_bytes().into_owned();
        let full = std::str::from_utf8(&raw).map_err(|_| Stop::Repository)?;
        // GitHub puts everything into one folder `name-commit/`.
        let Some((top, inside)) = full.split_once('/') else { return Err(Stop::Repository) };
        if !path(top) {
            return Err(Stop::Repository);
        }
        let inside = inside.trim_end_matches('/');
        if inside.is_empty() {
            continue;
        }
        if !path(inside) || !seen.insert(inside.to_ascii_lowercase()) {
            return Err(Stop::Repository);
        }
        let at = to.join(inside);
        if kind == tar::EntryType::Directory {
            fs::create_dir_all(&at).map_err(|_| Stop::FetchFailed)?;
            open_to_the_cage(&at, 0o777)?;
            continue;
        }
        if let Some(dir) = at.parent() {
            fs::create_dir_all(dir).map_err(|_| Stop::FetchFailed)?;
        }
        let run = e.header().mode().is_ok_and(|m| m & 0o111 != 0);
        let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&at).map_err(|_| Stop::FetchFailed)?;
        std::io::copy(&mut e, &mut f).and_then(|_| f.flush()).map_err(|_| Stop::FetchFailed)?;
        open_to_the_cage(&at, if run { 0o777 } else { 0o666 })?;
    }
    if named { Ok(()) } else { Err(Stop::CommitNotFound) }
}
fn open_to_the_cage(p: &Path, mode: u32) -> Result<(), Stop> {
    // The user of the cage exists only while it runs; the disk is its own.
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).map_err(|_| Stop::FetchFailed)
}

/// The tree as it is after the diff. Every process of the cage has ended, so
/// nobody changes it while we look. Gives back the names of its files.
pub fn look(root: &Path) -> Result<HashSet<String>, Stop> {
    let mut files = HashSet::new();
    let (mut size, mut entries) = (0u64, 0usize);
    let mut open = vec![root.to_path_buf()];
    while let Some(dir) = open.pop() {
        for e in fs::read_dir(&dir).map_err(|_| Stop::CageFailed)? {
            let at = e.map_err(|_| Stop::CageFailed)?.path();
            let inside = at.strip_prefix(root).ok().and_then(|p| p.to_str()).ok_or(Stop::Path)?;
            let m = fs::symlink_metadata(&at).map_err(|_| Stop::CageFailed)?;
            entries += 1;
            size = size.saturating_add(m.size());
            if entries > MAX_ENTRIES || size > MAX_TREE {
                return Err(Stop::RepositoryTooLarge);
            }
            if !m.is_dir() && !m.is_file() || m.is_file() && m.nlink() != 1 {
                return Err(Stop::Link);
            }
            if !path(inside) {
                return Err(Stop::Path);
            }
            if m.is_dir() {
                open.push(at);
            } else {
                files.insert(inside.to_string());
            }
        }
    }
    parts(root)?;
    Ok(files)
}
/// S1 has no network and fetches no parts: a project that names some is told so.
fn parts(root: &Path) -> Result<(), Stop> {
    let at = root.join("package.json");
    // A folder of that name is no list of parts; node will say what it thinks of it.
    if !at.is_file() {
        return Ok(());
    }
    let mut raw = Vec::new();
    fs::File::open(&at).map_err(|_| Stop::CageFailed)?.take(1 << 20).read_to_end(&mut raw).map_err(|_| Stop::CageFailed)?;
    // A broken package.json is the project's fault; its own tests will say so.
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw) else { return Ok(()) };
    let named = ["dependencies", "devDependencies", "optionalDependencies"]
        .iter()
        .any(|k| v.get(k).and_then(|d| d.as_object()).is_some_and(|d| !d.is_empty()));
    if named { Err(Stop::NeedsParts) } else { Ok(()) }
}

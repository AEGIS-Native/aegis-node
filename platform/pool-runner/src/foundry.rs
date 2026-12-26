//! RP-FOUNDRY. Only image-owned tools, inside the existing pool cage.
use crate::{cage, Stop};
use sha2::{Digest, Sha256};
use std::{fs, io, os::unix::fs::{MetadataExt, PermissionsExt}, path::Path};

const TOOLS: &str = "/usr/lib/pool";
const FORGE: &str = "/usr/lib/pool/forge";
const SOLC: &str = "/usr/lib/pool/solc";

fn trusted(path: &Path) -> io::Result<fs::File> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    fs::File::open(path)
}

fn verify() -> io::Result<()> {
    let dir = fs::symlink_metadata(TOOLS)?;
    if !dir.is_dir() || dir.uid() != 0 || dir.mode() & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let pins = io::read_to_string(trusted(&Path::new(TOOLS).join("foundry.sha256"))?)?;
    let mut rows = pins.lines();
    for tool in [FORGE, SOLC] {
        let path = Path::new(tool);
        let mut file = trusted(path)?;
        let mut hash = Sha256::new();
        io::copy(&mut file, &mut hash)?;
        let expected = format!("{:x}  {}", hash.finalize(), path.file_name().unwrap().to_string_lossy());
        if rows.next() != Some(expected.as_str()) || file.metadata()?.mode() & 0o001 == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    if rows.next().is_some() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

// Forge 1.11 ignores FOUNDRY_FFI=false when the project enables ffi.
// Ask the pinned tool to resolve profiles, then compare its effective settings
// again with the read-only override. Never edit or parse the project's TOML.
fn config(seen: &cage::Seen<'_>, json: bool) -> Result<Vec<u8>, Stop> {
    let mut args = command("config");
    if json { args.push("--json"); }
    let r = cage::report(seen, &args, cage::Clock { seconds: cage::OUR_SECONDS, every: cage::LIVE_EVERY, live: &mut |_| {} })?;
    if r.end != cage::End::Exit(0) || r.log_bytes != r.out.len() as u64 {
        return Err(Stop::Path);
    }
    r.stdout.ok_or(Stop::CageFailed)
}

fn effective(seen: &cage::Seen<'_>) -> Result<serde_json::Value, Stop> {
    serde_json::from_slice(&config(seen, true)?).map_err(|_| Stop::Path)
}

fn command(action: &'static str) -> Vec<&'static str> {
    vec!["FOUNDRY_FFI=false", "FOUNDRY_OFFLINE=true", "FOUNDRY_ALLOW_FAILURE=false",
        FORGE, action, "--root", cage::WORK, "--offline", "--use", SOLC, "--no-cache",
        "--out", "/tmp/forge-out"]
}

pub fn run(disk: &cage::Disk, clock: cage::Clock<'_>) -> Result<cage::Ran, Stop> {
    verify().map_err(|_| cage::failed("Foundry image pins"))?;
    let seen = cage::Seen { disk, files: &[] };
    for tool in [FORGE, SOLC] {
        if cage::run(&seen, &[tool, "--version"], 512, &[])?.end != cage::End::Exit(0) {
            return Err(cage::failed("Foundry tools in cage"));
        }
    }
    let mut cfg = effective(&seen)?;
    let path = disk.dir.join("offline.toml");
    let bindings = [(path.as_path(), "/run/pool/work/foundry.toml")];
    let seen = if cfg["ffi"].as_bool().ok_or(Stop::Path)? {
        let text = String::from_utf8(config(&seen, false)?).map_err(|_| Stop::Path)?;
        let safe = text.replacen("\nffi = true\n", "\nffi = false\n", 1);
        let mut file = fs::File::create_new(&path).map_err(|_| Stop::CageFailed)?;
        io::Write::write_all(&mut file, safe.as_bytes()).map_err(|_| Stop::CageFailed)?;
        file.set_permissions(fs::Permissions::from_mode(0o444)).map_err(|_| Stop::CageFailed)?;
        let locked = cage::Seen { disk, files: &bindings };
        cfg["ffi"] = false.into();
        if effective(&locked)? != cfg { return Err(Stop::Path); }
        locked
    } else { seen };
    let mut args = command("test");
    args.push("--json");
    cage::report(&seen, &args, clock)
}

/// Snapshot the base settings before applying the diff. Never follow project links.
pub fn settings(root: &Path) -> Result<Vec<Option<Vec<u8>>>, Stop> {
    ["foundry.toml", "remappings.txt", ".env"].iter().map(|name| {
        let path = root.join(name);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Ok(m) if m.is_file() && m.nlink() == 1 && m.len() <= 128 * 1024 =>
                fs::read(path).map(Some).map_err(|_| Stop::Path),
            _ => Err(Stop::Path),
        }
    }).collect()
}

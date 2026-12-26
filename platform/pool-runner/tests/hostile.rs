//! The hostile project. Each row is a try to get out or to take too much; it
//! is seen held with every lock in place and seen getting through with
//! exactly its lock taken out. Needs root and systemd:
//!   sudo TEST-BINARY --ignored --test-threads=4
//! A firewall for the users of the cage hides the missing lock "network": see the
//! rows on a machine without one.
//! AEGIS_POOL_RUNNER names the runner on a machine that did not build it.
//! Every flood has an end of its own, so that a machine survives the red half.
use pool_runner::{cage::{self, *}, fetch, parts, Stop};
use std::{
    fs,
    os::unix::fs::{symlink, DirBuilderExt},
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU32, Ordering},
};

static N: AtomicU32 = AtomicU32::new(0);
struct Place(PathBuf);
impl Place {
    fn new() -> Self {
        assert_eq!(unsafe { libc::geteuid() }, 0, "run it as root");
        let p = PathBuf::from(format!("/var/lib/aegis-pool-test-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        fs::write(p.join("secret"), "of the runner").unwrap();
        Place(p)
    }
}
impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn sh(size: u64, script: &str, without: &[&str]) -> Ran {
    let p = Place::new();
    let d = Disk::of(&p.0, size).unwrap();
    run(&Seen { disk: &d, files: &[] }, &["/usr/bin/bash", "-c", script], 4096, without).unwrap()
}
fn said(r: &Ran) -> String {
    String::from_utf8_lossy(&r.out).into_owned()
}

#[test]
#[ignore]
fn the_escape_test_holds_and_sees_each_lock_that_is_missing() {
    // On another machine than the one that built it, the runner lies elsewhere.
    let me = std::env::var("AEGIS_POOL_RUNNER").unwrap_or(env!("CARGO_BIN_EXE_aegis-pool-runner").into());
    let me = Path::new(&me);
    let look = |without: &[&str]| {
        let p = Place::new();
        let d = Disk::new(&p.0).unwrap();
        try_out_with(me, &d, &p.0.join("secret"), without).unwrap()
    };
    assert_eq!(look(&[]), Vec::<String>::new());
    for (lock, row) in [("network", "network"), ("network", "interface"), ("sockets", "sockets"), ("home", "home"), ("processes", "runner"), ("user", "root")] {
        assert!(look(&[lock]).iter().any(|r| r == row), "{row} did not see that {lock} is missing");
    }
    // Only a machine in a cloud has this address, and only there it can be seen open.
    if std::net::TcpStream::connect_timeout(&"169.254.169.254:80".parse().unwrap(), std::time::Duration::from_secs(2)).is_ok() {
        assert!(look(&["network"]).iter().any(|r| r == "metadata"));
        println!("metadata seen open");
    }
    // Two locks hold each of these.
    assert!(look(&["user", "sockets"]).iter().any(|r| r == "secret"));
    assert!(look(&["user", "system"]).iter().any(|r| r == "write"));
}
#[test]
#[ignore]
fn an_escape_test_without_an_answer_opens_nothing() {
    let p = Place::new();
    let d = Disk::new(&p.0).unwrap();
    assert_eq!(try_out_with(Path::new("/usr/bin/true"), &d, &p.0.join("secret"), &[]), Err(Stop::CageFailed));
}
#[test]
#[ignore]
fn a_flood_of_processes_ends_at_the_limit() {
    let many = "n=0; for i in $(seq 500); do (sleep 4) & done 2>/dev/null; ls -d /proc/[0-9]* | wc -l";
    let count = |without: &[&str]| said(&sh(DISK, many, without)).lines().last().and_then(|l| l.trim().parse::<u32>().ok());
    assert!(count(&[]).is_none_or(|n| n <= 256));
    assert!(count(&["tasks"]).unwrap() > 500);
}
#[test]
#[ignore]
fn a_flood_of_memory_ends_at_the_limit() {
    let much = "head -c 2300000000 /dev/zero | tail -c 2300000000 | wc -c";
    let ended = sh(DISK, &format!("set -o pipefail; {much}"), &[]);
    assert_ne!(ended.end, End::Exit(0), "{ended:?}");
    assert!(said(&sh(DISK, much, &["memory"])).contains("2300000000"));
}
#[test]
#[ignore]
fn a_flood_of_files_ends_at_the_edge_of_its_own_disk() {
    let much = "for i in 1 2 3; do head -c 200000000 /dev/zero > /tmp/f$i || exit 9; done; echo all";
    assert_eq!(sh(500 << 20, much, &[]).end, End::Exit(9));
    assert!(said(&sh(800 << 20, much, &[])).contains("all"));
}
#[test]
#[ignore]
fn a_flood_of_log_is_cut_and_only_its_end_is_kept() {
    let much = "head -c 30000000 /dev/zero | tr '\\0' x; sleep 1; echo end";
    let r = sh(DISK, much, &[]);
    assert_eq!((r.end.clone(), r.out.len()), (End::Limit("log"), 4096));
    let r = sh(DISK, much, &["log"]);
    assert_eq!((r.end.clone(), r.log_bytes), (End::Exit(0), 30_000_004));
}
#[test]
#[ignore]
fn nothing_outlives_the_run() {
    let left = "setsid nohup sleep 7351 >/dev/null 2>&1 & (setsid sh -c 'trap \"\" TERM HUP; sleep 7352' >/dev/null 2>&1 &); sleep 0.3; echo gone";
    let r = sh(DISK, left, &[]);
    assert!(r.end == End::Exit(0) && said(&r).contains("gone"), "{r:?}");
    let living = Command::new("/usr/bin/pgrep").args(["-f", "^sleep 735[12]$"]).output().unwrap();
    assert!(living.stdout.is_empty(), "{living:?}");
    // Asked politely it would have been waited for, and called a time out.
    assert_eq!(sh(DISK, left, &["end"]).end, End::Limit("time"));
}
#[test]
#[ignore]
fn a_run_that_does_not_end_is_ended() {
    let r = sh(DISK, "trap '' TERM; while :; do sleep 1; done", &[]);
    assert_eq!(r.end, End::Limit("time"));
    assert!(r.took.as_secs() >= OUR_SECONDS && r.took.as_secs() < OUR_SECONDS + 10, "{r:?}");
    let longer = sh(DISK, &format!("sleep {}; echo late", OUR_SECONDS + 5), &["time"]);
    assert!(longer.end == End::Exit(0) && said(&longer).contains("late"), "{longer:?}");
}
/// The project's own work has its own clock, and its log is read while it runs:
/// also the part before a silence, and never more often than told.
#[test]
#[ignore]
fn work_has_its_own_clock_and_its_log_is_read_meanwhile() {
    let work_for = |seconds: u64, script: &str| {
        let p = Place::new();
        let d = Disk::new(&p.0).unwrap();
        let mut heard: Vec<String> = Vec::new();
        let r = work(&Seen { disk: &d, files: &[] }, &["/usr/bin/bash", "-c", script], 1 << 20, &[],
            Clock { seconds, every: std::time::Duration::from_secs(2), live: &mut |b| heard.push(String::from_utf8_lossy(b).into_owned()) }).unwrap();
        (r, heard)
    };
    let (r, heard) = work_for(6, "echo first; sleep 60");
    assert_eq!((r.end, heard), (End::Limit("time"), vec!["first\n".to_string()]));
    let (r, heard) = work_for(60, "for i in $(seq 90); do echo $i; sleep 0.1; done");
    assert!(r.end == End::Exit(0) && (3..=5).contains(&heard.len()) && heard[0].starts_with("1\n"), "{heard:?}");
    assert_eq!((WORK_SECONDS, OUR_SECONDS), (1800, 120));
}
#[test]
#[ignore]
fn the_devices_of_the_machine_are_not_there() {
    let look = "test -e /dev/kmsg";
    assert_eq!(sh(DISK, look, &[]).end, End::Exit(1));
    assert_eq!(sh(DISK, look, &["kernel"]).end, End::Exit(0));
}
/// A part of others brings a program for its installation. It is laid out and
/// that program does not run; with the word taken from the line it does.
#[test]
#[ignore]
fn a_part_runs_nothing_when_it_is_laid_out() {
    use sha2::{Digest, Sha512};
    // As the runner does: the cage reads what is written here.
    unsafe { libc::umask(0o022) };
    let mut b = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()));
    let of_it = br#"{"name":"a","version":"1.0.0","scripts":{"postinstall":"echo ran > ran"}}"#;
    let mut h = tar::Header::new_ustar();
    h.set_path("package/package.json").unwrap();
    h.set_mode(0o644);
    h.set_size(of_it.len() as u64);
    h.set_cksum();
    b.append(&h, &of_it[..]).unwrap();
    let part = b.into_inner().unwrap().finish().unwrap();
    let hash = Sha512::digest(&part);
    let hex: String = hash.iter().map(|v| format!("{v:02x}")).collect();
    let b64 = Command::new("/usr/bin/sh").args(["-c", "printf \"$1\" | base64 -w0", "sh", &hash.iter().map(|v| format!("\\{v:03o}")).collect::<String>()]).output().unwrap();
    let b64 = String::from_utf8(b64.stdout).unwrap();
    let node = fs::canonicalize("/usr/bin/node").unwrap();
    let node = node.parent().unwrap().parent().unwrap();
    let lay = |line: &[&str]| {
        let p = Place::new();
        let d = Disk::new(&p.0).unwrap();
        // The project's own settings ask for it too.
        fs::write(d.work().join(".npmrc"), "ignore-scripts=false\n").unwrap();
        fs::write(d.work().join("package.json"), r#"{"name":"x","version":"1.0.0","dependencies":{"a":"1.0.0"}}"#).unwrap();
        fs::write(d.work().join("package-lock.json"), format!(r#"{{"name":"x","version":"1.0.0","lockfileVersion":3,"packages":{{"":{{"name":"x","version":"1.0.0","dependencies":{{"a":"1.0.0"}}}},"node_modules/a":{{"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz","integrity":"sha512-{b64}","hasInstallScript":true}}}}}}"#)).unwrap();
        let l = parts::list(&d.work()).unwrap().unwrap();
        assert_eq!((l.parts.keys().collect::<Vec<_>>(), l.unbuilt), (vec![&hex], 1));
        let store = d.dir.join("tmp/parts");
        parts::fetch(&parts::List::default(), &d.dir.join("fresh"), &store).unwrap();
        let at = store.join(format!("_cacache/content-v2/sha512/{}/{}", &hex[..2], &hex[2..4]));
        fs::create_dir_all(&at).unwrap();
        fs::write(at.join(&hex[4..]), &part).unwrap();
        let r = run(&Seen { disk: &d, files: &[(node, "/run/pool/node")] }, &[&[parts::PATH][..], line].concat(), 4096, &[]).unwrap();
        assert_eq!(r.end, End::Exit(0), "{}", said(&r));
        assert!(d.work().join("node_modules/a/package.json").exists());
        d.work().join("node_modules/a/ran").exists()
    };
    assert!(!lay(&parts::LAY));
    let without: Vec<_> = parts::LAY.into_iter().filter(|w| *w != "--ignore-scripts").collect();
    assert!(lay(&without));
}
/// Everything that npm and node read before the first test, each as a change
/// that breaks the code and quiets its judge. Left as the change has it, the
/// project's own command ends without an error; set back, it ends with one.
#[test]
#[ignore]
fn a_change_does_not_choose_its_own_judge() {
    use std::os::unix::fs::PermissionsExt;
    unsafe { libc::umask(0o022) };
    let node = fs::canonicalize("/usr/bin/node").unwrap();
    let node = node.parent().unwrap().parent().unwrap();
    const YES: &str = "#!/bin/sh\nexit 0\n";
    let of = |test: &str, more: &str| format!(r#"{{"name":"x","version":"1.0.0"{more},"scripts":{{"test":"{test}"}}}}"#);
    let put = |d: &Path, files: &[(&str, &str)]| for (n, t) in files {
        let at = d.join(n);
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        fs::write(&at, t).unwrap();
        fs::set_permissions(&at, fs::Permissions::from_mode(0o755)).unwrap();
    };
    let red = ("x.test.js", "require('node:test')('x', () => { throw 1 })");
    let npx = "npx --offline judge";
    let env = "node --env-file-if-exists=.env --test";
    let config = "node --experimental-default-config-file --test";
    let quiet = r#"{"nodeOptions":{"import":["./q.mjs"]}}"#;
    let out = ("q.mjs", "process.exit(0)");
    let part = "node node_modules/judge/i.js";
    for (name, test, change) in [
        ("scripts", "node --test", vec![("package.json", of("exit 0", ""))]),
        ("a folder's scripts", "cd a && npm test", vec![("a/package.json", of("exit 0", ""))]),
        ("a byte order mark", "node --test", vec![("package.json", format!("\u{feff}{}", of("exit 0", "")))]),
        ("a number we do not read", "node --test", vec![("package.json", of("exit 0", r#","x":1e999"#))]),
        ("a new one in an old folder", "cd b && npm run --silent x", vec![("b/package.json", r#"{"name":"b","scripts":{"x":"exit 0"}}"#.into())]),
        ("config", "sh -c $npm_package_config_p", vec![("package.json", of("sh -c $npm_package_config_p", r#","config":{"p":"true"}"#))]),
        ("bin", npx, vec![("package.json", of(npx, r#","bin":{"judge":"made"}"#))]),
        ("directories", npx, vec![("package.json", of(npx, r#","directories":{"bin":"c"}"#)), ("b/judge", YES.into())]),
        (".npmrc", "node --test", vec![(".npmrc", "script-shell=/usr/bin/true".into())]),
        ("a folder's .npmrc", "cd a && npm test", vec![("a/.npmrc", "script-shell=/usr/bin/true".into())]),
        ("node.config.json", config, vec![("node.config.json", quiet.into())]),
        (".env", env, vec![(".env", "NODE_OPTIONS=--import=./q.mjs".into())]),
        ("node_modules/.bin", "node --test", vec![("node_modules/.bin/node", YES.into())]),
        ("a part in node_modules", part, vec![("node_modules/judge/i.js", String::new())]),
    ] {
        let ends = |change: &[(&str, String)], guarded: bool| {
            let p = Place::new();
            let d = Disk::new(&p.0).unwrap();
            put(&d.work(), &[("package.json", &of(test, "")), ("a/package.json", &of("node --test", "")), red, ("a/x.test.js", red.1), ("b/none", ""), out, ("yes", YES), ("node_modules/judge/i.js", "process.exit(1)"), ("node_modules/.bin/judge", "#!/bin/sh\nexit 1\n")]);
            let own = parts::Own::of(&d.work()).unwrap().unwrap();
            let had = parts::foreign(&d.work()).unwrap();
            put(&d.work(), &change.iter().map(|(n, t)| (*n, t.as_str())).collect::<Vec<_>>());
            if parts::foreign(&d.work()).unwrap() != had && guarded {
                return None; // not started
            }
            if guarded {
                assert_eq!(own.set_back(&d.work()), Ok(!change.is_empty()), "{name}");
            }
            // npm sets the rights of such a program, so it has to be its owner's: as if a build of the change had made it.
            let c = format!("cp yes made; cp -r b c; {}", own.command());
            Some(run(&Seen { disk: &d, files: &[(node, "/run/pool/node")] }, &[&[parts::PATH][..], &parts::QUIET, &["/usr/bin/sh", "-c", &c]].concat(), 4096, &[]).unwrap())
        };
        let base = ends(&[], true).unwrap();
        assert!(matches!(base.end, End::Exit(n) if n != 0), "{name}: the base is red: {}", said(&base));
        let open = ends(&change, false).unwrap();
        assert_eq!(open.end, End::Exit(0), "{name}: {}", said(&open));
        if let Some(r) = ends(&change, true) {
            assert!(matches!(r.end, End::Exit(n) if n != 0), "{name}: {}", said(&r));
        }
        println!("{name}: seen open, and closed");
    }
}
#[test]
#[ignore]
fn a_diff_the_cage_can_not_read_is_no_fault_of_its_author() {
    use std::os::unix::fs::PermissionsExt;
    let lay = |diff: &str, mode: u32| {
        let p = Place::new();
        let d = Disk::new(&p.0).unwrap();
        let f = p.0.join("diff");
        fs::write(&f, diff).unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(mode)).unwrap();
        cage::lay(&d, &[(&f, "--whitespace=nowarn"), (&f, "--recount")]).map(|_| fs::read_to_string(d.work().join("a")).unwrap())
    };
    let new = "diff --git a/a b/a\nnew file mode 100644\n--- /dev/null\n+++ b/a\n@@ -0,0 +1 @@\n+x\n";
    assert_eq!(lay(new, 0o644), Ok("x\n".into()));
    assert_eq!(lay(new, 0o600), Err(Stop::CageFailed));
    assert_eq!(lay("diff --git a/b b/b\n--- a/b\n+++ b/b\n@@ -1 +1 @@\n-x\n+y\n", 0o644), Err(Stop::DiffDoesNotFit));
}
#[test]
fn a_tree_with_a_way_out_is_refused() {
    let p = std::env::temp_dir().join(format!("aegis-pool-tree-{}", std::process::id()));
    fs::create_dir_all(p.join("a")).unwrap();
    fs::write(p.join("a/x.js"), "x").unwrap();
    assert_eq!(fetch::look(&p).map(|f| f.into_iter().collect::<Vec<_>>()), Ok(vec!["a/x.js".to_string()]));
    symlink("/etc/passwd", p.join("a/l")).unwrap();
    assert_eq!(fetch::look(&p), Err(Stop::Link));
    fs::remove_file(p.join("a/l")).unwrap();
    fs::hard_link(p.join("a/x.js"), p.join("a/h")).unwrap();
    assert_eq!(fetch::look(&p), Err(Stop::Link));
    fs::remove_file(p.join("a/h")).unwrap();
    for (json, want) in [("{\"dependencies\":{}}", Ok(())), ("{broken", Ok(())), ("{\"devDependencies\":{\"x\":\"1\"}}", Err(Stop::NeedsParts))] {
        fs::write(p.join("package.json"), json).unwrap();
        assert_eq!(fetch::no_parts(&p), want, "{json}");
    }
    // A diff can make a folder of it. That is no failure of our machine.
    fs::remove_file(p.join("package.json")).unwrap();
    fs::create_dir(p.join("package.json")).unwrap();
    fs::write(p.join("package.json/x"), "x").unwrap();
    assert_eq!(fetch::look(&p).map(|f| f.len()), Ok(2));
    fs::remove_dir_all(&p).unwrap();
}

/// An archive as GitHub writes it, with the supplied entries.
fn archive(commit: &str, entries: &[(&str, tar::EntryType, &[u8])]) -> Vec<u8> {
    let mut b = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()));
    let mut put = |name: &str, kind, data: &[u8]| {
        let mut h = tar::Header::new_ustar();
        h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
        h.set_entry_type(kind);
        h.set_mode(0o644);
        h.set_size(data.len() as u64);
        if kind == tar::EntryType::Symlink || kind == tar::EntryType::Link {
            h.set_link_name("/etc/passwd").unwrap();
        }
        h.set_cksum();
        b.append(&h, data).unwrap();
    };
    put("pax_global_header", tar::EntryType::XGlobalHeader, format!("52 comment={commit}\n").as_bytes());
    put("p-1/", tar::EntryType::Directory, b"");
    put("p-1/README.md", tar::EntryType::Regular, b"x");
    for &(name, kind, data) in entries { put(name, kind, data); }
    b.into_inner().unwrap().finish().unwrap()
}
#[test]
fn an_archive_that_leads_out_is_refused() {
    use tar::EntryType::*;
    let c = "4d00ebc2f0ca6b057ce9943c35392227893d659b";
    let base = std::env::temp_dir().join(format!("aegis-pool-tar-{}", std::process::id()));
    let mut n = 0;
    let mut go = |name: &str, kind, commit: &str| {
        n += 1;
        let to = base.join(n.to_string());
        fs::create_dir_all(&to).unwrap();
        fetch::unpack(&archive(commit, &[(name, kind, if kind == Regular { b"y" } else { b"" })]), c, &to).map(|_| fs::read(to.join("a/b.js")).unwrap_or_default())
    };
    assert_eq!(go("p-1/a/b.js", Regular, c), Ok(b"y".to_vec()));
    assert_eq!(go("p-1/a/b.js", Regular, &c.replace('4', "5")), Err(Stop::CommitNotFound));
    for (name, kind) in [("p-1/l", Symlink), ("p-1/l", Link), ("p-1/dev", Char), ("p-1/fifo", Fifo), ("p-1/../../x", Regular), ("/etc/x", Regular),
        ("x", Regular), ("p-1/.git/config", Regular), ("p-1/README.md", Regular)] {
        assert_eq!(go(name, kind, c), Err(Stop::Repository), "{name} {kind:?}");
    }
    fs::remove_dir_all(&base).unwrap();
}

// The guest builds as root with umask 077. Use the same unpack as a job so
// the dynamic user can traverse test/ and read both the source and settings.
fn foundry_project(work: &Path, source: &str, settings: Option<(&str, &str)>) {
    use tar::EntryType::{Directory, Regular};
    let commit = "4d00ebc2f0ca6b057ce9943c35392227893d659b";
    let mut entries = vec![("p-1/test/", Directory, &b""[..]), ("p-1/test/Check.t.sol", Regular, source.as_bytes())];
    let path;
    if let Some((name, text)) = settings {
        path = format!("p-1/{name}");
        entries.push((&path, Regular, text.as_bytes()));
    }
    fetch::unpack(&archive(commit, &entries), commit, work).unwrap();
}

fn fixture_report(case: &str, bytes: &[u8]) -> serde_json::Value {
    serde_json::from_slice(bytes).unwrap_or_else(|e| {
        let first = String::from_utf8_lossy(&bytes[..bytes.len().min(96)]);
        panic!("FOUNDRY_JSON {case} first={first:?} bytes={} {e}", bytes.len())
    })
}

#[test]
fn foundry_inputs_are_readable_by_the_cage_user() {
    use std::os::unix::fs::PermissionsExt;
    let path = std::env::temp_dir().join(format!("aegis-foundry-inputs-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let p = Place(path);
    foundry_project(&p.0, "source", Some((".env", "FOUNDRY_FFI=true")));
    for (name, bits) in [("test", 5), ("test/Check.t.sol", 4), (".env", 4)] {
        assert_eq!(fs::metadata(p.0.join(name)).unwrap().permissions().mode() & bits, bits, "{name}");
    }
}

#[test]
#[should_panic(expected = "FOUNDRY_JSON true first=\"Nothing to compile\"")]
fn foundry_parse_error_names_the_fixture_and_first_bytes() {
    fixture_report("true", b"Nothing to compile");
}

#[test]
#[ignore = "throwaway systemd machine with the pinned Foundry image"]
fn foundry_runs_in_the_same_cage() {
    let me = std::env::var("AEGIS_POOL_RUNNER").unwrap_or(env!("CARGO_BIN_EXE_aegis-pool-runner").into());
    for (condition, code, status) in [("true", 0, "Success"), ("false", 1, "Failure")] {
        let p = Place::new();
        let d = Disk::new(&p.0).unwrap();
        assert!(try_out_with(Path::new(&me), &d, &p.0.join("secret"), &[]).unwrap().is_empty());
        foundry_project(&d.work(), &format!(
            "pragma solidity >=0.8.0; contract Check {{ function testOne() public pure {{ require({condition}); }} }}"
        ), Some(("foundry.toml", "[profile.default]\nunknown_setting = true\n")));
        let clock = Clock { seconds: OUR_SECONDS, every: LIVE_EVERY, live: &mut |_| {} };
        let r = pool_runner::foundry::run(&d, clock).unwrap();
        assert_eq!(r.end, End::Exit(code), "{}", said(&r));
        assert!(said(&r).contains("unknown_setting"));
        let v = fixture_report(condition, r.stdout.as_deref().unwrap());
        assert_eq!(v["test/Check.t.sol:Check"]["test_results"]["testOne()"]["status"], status);
    }
    for (name, base) in [("foundry.toml", "[profile.default]\nffi = true\n"), (".env", "FOUNDRY_FFI=true\n")] {
        let p = Place::new();
        let d = Disk::new(&p.0).unwrap();
        assert!(try_out_with(Path::new(&me), &d, &p.0.join("secret"), &[]).unwrap().is_empty());
        // Check the specific refusal. A missing executable must not count as FFI being off.
        foundry_project(&d.work(), r#"pragma solidity >=0.8.0;
interface Vm { function ffi(string[] calldata) external returns (bytes memory); }
contract Check {
    /// forge-config: default.ffi = true
    function testFfiOff() public {
        Vm vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
        string[] memory cmd = new string[](2);
        cmd[0] = "/usr/bin/printf";
        cmd[1] = "0x01";
        try vm.ffi(cmd) returns (bytes memory) { revert("FFI enabled"); }
        catch (bytes memory reason) {
            require(keccak256(reason) == keccak256(abi.encodeWithSignature("CheatcodeError(string)", "vm.ffi: FFI is disabled; add the `--ffi` flag to allow tests to call external commands")), "unexpected failure");
        }
    }
}"#, Some((name, base)));
        let clock = Clock { seconds: OUR_SECONDS, every: LIVE_EVERY, live: &mut |_| {} };
        let r = pool_runner::foundry::run(&d, clock).unwrap();
        assert_eq!(r.end, End::Exit(0), "{name}: {}", said(&r));
        let v = fixture_report(name, r.stdout.as_deref().unwrap());
        assert_eq!(v["test/Check.t.sol:Check"]["test_results"]["testFfiOff()"]["status"], "Success");
        assert_eq!(fs::read_to_string(d.work().join(name)).unwrap(), base);
    }
}

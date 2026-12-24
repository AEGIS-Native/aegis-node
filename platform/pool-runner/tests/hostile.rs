//! The hostile project. Each row is a try to get out or to take too much; it
//! is seen held with every lock in place and seen getting through with
//! exactly its lock taken out. Needs root and systemd:
//!   sudo TEST-BINARY --ignored --test-threads=4
//! Every flood has an end of its own, so that a machine survives the red half.
use pool_runner::{cage::*, fetch, Stop};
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
    let me = Path::new(env!("CARGO_BIN_EXE_aegis-pool-runner"));
    let look = |without: &[&str]| {
        let p = Place::new();
        let d = Disk::new(&p.0).unwrap();
        try_out_with(me, &d, &p.0.join("secret"), without).unwrap()
    };
    assert_eq!(look(&[]), Vec::<String>::new());
    for (lock, row) in [("network", "network"), ("network", "interface"), ("sockets", "sockets"), ("home", "home"), ("processes", "runner"), ("user", "root")] {
        assert!(look(&[lock]).iter().any(|r| r == row), "{row} did not see that {lock} is missing");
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
    let many = "n=0; for i in $(seq 300); do (sleep 4) & done 2>/dev/null; ls -d /proc/[0-9]* | wc -l";
    let count = |without: &[&str]| said(&sh(DISK, many, without)).lines().last().and_then(|l| l.trim().parse::<u32>().ok());
    assert!(count(&[]).is_none_or(|n| n <= 128));
    assert!(count(&["tasks"]).unwrap() > 300);
}
#[test]
#[ignore]
fn a_flood_of_memory_ends_at_the_limit() {
    let much = "head -c 1200000000 /dev/zero | tail -c 1200000000 | wc -c";
    let ended = sh(DISK, &format!("set -o pipefail; {much}"), &[]);
    assert_ne!(ended.end, End::Exit(0), "{ended:?}");
    assert!(said(&sh(DISK, much, &["memory"])).contains("1200000000"));
}
#[test]
#[ignore]
fn a_flood_of_files_ends_at_the_edge_of_its_own_disk() {
    let much = "for i in 1 2 3; do head -c 200000000 /dev/zero > /tmp/f$i || exit 9; done; echo all";
    assert_eq!(sh(DISK, much, &[]).end, End::Exit(9));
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
    assert!(r.took.as_secs() >= RUN_SECONDS && r.took.as_secs() < RUN_SECONDS + 10, "{r:?}");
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
        assert_eq!(fetch::look(&p).map(|_| ()), want, "{json}");
    }
    // A diff can make a folder of it. That is no failure of our machine.
    fs::remove_file(p.join("package.json")).unwrap();
    fs::create_dir(p.join("package.json")).unwrap();
    fs::write(p.join("package.json/x"), "x").unwrap();
    assert_eq!(fetch::look(&p).map(|f| f.len()), Ok(2));
    fs::remove_dir_all(&p).unwrap();
}

/// An archive as GitHub writes it, with one entry more.
fn archive(commit: &str, name: &str, kind: tar::EntryType) -> Vec<u8> {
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
    put(name, kind, if kind == tar::EntryType::Regular { b"y" } else { b"" });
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
        fetch::unpack(&archive(commit, name, kind), c, &to).map(|_| fs::read(to.join("a/b.js")).unwrap_or_default())
    };
    assert_eq!(go("p-1/a/b.js", Regular, c), Ok(b"y".to_vec()));
    assert_eq!(go("p-1/a/b.js", Regular, &c.replace('4', "5")), Err(Stop::CommitNotFound));
    for (name, kind) in [("p-1/l", Symlink), ("p-1/l", Link), ("p-1/dev", Char), ("p-1/fifo", Fifo), ("p-1/../../x", Regular), ("/etc/x", Regular),
        ("x", Regular), ("p-1/.git/config", Regular), ("p-1/readme.md", Regular)] {
        assert_eq!(go(name, kind, c), Err(Stop::Repository), "{name} {kind:?}");
    }
    fs::remove_dir_all(&base).unwrap();
}

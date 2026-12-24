use pool_runner::{cage, fetch, input::{self, Input}, record, Stop};
use std::{
    fs,
    io::Read,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

const NODE: &str = "/usr/bin/node";

fn main() {
    let a: Vec<_> = std::env::args().collect();
    let a: Vec<_> = a.iter().map(String::as_str).collect();
    std::process::exit(match a[1..] {
        // Inside the cage, before every run.
        ["try", word, secret, pid] => {
            cage::tries(word, secret, pid);
            0
        }
        ["run", input, record] => whole(input, record, Path::new(NODE)),
        ["run", input, record, node] => whole(input, record, Path::new(node)),
        _ => {
            eprintln!("usage: aegis-pool-runner run INPUT.json RECORD.json [NODE]");
            64
        }
    });
}
/// 0: a record was written, whatever it says. Anything else: none was.
fn whole(from: &str, to: &str, node: &Path) -> i32 {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("the cage needs root: started by an ordinary user it stays open without a word");
        return 77;
    }
    // Whoever starts this may keep new files to themselves; the cage reads ours.
    unsafe { libc::umask(0o022) };
    let mut raw = Vec::new();
    let read = fs::File::open(from).and_then(|f| f.take(1 << 20).read_to_end(&mut raw));
    let Some(i) = read.ok().and_then(|_| Input::parse(&raw)) else {
        eprintln!("this input has not the form or the hash of a run");
        return 65;
    };
    let (started, at) = (Instant::now(), SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64));
    let took = |s: Instant| s.elapsed().as_millis() as u64;
    let v = match one(&i, node, &Path::new(to).with_file_name("live.log")) {
        Ok((r, found)) => record::ran(&i, &r, &found, at, took(started)),
        Err(s) => record::stopped(&i, s, at, took(started)),
    };
    let written = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(to).and_then(|mut f| std::io::Write::write_all(&mut f, v.to_string().as_bytes()));
    if written.is_ok() { 0 } else { 73 }
}
/// The folder of one run, gone at its end.
struct Place(PathBuf);
impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
/// The end of the log so far, for the starter to send on. Written beside and
/// moved, so that nobody reads half of one. A failure here ends no run.
fn tell(to: &Path, raw: &[u8]) {
    let new = to.with_extension("new");
    let _ = fs::remove_file(&new);
    let written = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new).and_then(|mut f| std::io::Write::write_all(&mut f, record::log_tail(raw).as_bytes()));
    if written.is_err() || fs::rename(&new, to).is_err() {
        eprintln!("pool-runner: the log so far was not written");
    }
}
fn one(i: &Input, node: &Path, live: &Path) -> Result<(cage::Ran, Vec<(String, bool)>), Stop> {
    let diff = input::diff(&i.text)?;
    // Where the seconds go, for the journal of the starter: names of ours and numbers, no word of the project.
    let mut last = Instant::now();
    let mut step = |name: &str| {
        eprintln!("pool-runner: {name} {} ms", last.elapsed().as_millis());
        last = Instant::now();
    };
    let place = Place(PathBuf::from(format!("/var/lib/aegis-pool-{}", std::process::id())));
    fs::DirBuilder::new().mode(0o700).create(&place.0).map_err(|_| Stop::CageFailed)?;
    let write = |n: &str, b: &[u8]| -> Result<PathBuf, Stop> {
        let p = place.0.join(n);
        fs::write(&p, b).map_err(|_| Stop::CageFailed)?;
        Ok(p)
    };
    let secret = write("secret", b"of the runner")?;
    let patch = write("diff", diff.as_bytes())?;
    let counted = write("counted", input::without_empty_ends(&diff).as_bytes())?;
    let gz = fetch::archive(&i.repository, &i.commit)?;
    step("fetch");
    let disk = cage::Disk::new(&place.0)?;
    step("disk");
    cage::try_out(&disk, &secret, &[])?;
    step("try");
    fetch::unpack(&gz, &i.commit, &disk.work())?;
    step("unpack");
    // The cage has a user of its own: what it can not read or start is a fault
    // of this machine and never one of the text.
    cage::lay(&disk, &[(&patch, "--whitespace=nowarn"), (&counted, "--recount")])?;
    step("diff");
    let starts = cage::run(&cage::Seen { disk: &disk, files: &[(node, "/run/pool/node")] }, &["/run/pool/node", "--version"], 64, &[])?;
    if starts.end != cage::End::Exit(0) {
        return Err(cage::failed("node in the cage"));
    }
    let files = fetch::look(&disk.work())?;
    step("node");
    // The report of node goes to a file of its own on the run's disk; the log
    // is what the project printed. Both are the project's words.
    // All of the log is kept until its tests are counted: a large project has
    // more of them than the last part holds.
    let clock = cage::Clock { seconds: cage::WORK_SECONDS, every: cage::LIVE_EVERY, live: &mut |raw| tell(live, raw) };
    let r = cage::work(&cage::Seen { disk: &disk, files: &[(node, "/run/pool/node")] }, &["/run/pool/node", "--test", "--test-reporter=tap"], cage::LOG_MAX as usize, &[], clock)?;
    step("tests");
    let found = record::tests(&r.out, &files);
    Ok((r, found))
}

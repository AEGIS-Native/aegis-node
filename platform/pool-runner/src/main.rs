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
    let mut raw = Vec::new();
    let read = fs::File::open(from).and_then(|f| f.take(1 << 20).read_to_end(&mut raw));
    let Some(i) = read.ok().and_then(|_| Input::parse(&raw)) else {
        eprintln!("this input has not the form or the hash of a run");
        return 65;
    };
    let (started, at) = (Instant::now(), SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64));
    let took = |s: Instant| s.elapsed().as_millis() as u64;
    let v = match one(&i, node) {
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
fn one(i: &Input, node: &Path) -> Result<(cage::Ran, Vec<(String, bool)>), Stop> {
    let diff = input::diff(&i.text)?;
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
    let disk = cage::Disk::new(&place.0)?;
    cage::try_out(&disk, &secret, &[])?;
    fetch::unpack(&gz, &i.commit, &disk.work())?;
    // First as it is written. An AI often counts the lines of a hunk wrongly:
    // then git counts, without the empty lines that are no part of a hunk.
    // git changes nothing when it refuses.
    let mut fits = false;
    for (patch, more) in [(&patch, "--whitespace=nowarn"), (&counted, "--recount")] {
        let git = cage::run(
            &cage::Seen { disk: &disk, files: &[(patch, "/run/pool/diff")] },
            &["GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CEILING_DIRECTORIES=/", "/usr/bin/git", "apply", "--whitespace=nowarn", more, "/run/pool/diff"],
            4096, &[],
        )?;
        match git.end {
            cage::End::Exit(0) => fits = true,
            cage::End::NoCage => return Err(Stop::CageFailed),
            _ => {}
        }
        if fits {
            break;
        }
    }
    if !fits {
        return Err(Stop::DiffDoesNotFit);
    }
    let files = fetch::look(&disk.work())?;
    // The report of node goes to a file of its own on the run's disk; the log
    // is what the project printed. Both are the project's words.
    let r = cage::run(&cage::Seen { disk: &disk, files: &[(node, "/run/pool/node")] }, &["/run/pool/node", "--test", "--test-reporter=tap"], 1 << 20, &[])?;
    let found = record::tests(&r.out, &files);
    Ok((r, found))
}

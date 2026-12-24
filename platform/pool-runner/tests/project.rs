//! PJ-KIND to PJ-RECORD without a cage: the rules for the command, for the
//! lock file and for the names of a repository.
use pool_runner::{fetch, input::leads_inside, parts::{self, List, Own}, record, Stop};
use sha2::{Digest, Sha512};
use std::{collections::BTreeMap, fs, io::{Read, Write}, os::unix::fs::symlink, path::PathBuf, sync::atomic::{AtomicU32, Ordering}};

static N: AtomicU32 = AtomicU32::new(0);
struct Dir(PathBuf);
impl Dir {
    fn new(files: &[(&str, &str)]) -> Self {
        let p = std::env::temp_dir().join(format!("aegis-pool-project-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir(&p).unwrap();
        for (n, t) in files {
            fs::write(p.join(n), t).unwrap();
        }
        Dir(p)
    }
    fn read(&self, n: &str) -> String {
        fs::read_to_string(self.0.join(n)).unwrap()
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn hex(b: &[u8]) -> String {
    Sha512::digest(b).iter().map(|v| format!("{v:02x}")).collect()
}

const BASE: &str = r#"{"name":"x","exports":{"z":"1","a":"2"},"scripts":{"test":"mocha","build":"b","prepare":"p"}}"#;

#[test]
fn a_change_can_not_turn_its_own_judge_off() {
    let base = Dir::new(&[("package.json", BASE)]);
    let own = Own::of(&base.0).unwrap().unwrap();
    assert_eq!((own.text(), own.command().as_str()), ("mocha", "npm run prepare; npm run build; exec npm test"));
    assert_eq!(own.set_back(&base.0), Ok(false));
    assert_eq!(base.read("package.json"), BASE, "nothing touched, nothing written");
    // Another command, one more step before it, another shell for npm.
    for scripts in [r#"{"test":"exit 0"}"#, r#"{"test":"mocha","pretest":"rm -r test","build":"b","prepare":"p"}"#, r#""x""#] {
        let d = Dir::new(&[("package.json", &format!(r#"{{"name":"x","exports":{{"z":"1","a":"2"}},"scripts":{scripts},"new":1}}"#))]);
        assert_eq!(own.set_back(&d.0), Ok(true));
        let now = d.read("package.json");
        assert!(now.contains("\"mocha\"") && !now.contains("exit 0") && !now.contains("pretest") && now.contains("\"new\": 1"), "{now}");
        assert!(now.find("\"z\"") < now.find("\"a\""), "the order of exports has a meaning");
    }
    // Of two of the same name node and we take the last.
    let two = Dir::new(&[("package.json", r#"{"scripts":{"test":"mocha","build":"b","prepare":"p"},"scripts":{"test":"exit 0"}}"#)]);
    assert_eq!(own.set_back(&two.0), Ok(true));
    assert!(!two.read("package.json").contains("exit 0"));
    let shell = Dir::new(&[("package.json", BASE), (".npmrc", "script-shell=/usr/bin/true\n")]);
    assert_eq!((own.set_back(&shell.0), shell.read(".npmrc").as_str()), (Ok(true), ""));
    // As a link to a file of the change it would be read by npm all the same.
    let link = Dir::new(&[("package.json", BASE), ("mine", "script-shell=/usr/bin/true\n")]);
    symlink("mine", link.0.join(".npmrc")).unwrap();
    assert_eq!((own.set_back(&link.0), link.read(".npmrc").as_str(), link.read("mine").len()), (Ok(true), "", 27));
    // The base's own settings stay, and come back when the change removes them.
    let had = Dir::new(&[("package.json", BASE), (".npmrc", "legacy-peer-deps=true\n")]);
    let own = Own::of(&had.0).unwrap().unwrap();
    assert_eq!(own.set_back(&had.0), Ok(false));
    fs::remove_file(had.0.join(".npmrc")).unwrap();
    assert_eq!((own.set_back(&had.0), had.read(".npmrc").as_str()), (Ok(true), "legacy-peer-deps=true\n"));
}
#[test]
fn package_json_as_a_link_leads_nowhere() {
    let own = Own::of(&Dir::new(&[("package.json", BASE)]).0).unwrap().unwrap();
    let d = Dir::new(&[("other", r#"{"scripts":{"test":"exit 0"}}"#)]);
    symlink("other", d.0.join("package.json")).unwrap();
    // npm would read through it: so it must not be left standing.
    assert_eq!(own.set_back(&d.0), Ok(true));
    assert!(!fs::symlink_metadata(d.0.join("package.json")).is_ok_and(|m| m.file_type().is_symlink()) && d.read("other").contains("exit 0"));
}
#[test]
fn a_base_without_a_test_command_has_none() {
    for p in ["{}", "{broken", r#"{"scripts":{}}"#, r#"{"scripts":{"test":" "}}"#, r#"{"scripts":{"test":1}}"#, r#"{"scripts":["x"]}"#, r#"{"scripts":{"test":"x","y":{}}}"#] {
        assert_eq!(Own::of(&Dir::new(&[("package.json", p)]).0), Ok(None), "{p}");
    }
    assert_eq!(Own::of(&Dir::new(&[]).0), Ok(None));
}

fn locked(parts: &str) -> Result<Option<List>, Stop> {
    parts::list(&Dir::new(&[("package-lock.json", &format!(r#"{{"lockfileVersion":3,"packages":{{"":{{"name":"x"}},{parts}}}}}"#))]).0)
}
/// SHA-512 of nothing, as npm and as sha512sum write it.
const EMPTY: &str = "z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==";
fn part(at: &str, url: &str, more: &str) -> String {
    format!(r#""{at}":{{"resolved":"{url}","integrity":"sha512-{EMPTY}"{more}}}"#)
}
#[test]
fn only_what_the_registry_holds_under_its_hash_is_a_part() {
    let good = "https://registry.npmjs.org/@a/b/-/b-1.0.0.tgz";
    let l = locked(&part("node_modules/@a/b", good, r#","hasInstallScript":true"#)).unwrap().unwrap();
    assert_eq!((l.parts, l.unbuilt), (BTreeMap::from([(hex(b""), good.to_string())]), 1));
    for url in ["http://registry.npmjs.org/a/-/a.tgz", "https://registry.npmjs.org.evil.org/a.tgz", "https://registry.npmjs.org@evil.org/a.tgz", "https://github.com/a/b/tarball/v1", "file:../a.tgz",
        "https://registry.npmjs.org/a/../../x.tgz", "https://registry.npmjs.org//x.tgz", "https://registry.npmjs.org/a\\\"\\noutput=\\\"/etc/x.tgz", "https://registry.npmjs.org/a{1,2}.tgz", "https://registry.npmjs.org/a.tgz?x=.tgz", "https://registry.npmjs.org/a%2f.tgz"] {
        assert_eq!(locked(&part("node_modules/a", url, "")), Err(Stop::PartRefused), "{url}");
    }
    for integrity in ["sha1-2jmj7l5rSw0yVb/vlWAYkK/YBwk=", "sha512-AAAA", "", &format!("sha512-{}", EMPTY.replace('z', "*"))] {
        assert_eq!(locked(&format!(r#""node_modules/a":{{"resolved":"{good}","integrity":"{integrity}"}}"#)), Err(Stop::PartRefused), "{integrity}");
    }
    // One for another system, a folder of the project, a link and a part inside another are none.
    let none = [part("node_modules/a", good, r#","optional":true,"os":["win32"]"#), part("node_modules/b", good, r#","optional":true,"os":["!linux"]"#), part("node_modules/c", good, r#","optional":true,"cpu":["arm64"]"#),
        part("node_modules/d", good, r#","optional":true,"libc":["musl"]"#), r#""packages/e":{"version":"1"}"#.into(), r#""node_modules/e":{"resolved":"packages/e","link":true}"#.into(), r#""node_modules/f/node_modules/g":{"inBundle":true}"#.into()];
    assert_eq!(locked(&none.join(",")), Ok(Some(List::default())));
    assert_eq!(locked(&part("node_modules/a", good, r#","optional":true,"os":["!win32"],"cpu":["x64","arm64"]"#)).unwrap().unwrap().parts.len(), 1);
}
#[test]
fn a_lock_file_has_a_form_we_know() {
    let of = |files: &[(&str, &str)]| parts::list(&Dir::new(files).0);
    assert_eq!(of(&[("package.json", "{}")]), Ok(None));
    for named in [r#"{"devDependencies":{"a":"1"}}"#, r#"{"workspaces":["a"]}"#] {
        assert_eq!(of(&[("package.json", named), ("yarn.lock", "x")]), Err(Stop::LockMissing));
    }
    for l in ["{", r#"{"lockfileVersion":1,"dependencies":{}}"#, r#"{"lockfileVersion":3}"#, "[]"] {
        assert_eq!(of(&[("package-lock.json", l)]), Err(Stop::LockForm), "{l}");
    }
    // npm takes the first of the two, so do we.
    assert_eq!(of(&[("npm-shrinkwrap.json", "{"), ("package-lock.json", r#"{"lockfileVersion":3,"packages":{}}"#)]), Err(Stop::LockForm));
}
#[test]
fn a_part_lies_in_the_store_under_its_own_hash_or_nowhere() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let host = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut first = true;
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut b = [0u8; 4096];
            let n = s.read(&mut b).unwrap_or(0);
            let asked = String::from_utf8_lossy(&b[..n]).into_owned();
            let _ = match asked.split(' ').nth(1).unwrap_or("") {
                "/gone" => s.write_all(b"HTTP/1.1 404 No\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
                "/moved" => s.write_all(b"HTTP/1.1 302 No\r\nLocation: /good\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
                // Cut off in the middle, once.
                "/late" if std::mem::take(&mut first) => s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npa"),
                _ => s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npart"),
            };
        }
    });
    let bring = |path: &str, hash: String| {
        let d = Dir::new(&[]);
        let (fresh, store) = (d.0.join("fresh"), d.0.join("store"));
        let l = List { parts: BTreeMap::from([(hash.clone(), format!("http://{host}{path}"))]), unbuilt: 0 };
        parts::fetch_from(&l, &fresh, &store, "=http").map(|_| fs::read(store.join(format!("_cacache/content-v2/sha512/{}/{}/{}", &hash[..2], &hash[2..4], &hash[4..]))).unwrap())
    };
    assert_eq!(bring("/good", hex(b"part")), Ok(b"part".to_vec()));
    assert_eq!(bring("/late", hex(b"part")), Ok(b"part".to_vec()));
    assert_eq!(bring("/good", hex(b"other")), Err(Stop::PartRefused));
    assert_eq!(bring("/gone", hex(b"part")), Err(Stop::PartRefused));
    assert_eq!(bring("/moved", hex(b"part")), Err(Stop::PartRefused));
}

#[test]
fn links_stay_inside() {
    for (at, to) in [("a", "b"), ("a/b/c", "../../d"), ("a/b", "../a/x/.."), ("a", "."), ("a/b", "..")] {
        assert!(leads_inside(at, to), "{at} -> {to}");
    }
    for (at, to) in [("a", "/etc/passwd"), ("a", ".."), ("a/b", "../.."), ("a/b", "x/../../../c"), ("a", ""), ("a", "x\ny")] {
        assert!(!leads_inside(at, to), "{at} -> {to}");
    }
}
/// An archive as `git archive` writes it, for GitHub's is one.
#[test]
fn a_repository_is_taken_as_its_makers_wrote_it() {
    let (d, to) = (Dir::new(&[]), Dir::new(&[]));
    let long = format!("{}/{}.txt", "d".repeat(90), "f".repeat(90));
    let git = |a: &[&str]| {
        let o = std::process::Command::new("git").args(["-c", "user.name=x", "-c", "user.email=x@x", "-c", "init.defaultBranch=m"]).args(a).current_dir(&d.0).output().unwrap();
        assert!(o.status.success(), "{o:?}");
        o.stdout
    };
    let names = ["snow \u{2603}.txt", "[...x]/{a,b}.js", "README", "readme", "\u{4e0d}.md", &long];
    for n in names {
        fs::create_dir_all(d.0.join(n).parent().unwrap()).unwrap();
        fs::write(d.0.join(n), n).unwrap();
    }
    symlink("README", d.0.join("l")).unwrap();
    symlink(&long, d.0.join("far")).unwrap();
    git(&["init", "-q"]);
    git(&["add", "-A"]);
    git(&["commit", "-qm", "x"]);
    let c = String::from_utf8(git(&["rev-parse", "HEAD"])).unwrap().trim().to_string();
    fetch::unpack(&git(&["archive", "--format=tar.gz", "--prefix=x-1/", &c]), &c, &to.0).unwrap();
    for n in names {
        assert_eq!(to.read(n), n);
    }
    assert_eq!((to.read("l"), to.read("far")), ("README".into(), long.clone()));
    assert_eq!(fetch::look(&to.0).map(|f| f.len()), Ok(names.len()));
    // A way out by a link, as the makers' own or as a change's.
    symlink("../x", d.0.join("out")).unwrap();
    git(&["add", "-A"]);
    git(&["commit", "-qm", "y"]);
    let c = String::from_utf8(git(&["rev-parse", "HEAD"])).unwrap().trim().to_string();
    let again = Dir::new(&[]);
    assert_eq!(fetch::unpack(&git(&["archive", "--format=tar.gz", "--prefix=x-1/", &c]), &c, &again.0), Err(Stop::Repository));
}
#[test]
fn a_command_that_tested_nothing_is_told_apart() {
    assert!(record::none_ran("> x@1 test\n\u{1b}[34m\u{2139} tests 0\u{1b}[39m\n\u{2139} pass 0\n".as_bytes()));
    assert!(record::none_ran(b"# tests 0\n# pass 0\n"));
    for some in ["\u{2139} tests 84\n", "# tests 0\n# tests 3\n", "12 passing\n", "", "we ran # tests 0\n"] {
        assert!(!record::none_ran(some.as_bytes()), "{some}");
    }
    assert_eq!(record::plain("a\u{1b}[31;1mred\u{1b}[0m \u{1b}[2Kb \u{1b}[".as_bytes()), "ared b ");
}

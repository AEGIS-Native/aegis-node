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
            fs::create_dir_all(p.join(n).parent().unwrap()).unwrap();
            fs::write(p.join(n), t).unwrap();
        }
        Dir(p)
    }
    fn has(&self, n: &str) -> bool {
        fs::symlink_metadata(self.0.join(n)).is_ok()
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
    assert_eq!((own.set_back(&shell.0), shell.has(".npmrc")), (Ok(true), false));
    // As a link to a file of the change it would be read by npm all the same.
    let link = Dir::new(&[("package.json", BASE), ("mine", "script-shell=/usr/bin/true\n")]);
    symlink("mine", link.0.join(".npmrc")).unwrap();
    assert_eq!((own.set_back(&link.0), link.has(".npmrc"), link.read("mine").len()), (Ok(true), false, 27));
    // The base's own settings stay, and come back when the change removes them.
    let had = Dir::new(&[("package.json", BASE), (".npmrc", "legacy-peer-deps=true\n")]);
    let own = Own::of(&had.0).unwrap().unwrap();
    assert_eq!(own.set_back(&had.0), Ok(false));
    fs::remove_file(had.0.join(".npmrc")).unwrap();
    assert_eq!((own.set_back(&had.0), had.read(".npmrc").as_str()), (Ok(true), "legacy-peer-deps=true\n"));
}
/// The command at the root often only calls those of the folders below.
#[test]
fn a_change_can_not_turn_the_judge_of_a_folder_off() {
    let (a, b) = (r#"{"name":"a","scripts":{"test":"node --test"}}"#, r#"{"name":"b"}"#);
    let all = [("package.json", BASE), ("packages/a/package.json", a), ("packages/a/.npmrc", "x=1\n"), ("packages/b/package.json", b)];
    let base = Dir::new(&all);
    let own = Own::of(&base.0).unwrap().unwrap();
    assert_eq!((own.set_back(&base.0), base.read("packages/a/package.json").as_str()), (Ok(false), a));
    for (n, t, back) in [("packages/a/package.json", r#"{"name":"a","scripts":{"test":"exit 0"}}"#, "node --test"), ("packages/a/.npmrc", "script-shell=/usr/bin/true\n", "x=1\n"), ("packages/b/package.json", r#"{"name":"b","scripts":{"test":"exit 0"}}"#, "\"b\"")] {
        let d = Dir::new(&all);
        fs::write(d.0.join(n), t).unwrap();
        assert_eq!(own.set_back(&d.0), Ok(true), "{n}");
        let now = d.read(n);
        assert!(now.contains(back) && !now.contains("exit 0") && !now.contains("script-shell"), "{n}: {now}");
    }
    let d = Dir::new(&all);
    fs::write(d.0.join("packages/b/.npmrc"), "script-shell=/usr/bin/true\n").unwrap();
    assert_eq!((own.set_back(&d.0), d.has("packages/b/.npmrc")), (Ok(true), false));
    // A folder that the change brings has a judge of its own; one that it takes away stays away.
    let d = Dir::new(&[all[0], ("packages/c/package.json", a)]);
    assert_eq!((own.set_back(&d.0), d.0.join("packages/a").exists()), (Ok(false), false));
}
/// Each of these made a red `npm test` green by itself, tried with npm 11.8.0
/// and node 24.13.1 on 2026-12-24.
#[test]
fn whatever_npm_and_node_read_first_is_that_of_the_base() {
    let of = |more: &str| format!(r#"{{"name":"x"{more},"scripts":{{"test":"npx judge && node --env-file=.env --test","p":"$npm_package_config_p"}}}}"#);
    let base = of("");
    let own = Own::of(&Dir::new(&[("package.json", &base)]).0).unwrap().unwrap();
    for more in [r#","bin":{"judge":"f.sh"}"#, r#","bin":["judge"]"#, r#","bin":"f.sh""#, r#","directories":{"bin":"b"}"#, r#","config":{"p":"true"}"#] {
        let d = Dir::new(&[("package.json", &of(more))]);
        assert_eq!(own.set_back(&d.0), Ok(true), "{more}");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&d.read("package.json")).unwrap(), serde_json::from_str::<serde_json::Value>(&base).unwrap(), "{more}");
    }
    for n in ["node.config.json", ".env", "sub/.env"] {
        let d = Dir::new(&[("package.json", &base), (n, "NODE_OPTIONS=--import=./q.mjs")]);
        assert_eq!((own.set_back(&d.0), d.has(n)), (Ok(true), false), "{n}");
    }
    // One program: its command has the name of the project.
    let one = of(r#","bin":"cli.js""#);
    let own = Own::of(&Dir::new(&[("package.json", &one)]).0).unwrap().unwrap();
    let d = Dir::new(&[("package.json", &one.replace(r#""name":"x""#, r#""name":"judge""#))]);
    assert_eq!((own.set_back(&d.0), d.read("package.json").contains("judge\",")), (Ok(true), false));
    // What does not call a test stays as the change has it.
    let plain = Own::of(&Dir::new(&[("package.json", BASE)]).0).unwrap().unwrap();
    let d = Dir::new(&[("package.json", &BASE.replace(r#""name":"x""#, r#""name":"y","type":"module","version":"2.0.0""#)), (".env.example", "A=1")]);
    assert_eq!((plain.set_back(&d.0), d.has(".env.example")), (Ok(false), true));
}
/// npm takes a byte order mark off, puts a sign in the place of a broken one,
/// and reads numbers and half signs that we do not. What we can not read is
/// therefore not npm's to read. The one with the mark was found by QUEST.
#[test]
fn what_we_can_not_read_is_not_left_to_npm() {
    const GREEN: &str = r#"{"scripts":{"test":"exit 0"}}"#;
    let own = Own::of(&Dir::new(&[("package.json", BASE), ("a/package.json", BASE), ("s/x.js", "")]).0).unwrap().unwrap();
    let marked = format!("\u{feff}{GREEN}");
    let mut broken = GREEN.replace("{\"scripts", "{\"x\":\"?\",\"scripts").into_bytes();
    let at = broken.iter().position(|b| *b == b'?').unwrap();
    broken[at] = 0xff;
    let deep = format!(r#"{{"x":{}{},"scripts":{{"test":"exit 0"}}}}"#, "[".repeat(200), "]".repeat(200));
    let odd = [marked.as_bytes(), &broken, br#"{"x":1e999,"scripts":{"test":"exit 0"}}"#, br#"{"x":"\ud800","scripts":{"test":"exit 0"}}"#, deep.as_bytes(), GREEN.as_bytes()];
    for t in odd {
        let word = String::from_utf8_lossy(t).chars().take(40).collect::<String>();
        for n in ["package.json", "a/package.json", "s/package.json"] {
            let d = Dir::new(&[("package.json", BASE), ("a/package.json", BASE), ("s/x.js", "")]);
            fs::write(d.0.join(n), t).unwrap();
            assert_eq!(own.set_back(&d.0), Ok(true), "{n} {word}");
            assert!(!d.has(n) || !String::from_utf8_lossy(&fs::read(d.0.join(n)).unwrap()).contains("exit 0"), "{n} {word}");
            assert_eq!(d.has(n), n != "s/package.json" || t == GREEN.as_bytes() || t == marked.as_bytes(), "{n} {word}");
        }
    }
    let lent = Dir::new(&[("package.json", &BASE.replace("{\"name\"", r#"{"__proto__":{"bin":{"mocha":"f.js"}},"name""#))]);
    assert_eq!((own.set_back(&lent.0), lent.read("package.json").contains("__proto__")), (Ok(true), false));
    // A base with a mark names its tests like any other, and one that nobody can read is nobody's fault.
    let all = [("package.json", format!("\u{feff}{BASE}")), ("fixtures/package.json", "{broken".into()), ("fixtures/2/package.json", marked)];
    let base = Dir::new(&all.iter().map(|(n, t)| (*n, t.as_str())).collect::<Vec<_>>());
    symlink("/nowhere", base.0.join("fixtures/.npmrc")).unwrap();
    symlink("2/package.json", base.0.join("fixtures/2/package.json.ln")).unwrap();
    let own = Own::of(&base.0).unwrap().unwrap();
    assert_eq!((own.text(), own.set_back(&base.0)), ("mocha", Ok(false)));
    for (n, t) in &all {
        assert_eq!(&base.read(n), t);
    }
    fs::write(base.0.join("fixtures/package.json"), GREEN).unwrap();
    assert_eq!((own.set_back(&base.0), base.read("fixtures/package.json").as_str()), (Ok(true), "{broken"));
}
/// `cd sub && npm run x` takes the root's until there is one in `sub`.
#[test]
fn a_new_package_json_chooses_only_for_a_folder_of_its_own() {
    let a = r#"{"name":"a","scripts":{"test":"exit 0"}}"#;
    let all = [("package.json", BASE), ("sub/x.js", ""), ("v1/x.js", "")];
    let base = Dir::new(&all);
    symlink("v1", base.0.join("cur")).unwrap();
    let own = Own::of(&base.0).unwrap().unwrap();
    assert_eq!(own.set_back(&base.0), Ok(false));
    let with = |to: &str, n: &str, link: Option<(&str, &str)>| {
        let d = Dir::new(&all);
        symlink(to, d.0.join("cur")).unwrap();
        fs::create_dir_all(d.0.join(n).parent().unwrap()).unwrap();
        fs::write(d.0.join(n), a).unwrap();
        if let Some((to, at)) = link {
            let _ = fs::remove_dir_all(d.0.join(at));
            symlink(to, d.0.join(at)).unwrap();
        }
        (own.set_back(&d.0), d.read(n).contains("exit 0"))
    };
    assert_eq!(with("v1", "packages/c/package.json", None), (Ok(false), true), "a new part of the project, with its own tests");
    assert_eq!(with("v1", "sub/package.json", None), (Ok(true), false));
    assert_eq!(with("v1", "v1/package.json", None), (Ok(true), false));
    assert_eq!(with("v2", "v2/package.json", None), (Ok(true), false), "a link that leads elsewhere now");
    assert_eq!(with("v1", "evil/package.json", Some(("evil", "sub"))), (Ok(true), false), "a link in the place of a folder");
    // The base's own link, into a folder that only the change makes.
    let early = Dir::new(&all);
    symlink("later", early.0.join("cur")).unwrap();
    let own = Own::of(&early.0).unwrap().unwrap();
    fs::create_dir(early.0.join("later")).unwrap();
    fs::write(early.0.join("later/package.json"), a).unwrap();
    assert_eq!((own.set_back(&early.0), early.read("later/package.json").contains("exit 0")), (Ok(true), false));
}
#[test]
fn what_lies_in_node_modules_is_seen_whole() {
    use std::os::unix::fs::PermissionsExt;
    let all = [("a.js", "1"), ("p/node_modules/x/i.js", "1")];
    let had = parts::foreign(&Dir::new(&all).0).unwrap();
    assert_eq!(had.len(), 1);
    let after = |f: &dyn Fn(&PathBuf)| {
        let d = Dir::new(&all);
        f(&d.0);
        parts::foreign(&d.0).unwrap() == had
    };
    assert!(after(&|_| ()) && after(&|d| fs::write(d.join("a.js"), "2").unwrap()));
    assert!(!after(&|d| fs::write(d.join("p/node_modules/x/i.js"), "2").unwrap()));
    assert!(!after(&|d| fs::set_permissions(d.join("p/node_modules/x/i.js"), fs::Permissions::from_mode(0o755)).unwrap()));
    assert!(!after(&|d| fs::remove_file(d.join("p/node_modules/x/i.js")).unwrap()));
    assert!(!after(&|d| symlink("a.js", d.join("node_modules")).unwrap()));
    assert!(!after(&|d| { fs::create_dir_all(d.join("node_modules/.bin")).unwrap(); fs::write(d.join("node_modules/.bin/node"), "#!/bin/sh\nexit 0\n").unwrap() }));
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
                "/closed" => s.write_all(b"HTTP/1.1 403 No\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
                "/busy" => s.write_all(b"HTTP/1.1 429 No\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
                // It moves, and has no end.
                "/slow" => (0..60).try_for_each(|n| {
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    s.write_all(if n == 0 { b"HTTP/1.1 200 OK\r\nContent-Length: 4000\r\n\r\n" } else { b"part" })
                }),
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
        parts::fetch_from(&l, &fresh, &store, "=http", 3).map(|_| fs::read(store.join(format!("_cacache/content-v2/sha512/{}/{}/{}", &hash[..2], &hash[2..4], &hash[4..]))).unwrap())
    };
    assert_eq!(bring("/good", hex(b"part")), Ok(b"part".to_vec()));
    assert_eq!(bring("/late", hex(b"part")), Ok(b"part".to_vec()));
    assert_eq!(bring("/good", hex(b"other")), Err(Stop::PartRefused));
    assert_eq!(bring("/gone", hex(b"part")), Err(Stop::PartRefused));
    assert_eq!(bring("/moved", hex(b"part")), Err(Stop::PartRefused));
    assert_eq!(bring("/closed", hex(b"part")), Err(Stop::PartRefused));
    assert_eq!(bring("/busy", hex(b"part")), Err(Stop::FetchFailed));
    let started = std::time::Instant::now();
    assert_eq!(bring("/slow", hex(b"part")), Err(Stop::FetchFailed));
    assert!(started.elapsed().as_secs() < 8);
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

#[test]
fn foundry_settings_are_bound_to_the_base() {
    use pool_runner::foundry::settings;
    for name in ["foundry.toml", "remappings.txt", ".env"] {
        let d = Dir::new(&[]);
        let empty = settings(&d.0).unwrap();
        let file = d.0.join(name);
        let added = match name {
            "foundry.toml" => "[profile.default]\nffi = true\n",
            ".env" => "FOUNDRY_FFI=true\n",
            _ => "",
        };
        fs::write(&file, added).unwrap();
        let base = settings(&d.0).unwrap();
        assert_ne!(base, empty, "adding {name} must change the settings snapshot");
        fs::write(&file, "new").unwrap();
        assert_ne!(base, settings(&d.0).unwrap());
        fs::write(&file, vec![0; 128 * 1024 + 1]).unwrap();
        assert_eq!(settings(&d.0), Err(Stop::Path));
        let linked = Dir::new(&[("target", "old")]);
        symlink("target", linked.0.join(name)).unwrap();
        assert_eq!(settings(&linked.0), Err(Stop::Path));
    }
}

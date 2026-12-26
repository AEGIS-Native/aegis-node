//! For the person who publishes a release: does a node accept these two files?
//! release_check release.json release.sig PUBLIC_KEY_HEX PLATFORM ORIGIN NOW_MS
use aegis_node_release::{Here, Key, Release, Role};
fn main() -> std::process::ExitCode {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let answer = (|| {
        let [file, sig, key, platform, origin, now] = a.as_slice() else { return Err("usage: release_check release.json release.sig PUBLIC_KEY_HEX PLATFORM ORIGIN NOW_MS".to_string()) };
        let read = |p: &str| std::fs::read(p).map_err(|e| format!("{p}: {e}"));
        let key = (key.len() == 64 && key.is_ascii()).then(|| (0..32).map(|i| u8::from_str_radix(&key[2 * i..2 * i + 2], 16).ok()).collect::<Option<Vec<u8>>>()).flatten().and_then(|k| k.try_into().ok()).ok_or("the key is not 64 hex digits")?;
        let here = Here { keys: &[Key { public: key, role: Role::Primary, test: false }], platform, origin, now_ms: now.parse().map_err(|_| "NOW_MS is not a number")?, last: None };
        let r = Release::check(&read(file)?, &read(sig)?, &here).map_err(|e| format!("a node REFUSES this release: {e:?}"))?;
        Ok(format!("a node accepts: number {}, version {}, build {}, {} bytes from {}", r.seen().seq, r.version(), r.build(), r.bytes(), r.url()))
    })();
    match answer {
        Ok(s) => { println!("{s}"); 0.into() }
        Err(s) => { eprintln!("{s}"); 1.into() }
    }
}

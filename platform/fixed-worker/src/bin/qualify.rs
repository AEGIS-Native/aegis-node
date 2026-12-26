//! `--package PACKAGE`: one measuring run, one JSON line.
//! `--measure PACKAGE DIR`: five runs, about two minutes, then the record in DIR; prints one code, exit 0 only when it passed.
//! `--show PACKAGE DIR`: what the record says now, as one JSON line, or `not_measured`.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(match a.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["--spin"] => aegis_node_fixed_worker::linux_qualify::spin(),
        ["--package", dir] => aegis_node_fixed_worker::linux_qualify::main(std::path::Path::new(dir)),
        ["--measure", package, dir] => {
            // The owner's Stop ends the process; its unit ends with it.
            let code = aegis_node_fixed_worker::linux_qualification::measure(dir.as_ref(), package.as_ref(), now, |n| eprintln!("run {n} of 5"), || false);
            println!("{code}");
            (code != "measured_pass") as i32
        }
        ["--show", package, dir] => match aegis_node_fixed_worker::linux_qualification::load(dir.as_ref(), package.as_ref(), now()).and_then(|s| serde_json::to_string(&s.health()).ok()) {
            Some(line) => { println!("{line}"); 0 }
            None => { println!("not_measured"); 1 }
        },
        _ => { eprintln!("aegis-node-qualify --package PACKAGE | --measure PACKAGE DIR | --show PACKAGE DIR"); 2 }
    })
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() { std::process::exit(2) }

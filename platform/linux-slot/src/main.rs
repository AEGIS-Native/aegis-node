//! The program slot child. Started only by `run_pack`; see src/lib.rs.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    std::process::exit(aegis_node_linux_slot::child::run(std::env::args().skip(1)));
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    std::process::exit(20);
}

//! Linux host of the program slot: one parent, one child, one pack.
//!
//! The child gets only bytes over its stdin and returns only bytes over its
//! stdout. It drops to idle priority, sets hard limits and installs the
//! node's one system call filter BEFORE it reads the first byte, so manifest,
//! program and units are all parsed inside the sandbox.
//!
//! The parent hands over one unit at a time. It therefore knows which unit
//! was running when it ended the child, and asks before every unit whether
//! the owner, the lease and the CPU reservation still allow it.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod child;
mod group;
pub use group::GiveWay;
#[path = "../../fixed-worker/src/linux_confine.rs"]
mod linux_confine;
pub mod owner;
mod parent;
pub use parent::{run_pack, Limits, PackRun, UnitInput};

/// Child address space: the module may be copied once while it grows, plus
/// program, unit, runtime and stack.
pub(crate) fn address_space(memory: u64) -> u64 {
    memory * 2 + (64 << 20)
}
/// First byte of each answer of the child.
pub(crate) const READY: u8 = b'R';
pub(crate) const UNIT: u8 = b'U';
/// UNIT, kind, fuel u64, resumes u32, output length u32; then the output.
pub(crate) const HEAD: usize = 1 + 1 + 8 + 4 + 4;

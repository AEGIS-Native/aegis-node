//! Mac-specific local diagnostic constraints. Not a permission grant.
//! No Linux prctl equivalent is assumed. Fixed workload checks parent at
//! each 64KiB block; actual sleep/reparent/limit behavior remains a device gate.
use std::{os::unix::fs::MetadataExt,path::{Path,Component}};
pub(super) fn parent_live(parent:u32)->bool{
    parent>=2&&unsafe{libc::getppid()}==parent as libc::pid_t
}
// Existing package trust policy, not a new privileged install mechanism.
// A user-writable binary/ancestor cannot be used as verified worker evidence.
// Until the owner has an approved trusted install, the probe stays denied.
pub(super) fn trusted_ancestors(dir:&Path)->bool{
    if !dir.is_absolute()||dir.components().any(|c|matches!(c,Component::ParentDir|Component::CurDir)){return false;}
    dir.ancestors().all(|p|std::fs::symlink_metadata(p).is_ok_and(|m|
        m.is_dir()&&m.uid()==0&&m.mode()&0o022==0))
}

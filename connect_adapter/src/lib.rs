//! Shared Connect adapter: portable authentication and consent verification,
//! with the existing Unix execution/session composition behind its OS gate.
//! Windows proof generation is not an enrollment, live credential, consent,
//! reservation, transport or worker activation.
use aegis_node_core::{Attempt,admission::AdmissionGrant};

pub mod device_authority;
pub mod node_enrollment;
pub mod node_pop;
pub mod node_qualification;
pub mod storage_settings;
pub mod platform_consent;
pub mod native_device_crypto;
pub mod native_ffi;
pub mod personal_enrollment;
pub mod personal_recovery;
pub mod macos_observation;
// One reader of the Hub's claims, contracts and receipts for every platform.
#[cfg(any(unix,windows,test))]
mod exact_cpu_contract;
#[cfg(any(unix,windows,test))]
mod claim_receipt;
#[cfg(any(unix,windows,test))]
mod return_receipt;
// Internal only: no app, live transport, authority or worker activation.
#[cfg(any(windows,test))]
mod windows_pairing;
#[cfg(any(windows,test))]
mod windows_loopback;
#[cfg(any(windows,test))]
mod windows_browser;
#[cfg(any(windows,test))]
mod windows_cancel;
#[cfg(any(windows,test))]
pub mod windows_connect;
#[cfg(any(windows,target_os="android",test))]
mod node_update;
#[cfg(any(target_os="android",test))]
pub mod android_update;
#[cfg(windows)]
pub mod windows_update;
#[cfg(any(windows,test))]
mod windows_https;
#[cfg(any(windows,test))]
mod windows_origin;
#[cfg(windows)]
mod windows_stream_signal;
#[cfg(any(windows,test))]
pub mod windows_run;
/// The one owner watch rule, the very file of the Linux slot runner (design 4B.2); its crate would bring a WebAssembly machine that no PC uses.
#[cfg(any(windows,test))]
#[cfg_attr(not(windows),allow(dead_code))]
#[path="../../program_slot/src/owner.rs"]
mod owner_watch;
#[cfg(windows)]
pub mod windows_host;
#[cfg(windows)]
mod windows_owner_consent;
#[cfg(windows)]
mod windows_qualification;
#[cfg(any(windows,test))]
mod windows_event_turn;

#[cfg(unix)]
pub mod personal_cpu;
#[cfg(unix)]
pub mod android_enrollment_ffi;
#[cfg(unix)]
pub mod android_turn_wire;
#[cfg(unix)]
pub mod session_transport;
#[cfg(unix)]
pub mod personal_execution;
#[cfg(unix)]
pub mod personal_receipt_recovery;

#[cfg(unix)]
mod unix_runtime;
#[cfg(unix)]
pub use unix_runtime::*;

/// Caller-owned live local authorization. No value from the Hub or candidate
/// file can manufacture this grant. Time must be trusted UTC milliseconds.
pub trait LocalAuthority{
    fn now_ms(&mut self)->u64;
    fn current(&mut self,attempt:&Attempt)->Option<AdmissionGrant>;
    /// Explicit CPU-time local authority only. Existing implementations
    /// are legacy and must NOT silently authorize a new profile. The
    /// trusted implementation validates persisted allocation/profile,
    /// exact local task/lease and current owner consent in the same read.
    fn current_cpu_time(&mut self,_attempt:&Attempt)->Option<AdmissionGrant>{None}
    /// Freshness of the last observation, distinct from the permission's
    /// lifetime. Legacy local authorities without a sampled source retain
    /// their existing semantics. Sampled sources override this method.
    fn observation_valid_until_ms(&self)->Option<u64>{None}
}

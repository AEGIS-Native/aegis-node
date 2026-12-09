//! Typed wire, Host callback, SessionTransport, and Authority helpers for
//! the Android background turn. Execution itself lives in `fixed-worker`
//! using the actual packaged `libaegis_node_cpu_worker.so` + `wait4`.
use crate::{
    android_enrollment_ffi::checked_data,
    device_authority::{DeviceConsent, DeviceConsentSource},
    native_device_crypto::NativeDeviceCrypto,
    node_enrollment::{EnrollmentBinding, Platform, StatusEvidence},
    personal_cpu::CpuSupply,
    personal_recovery,
    platform_consent::{PlatformSafety, PlatformSafetySource},
    session_transport::SessionTransport,
    LocalAuthority,
};
use aegis_node_core::{
    admission::AdmissionGrant,
    connect_transport::{ConnectReply, TransportError},
    Attempt, Budget,
};
use serde::{Deserialize, Serialize};
use std::{ffi::c_void, fs, path::Path, time::Duration};

pub const STAGING_ORIGIN: &str = "https://ai-agent-world-staging.tradefabric-ops.workers.dev";
pub const MAX_REPLY_BYTES: usize = 16384;

pub type Call = unsafe extern "C" fn(*mut c_void, u32, *const u8, usize, *mut u8, usize) -> i32;

#[derive(Clone, Copy)]
pub struct Host {
    pub context: *mut c_void,
    pub call: Call,
}

impl Host {
    pub fn op(&self, op: u32, input: &[u8], capacity: usize) -> Result<Vec<u8>, ()> {
        let mut output = vec![0u8; capacity];
        let result = unsafe {
            (self.call)(
                self.context,
                op,
                input.as_ptr(),
                input.len(),
                output.as_mut_ptr(),
                capacity,
            )
        };
        if result < 0 || result as usize > capacity {
            return Err(());
        }
        output.truncate(result as usize);
        Ok(output)
    }

    pub fn clock_ms(&self) -> u64 {
        self.op(7, &[], 8)
            .ok()
            .and_then(|b| b.try_into().ok())
            .map(u64::from_le_bytes)
            .unwrap_or(0)
    }

    pub fn stop_clear(&self) -> bool {
        self.op(17, &[], 0).is_ok()
    }
}

impl crate::native_device_crypto::NativeKeyOps for Host {
    fn platform(&self) -> Platform {
        Platform::Android
    }
    fn public_key(&mut self) -> Result<Vec<u8>, ()> {
        self.op(1, &[], 32)
            .and_then(|b| if b.len() == 32 { Ok(b) } else { Err(()) })
    }
    fn sha256(&mut self, b: &[u8]) -> Result<Vec<u8>, ()> {
        self.op(2, b, 32)
            .and_then(|out| if out.len() == 32 { Ok(out) } else { Err(()) })
    }
    fn sign_ed25519(&mut self, b: &[u8]) -> Result<Vec<u8>, ()> {
        self.op(3, b, 64)
            .and_then(|out| if out.len() == 64 { Ok(out) } else { Err(()) })
    }
}

#[derive(Deserialize, Serialize)]
struct ConnectReplyWire {
    exit: i32,
    envelope: String,
}

impl Host {
    fn transport_call<P: Serialize>(&self, op: u32, payload: &P) -> Result<ConnectReply, TransportError> {
        let body = serde_json::to_vec(payload).map_err(|_| TransportError::Configuration)?;
        let raw = self
            .op(op, &body, MAX_REPLY_BYTES)
            .map_err(|_| TransportError::Unavailable)?;
        let wire: ConnectReplyWire =
            serde_json::from_slice(&raw).map_err(|_| TransportError::InvalidEnvelope)?;
        Ok(ConnectReply {
            exit: wire.exit,
            envelope: wire.envelope,
        })
    }
}

impl SessionTransport for Host {
    fn resources(&self, limit: u8, cursor: Option<&str>) -> Result<ConnectReply, TransportError> {
        #[derive(Serialize)]
        struct Req<'a> {
            limit: u8,
            cursor: Option<&'a str>,
        }
        self.transport_call(10, &Req { limit, cursor })
    }

    fn cpu_time_brief_bound(&self, issue: &str, agent: &str, origin: &str) -> Result<ConnectReply, TransportError> {
        if origin != STAGING_ORIGIN {
            return Err(TransportError::Configuration);
        }
        #[derive(Serialize)]
        struct Req<'a> {
            issue: &'a str,
            agent: &'a str,
            origin: &'a str,
        }
        self.transport_call(11, &Req { issue, agent, origin })
    }

    fn claim_cpu_time_bound(
        &self,
        issue: &str,
        key: &str,
        agent: &str,
        origin: &str,
    ) -> Result<ConnectReply, TransportError> {
        if origin != STAGING_ORIGIN {
            return Err(TransportError::Configuration);
        }
        #[derive(Serialize)]
        struct Req<'a> {
            issue: &'a str,
            key: &'a str,
            agent: &'a str,
            origin: &'a str,
        }
        self.transport_call(12, &Req { issue, key, agent, origin })
    }

    fn claim_cpu_time_receipt_bound(
        &self,
        issue: &str,
        key: &str,
        agent: &str,
        origin: &str,
    ) -> Result<ConnectReply, TransportError> {
        if origin != STAGING_ORIGIN {
            return Err(TransportError::Configuration);
        }
        #[derive(Serialize)]
        struct Req<'a> {
            issue: &'a str,
            key: &'a str,
            agent: &'a str,
            origin: &'a str,
        }
        self.transport_call(13, &Req { issue, key, agent, origin })
    }

    fn binding_within(&self, issue: &str, remaining: Duration) -> Result<ConnectReply, TransportError> {
        #[derive(Serialize)]
        struct Req<'a> {
            issue: &'a str,
            remaining_ms: u64,
        }
        self.transport_call(
            14,
            &Req {
                issue,
                remaining_ms: remaining.as_millis() as u64,
            },
        )
    }

    fn submit(&self, candidate: &Path) -> Result<ConnectReply, TransportError> {
        let raw = fs::read_to_string(candidate).map_err(|_| TransportError::Configuration)?;
        if raw.len() > MAX_REPLY_BYTES {
            return Err(TransportError::OutputLimit);
        }
        #[derive(Serialize)]
        struct Req {
            candidate: String,
        }
        self.transport_call(15, &Req { candidate: raw })
    }

    fn recover(&self, candidate: &Path) -> Result<ConnectReply, TransportError> {
        let raw = fs::read_to_string(candidate).map_err(|_| TransportError::Configuration)?;
        if raw.len() > MAX_REPLY_BYTES {
            return Err(TransportError::OutputLimit);
        }
        #[derive(Serialize)]
        struct Req {
            candidate: String,
        }
        self.transport_call(16, &Req { candidate: raw })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnRequest {
    pub origin: String,
    pub store_dir: String,
    pub native_dir: String,
    pub owner_id: String,
    pub agent_id: String,
    pub node_id: String,
    pub pinned_issue: Option<String>,
    pub claim_key: String,
    pub consent_age_ms: u64,
    pub status_age_ms: u64,
    pub memory_bytes: u64,
    pub diagnostic_budget_cpu_us: u64,
    pub per_wake_cpu_us: u64,
    pub per_day_cpu_us: u64,
    pub day_start_ms: u64,
    pub day_end_ms: u64,
    pub consent_checked_at_ms: u64,
    pub consent_expires_at_ms: u64,
    #[serde(default)]
    pub owner_policy_generation: Option<u64>,
}

impl TurnRequest {
    pub fn parse(raw: &[u8]) -> Result<Self, ()> {
        let r: Self = serde_json::from_slice(raw).map_err(|_| ())?;
        if r.origin != STAGING_ORIGIN
            || !Path::new(&r.store_dir).is_absolute()
            || !Path::new(&r.native_dir).is_absolute()
            || r.memory_bytes == 0
            || r.per_wake_cpu_us == 0
            || r.per_day_cpu_us < r.per_wake_cpu_us
            || r.owner_policy_generation.is_some_and(|n| n==0 || n>i64::MAX as u64)
        {
            return Err(());
        }
        Ok(r)
    }

    pub fn supply(&self) -> CpuSupply {
        CpuSupply::OwnerAllocated {
            per_wake_cpu_us: self.per_wake_cpu_us,
            per_day_cpu_us: self.per_day_cpu_us,
            day_start_ms: self.day_start_ms,
            day_end_ms: self.day_end_ms,
        }
    }
}

#[derive(Clone)]
pub struct HostConsent {
    pub consent: DeviceConsent,
}

impl DeviceConsentSource for HostConsent {
    fn current(&mut self, _agent: &str) -> Option<DeviceConsent> {
        None
    }
    fn current_cpu_time(&mut self, agent: &str) -> Option<DeviceConsent> {
        if self.consent.authorized_agent == agent {
            Some(self.consent.clone())
        } else {
            None
        }
    }
}

#[derive(Clone, Copy)]
pub struct HostSafety {
    pub host: Host,
    pub observed_at_ms: u64,
    pub valid_until_ms: u64,
}

impl PlatformSafetySource for HostSafety {
    fn current(&mut self) -> Option<(PlatformSafety, u64)> {
        let now = self.host.clock_ms();
        let stop_clear = self.host.stop_clear();
        Some((
            PlatformSafety {
                platform: Platform::Android,
                observed_at_ms: self.observed_at_ms,
                valid_until_ms: self.valid_until_ms,
                execution_allowed: Some(stop_clear),
                owner_priority_clear: Some(stop_clear),
                power_thermal_safe: Some(stop_clear),
                local_stop_clear: Some(stop_clear),
            },
            now,
        ))
    }
}

pub struct HostLocal {
    pub host: Host,
    pub grant: AdmissionGrant,
}

impl LocalAuthority for HostLocal {
    fn now_ms(&mut self) -> u64 {
        self.host.clock_ms()
    }
    fn current(&mut self, _attempt: &Attempt) -> Option<AdmissionGrant> {
        None
    }
    fn current_cpu_time(&mut self, attempt: &Attempt) -> Option<AdmissionGrant> {
        if !self.host.stop_clear() {
            return None;
        }
        if self.grant.scope == attempt.scope {
            Some(self.grant.clone())
        } else {
            None
        }
    }
}

pub fn recover_binding(host: Host, r: &TurnRequest) -> Result<(EnrollmentBinding, StatusEvidence), ()> {
    let mut record = host.op(8, &[], MAX_REPLY_BYTES)?;
    let mut crypto = NativeDeviceCrypto::bind(host, Platform::Android).map_err(|_| {
        record.fill(0);
    })?;
    let res = personal_recovery::recover_personal(
        &record,
        Platform::Android,
        &personal_recovery::PersonalRecovery {
            origin: &r.origin,
            owner_id: &r.owner_id,
            agent_id: Some(&r.agent_id),
            node_id: &r.node_id,
        },
        &mut crypto,
        || host.clock_ms(),
        |origin, payload| {
            let mut bytes = serde_json::to_vec(&serde_json::json!({
                "origin": origin,
                "payload": serde_json::from_slice::<serde_json::Value>(payload).map_err(|_| ())?
            }))
            .map_err(|_| ())?;
            let result = host.op(9, &bytes, MAX_REPLY_BYTES);
            bytes.fill(0);
            let mut raw = result?;
            let data = checked_data(&raw);
            raw.fill(0);
            data
        },
    )
    .map_err(|_| {
        record.fill(0);
    });
    record.fill(0);
    res
}

pub fn make_consent(host: Host, binding: &EnrollmentBinding, r: &TurnRequest) -> HostConsent {
    HostConsent {
        consent: DeviceConsent {
            identity: binding.identity.clone(),
            authorized_agent: r.agent_id.clone(),
            enabled: host.stop_clear(),
            checked_at_ms: r.consent_checked_at_ms,
            expires_at_ms: r.consent_expires_at_ms,
            limit: Budget {
                // Cumulative owner allocation; actual worker admission still
                // checks the independently verified per-workload enforcement.
                compute_units: r.per_day_cpu_us,
                ai_tokens: 0,
            },
        },
    }
}

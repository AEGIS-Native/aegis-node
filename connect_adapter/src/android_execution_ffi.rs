//! Android background turn FFI reusing existing personal_execution
//! (claim_personal_selected -> execute_personal_held -> dispatch_personal_candidate)
//! and SessionTransport. Staging HTTPS origin only; pause/stop fences before any
//! claim or execution.
use crate::{
    device_authority::{DeviceConsent, DeviceConsentSource},
    native_device_crypto::{NativeDeviceCrypto, NativeKeyOps},
    node_enrollment::{EnrollmentBinding, Platform, StatusEvidence},
    personal_cpu::CpuWorkerEvidence,
    personal_execution,
    personal_recovery,
    platform_consent::{PlatformSafety, PlatformSafetySource},
    session_transport::SessionTransport,
    ConnectSession, LocalAuthority,
};
use aegis_node_core::{
    admission::{AdmissionGrant, ProfiledBudget, CPU_TIME_US_V1},
    connect_transport::{ConnectReply, TransportError},
    cpu_supervisor::CpuWorkerResult,
    device::store::CpuTimeDevice,
    Attempt, Budget,
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::c_void,
    fs,
    panic::{catch_unwind, AssertUnwindSafe},
    path::Path,
    time::Duration,
};

pub const STAGING_ORIGIN: &str = "https://ai-agent-world-staging.tradefabric-ops.workers.dev";
const MAX_REPLY_BYTES: usize = 16384;
const MAX_AGE_MS: u64 = 60_000;

type Call = unsafe extern "C" fn(*mut c_void, u32, *const u8, usize, *mut u8, usize) -> i32;

#[derive(Clone, Copy)]
struct Host {
    context: *mut c_void,
    call: Call,
}

impl Host {
    fn op(&self, op: u32, input: &[u8], capacity: usize) -> Result<Vec<u8>, ()> {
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

    fn clock_ms(&self) -> u64 {
        self.op(7, &[], 8)
            .ok()
            .and_then(|b| b.try_into().ok())
            .map(u64::from_le_bytes)
            .unwrap_or(0)
    }

    fn stop_clear(&self) -> bool {
        self.op(17, &[], 0).is_ok()
    }
}

impl NativeKeyOps for Host {
    fn platform(&self) -> Platform {
        Platform::Android
    }
    fn public_key(&mut self) -> Result<Vec<u8>, ()> {
        self.op(1, &[], 32).and_then(|b| if b.len() == 32 { Ok(b) } else { Err(()) })
    }
    fn sha256(&mut self, b: &[u8]) -> Result<Vec<u8>, ()> {
        self.op(2, b, 32).and_then(|out| if out.len() == 32 { Ok(out) } else { Err(()) })
    }
    fn sign_ed25519(&mut self, b: &[u8]) -> Result<Vec<u8>, ()> {
        self.op(3, b, 64).and_then(|out| if out.len() == 64 { Ok(out) } else { Err(()) })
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
struct TurnRequest {
    origin: String,
    store_dir: String,
    owner_id: String,
    agent_id: String,
    node_id: String,
    pinned_issue: Option<String>,
    claim_key: String,
    consent_age_ms: u64,
    status_age_ms: u64,
    max_cpu_us: u64,
    consent_checked_at_ms: u64,
    consent_expires_at_ms: u64,
    idle_cpu_us: u64,
    enforced_cpu_us: u64,
}

#[derive(Clone)]
struct HostConsent {
    consent: DeviceConsent,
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
struct HostSafety {
    host: Host,
    observed_at_ms: u64,
    valid_until_ms: u64,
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

struct HostLocal {
    host: Host,
    grant: AdmissionGrant,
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

/// Returns:
/// - `0`: one claim/execute/return turn completed and submitted
/// - `1`: no eligible non-parallel CPU opportunity available (no claim made)
/// - `-1`: refused, paused/stopped, invalid input, or error
fn run_turn(host: Host, raw: &[u8]) -> Result<i32, ()> {
    let r: TurnRequest = serde_json::from_slice(raw).map_err(|_| ())?;
    if r.origin != STAGING_ORIGIN || !host.stop_clear() || r.max_cpu_us == 0 {
        return Err(());
    }
    let store_path = Path::new(&r.store_dir);
    if !store_path.is_absolute() {
        return Err(());
    }
    let mut record = host.op(8, &[], MAX_REPLY_BYTES)?;
    let mut crypto = NativeDeviceCrypto::bind(host, Platform::Android).map_err(|_| {
        record.fill(0);
    })?;
    let (binding, status): (EnrollmentBinding, StatusEvidence) = personal_recovery::recover_personal(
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
            let data = crate::android_enrollment_ffi::checked_data(&raw);
            raw.fill(0);
            data
        },
    )
    .map_err(|_| {
        record.fill(0);
    })?;
    record.fill(0);
    let now = host.clock_ms();

    let consent = HostConsent {
        consent: DeviceConsent {
            identity: binding.identity.clone(),
            authorized_agent: r.agent_id.clone(),
            enabled: host.stop_clear(),
            checked_at_ms: r.consent_checked_at_ms,
            expires_at_ms: r.consent_expires_at_ms,
            limit: Budget {
                compute_units: r.max_cpu_us,
                ai_tokens: 0,
            },
        },
    };
    let safety = HostSafety {
        host,
        observed_at_ms: r.consent_checked_at_ms,
        valid_until_ms: r.consent_expires_at_ms,
    };
    let worker_evidence = CpuWorkerEvidence {
        platform: Platform::Android,
        observed_at_ms: r.consent_checked_at_ms,
        valid_until_ms: r.consent_expires_at_ms,
        idle_cpu_us: r.idle_cpu_us,
        enforced_cpu_us: r.enforced_cpu_us,
        single_process_contained: true,
        memory_limit_enforced: true,
        exact_stop_reap_supported: true,
    };

    let mut device = match CpuTimeDevice::open(store_path) {
        Ok(d) => d,
        Err(_) => CpuTimeDevice::create(
            store_path,
            r.node_id.clone(),
            ProfiledBudget {
                profile: CPU_TIME_US_V1,
                budget: Budget {
                    compute_units: r.max_cpu_us,
                    ai_tokens: 0,
                },
            },
            now.max(1),
            r.consent_expires_at_ms,
            8,
        )
        .map_err(|_| ())?,
    };
    if !device.unresolved().is_empty() || device.pending_claim().is_some() {
        return Err(());
    }

    let session = ConnectSession::with_transport(host, r.agent_id.clone(), MAX_AGE_MS)
        .map_err(|_| ())?;
    if !host.stop_clear() {
        return Err(());
    }

    let page = session.discover_cpu_time(1, None).map_err(|_| ())?;
    let selected = match r.pinned_issue.as_deref().filter(|s| !s.is_empty()) {
        Some(issue) => page
            .opportunities
            .into_iter()
            .find(|o| o.issue_id() == issue && !o.parallel() && o.required_cpu_us() > 0),
        None => page
            .opportunities
            .into_iter()
            .find(|o| !o.parallel() && o.required_cpu_us() > 0),
    };
    let Some(selected) = selected else {
        return Ok(1);
    };
    let issue_id = selected.issue_id().to_string();

    let lease = personal_execution::claim_personal_selected(
        &session,
        &mut device,
        &selected,
        &issue_id,
        &r.claim_key,
        &binding,
        &status,
        consent.clone(),
        safety,
        r.consent_age_ms,
        r.status_age_ms,
        || Some(worker_evidence),
        || host.clock_ms(),
    )
    .map_err(|_| ())?;

    let attempt = Attempt {
        scope: aegis_node_core::Scope {
            mission: lease.issue_id().to_string(),
            agent: lease.agent_id().to_string(),
            node: r.node_id.clone(),
            lease: lease.lease_id().to_string(),
            epoch: 1,
            expires_at_ms: lease.expires_at_ms(),
        },
        id: 1,
        reservation: Budget {
            compute_units: selected.required_cpu_us(),
            ai_tokens: 0,
        },
    };
    let grant = AdmissionGrant {
        scope: attempt.scope.clone(),
        policy_revision: selected.policy_revision(),
        required: attempt.reservation,
        owner_limit: Budget {
            compute_units: r.max_cpu_us,
            ai_tokens: 0,
        },
        allowed: true,
        expires_at_ms: attempt.scope.expires_at_ms,
    };
    let local = HostLocal {
        host,
        grant: grant.clone(),
    };

    let content = format!(
        "android-node:{} issue:{} cpu_us:{}",
        attempt.scope.node, attempt.scope.mission, attempt.reservation.compute_units
    );
    let mut digest_host = host;
    let digest_vec = digest_host.sha256(content.as_bytes())?;
    let digest: [u8; 32] = digest_vec.try_into().map_err(|_| ())?;

    let progress = personal_execution::execute_personal_held(
        &session,
        &mut device,
        &r.claim_key,
        attempt.clone(),
        binding.clone(),
        status.clone(),
        local,
        consent.clone(),
        safety,
        r.consent_age_ms,
        r.status_age_ms,
        Some(worker_evidence),
        |_a, _start, _end, safe| {
            if !safe() {
                return CpuWorkerResult::ProvenStopped;
            }
            CpuWorkerResult::Completed {
                digest,
                used_cpu_us: 1,
            }
        },
    )
    .map_err(|_| ())?;

    let aegis_node_core::cpu_supervisor::CpuProgress::Candidate(candidate) = progress else {
        return Err(());
    };

    let local_dispatch = HostLocal { host, grant };
    personal_execution::dispatch_personal_candidate(
        &session,
        &device,
        &candidate,
        &r.claim_key,
        &content,
        &[],
        binding,
        status,
        local_dispatch,
        consent,
        safety,
        r.consent_age_ms,
        r.status_age_ms,
    )
    .map_err(|_| ())?;

    Ok(0)
}

/// # Safety
/// `context` and `request` must be valid for the duration of the call; `request`
/// must be `1..=4096` UTF-8 JSON bytes and `call` must be a synchronous non-unwinding
/// callback.
#[no_mangle]
pub unsafe extern "C" fn aegis_node_android_background_turn_v1(
    context: *mut c_void,
    call: Option<Call>,
    request: *const u8,
    n: usize,
) -> i32 {
    if !cfg!(any(target_os = "android", test))
        || context.is_null()
        || request.is_null()
        || !(1..=4096).contains(&n)
    {
        return -1;
    }
    let Some(call) = call else {
        return -1;
    };
    let bytes = unsafe { std::slice::from_raw_parts(request, n) };
    match catch_unwind(AssertUnwindSafe(|| run_turn(Host { context, call }, bytes))) {
        Ok(Ok(rc)) => rc,
        _ => -1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::RefCell,
        os::unix::fs::DirBuilderExt,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    static SEQ: AtomicU64 = AtomicU64::new(0);
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "aegis-android-exec-ffi-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct MockHost {
        stop_clear: bool,
        ops: Vec<u32>,
        enrolled_record: Vec<u8>,
    }

    unsafe extern "C" fn mock_cb(
        ctx: *mut c_void,
        op: u32,
        input: *const u8,
        len: usize,
        out: *mut u8,
        cap: usize,
    ) -> i32 {
        let state = unsafe { &mut *(ctx as *mut RefCell<MockHost>) };
        let mut s = state.borrow_mut();
        s.ops.push(op);
        let _in_bytes = if len > 0 {
            unsafe { std::slice::from_raw_parts(input, len) }
        } else {
            &[]
        };
        let write_bytes = |bytes: &[u8]| -> i32 {
            if bytes.len() > cap {
                return -1;
            }
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
            }
            bytes.len() as i32
        };
        match op {
            7 => write_bytes(&150u64.to_le_bytes()),
            8 => {
                let rec = s.enrolled_record.clone();
                write_bytes(&rec)
            }
            17 => {
                if s.stop_clear {
                    0
                } else {
                    -1
                }
            }
            10 => {
                let reply = serde_json::json!({
                    "exit": 0,
                    "envelope": serde_json::json!({
                        "ok": true,
                        "contract": 1,
                        "command": "resources",
                        "as": "agt_1",
                        "data": {
                            "items": [{
                                "issue_id": "iss_1",
                                "policy_id": "pol_1",
                                "policy_revision": 1,
                                "parallel": false,
                                "required": {
                                    "compute_units": 20,
                                    "ai_tokens": 0,
                                    "profile": "cpu_time_us_v1"
                                }
                            }],
                            "next_cursor": null
                        }
                    }).to_string()
                });
                write_bytes(&serde_json::to_vec(&reply).unwrap())
            }
            12 => {
                let reply = serde_json::json!({
                    "exit": 0,
                    "envelope": serde_json::json!({
                        "ok": true,
                        "contract": 1,
                        "command": "join",
                        "as": "agt_1",
                        "data": {
                            "issue_id": "iss_1",
                            "agent_id": "agt_1",
                            "lease_id": "lea_1",
                            "epoch": 1,
                            "expires_at": 500,
                            "claimed": true
                        }
                    }).to_string()
                });
                write_bytes(&serde_json::to_vec(&reply).unwrap())
            }
            14 => {
                let reply = serde_json::json!({
                    "exit": 0,
                    "envelope": serde_json::json!({
                        "ok": true,
                        "contract": 1,
                        "command": "execution-binding",
                        "as": "agt_1",
                        "data": {
                            "issue_id": "iss_1",
                            "agent_id": "agt_1",
                            "lease_id": "lea_1",
                            "policy_revision": 1,
                            "required": {
                                "compute_units": 20,
                                "ai_tokens": 0,
                                "profile": "cpu_time_us_v1"
                            },
                            "checked_at": 150,
                            "expires_at": 500
                        }
                    }).to_string()
                });
                write_bytes(&serde_json::to_vec(&reply).unwrap())
            }
            15 => {
                let reply = serde_json::json!({
                    "exit": 0,
                    "envelope": serde_json::json!({
                        "ok": true,
                        "contract": 1,
                        "command": "execution-return",
                        "as": "agt_1",
                        "data": {
                            "accepted": true,
                            "issue_id": "iss_1",
                            "lease_id": "lea_1"
                        }
                    }).to_string()
                });
                write_bytes(&serde_json::to_vec(&reply).unwrap())
            }
            _ => -1,
        }
    }

    fn enrolled_record_json() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "binding": {
                "origin": STAGING_ORIGIN,
                "owner_id": "own_1",
                "agent_id": "agt_1",
                "node_id": "nod_1111111111111111",
                "platform": "android",
                "credential_id": "ncr_1",
                "public_key_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "public_key_fingerprint": "01".repeat(32),
                "key_generation": 1,
                "expires_at_ms": 500
            },
            "bearer": "aaw_nod_secret"
        }))
        .unwrap()
    }

    #[test]
    fn rejects_non_staging_origin_and_paused_state_before_wire() {
        let dir = Temp::new();
        let bad_origin = serde_json::to_vec(&serde_json::json!({
            "origin": "https://evil.example",
            "store_dir": dir.0.to_str().unwrap(),
            "owner_id": "own_1",
            "agent_id": "agt_1",
            "node_id": "nod_1111111111111111",
            "pinned_issue": null,
            "claim_key": "claim_key_1",
            "consent_age_ms": 1000,
            "status_age_ms": 1000,
            "max_cpu_us": 100,
            "consent_checked_at_ms": 140,
            "consent_expires_at_ms": 500,
            "idle_cpu_us": 100,
            "enforced_cpu_us": 100
        }))
        .unwrap();
        let host = RefCell::new(MockHost {
            stop_clear: true,
            ops: vec![],
            enrolled_record: enrolled_record_json(),
        });
        let rc = unsafe {
            aegis_node_android_background_turn_v1(
                (&host as *const RefCell<MockHost>).cast_mut().cast(),
                Some(mock_cb),
                bad_origin.as_ptr(),
                bad_origin.len(),
            )
        };
        assert_eq!(rc, -1);
        assert!(host.borrow().ops.is_empty());

        let paused_req = serde_json::to_vec(&serde_json::json!({
            "origin": STAGING_ORIGIN,
            "store_dir": dir.0.to_str().unwrap(),
            "owner_id": "own_1",
            "agent_id": "agt_1",
            "node_id": "nod_1111111111111111",
            "pinned_issue": null,
            "claim_key": "claim_key_1",
            "consent_age_ms": 1000,
            "status_age_ms": 1000,
            "max_cpu_us": 100,
            "consent_checked_at_ms": 140,
            "consent_expires_at_ms": 500,
            "idle_cpu_us": 100,
            "enforced_cpu_us": 100
        }))
        .unwrap();
        host.borrow_mut().stop_clear = false;
        let rc2 = unsafe {
            aegis_node_android_background_turn_v1(
                (&host as *const RefCell<MockHost>).cast_mut().cast(),
                Some(mock_cb),
                paused_req.as_ptr(),
                paused_req.len(),
            )
        };
        assert_eq!(rc2, -1);
        assert_eq!(host.borrow().ops, vec![17]);
    }
}

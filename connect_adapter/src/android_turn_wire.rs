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
    Attempt, Budget, Candidate,
};
use serde::{Deserialize, Serialize};
use std::{ffi::c_void, fs, io::{Read,Write}, path::{Path,PathBuf}, time::Duration};
use std::os::unix::fs::{MetadataExt,OpenOptionsExt};

pub const STAGING_ORIGIN: &str = "https://ai-agent-world-staging.tradefabric-ops.workers.dev";
/// Every Hub address an app flavor is built for. This is only the outer list:
/// each flavor still accepts exactly its own BuildConfig.HUB_ORIGIN, checked
/// in Kotlin (AndroidEnrollmentHost.valid, AndroidConnectEnrollment.sessionOp).
/// A test compares this list with the flavors in build.gradle.kts.
pub const HUB_ORIGINS: [&str; 2] = [STAGING_ORIGIN, "https://hub.aegishome.org"];
pub fn hub_origin_ok(origin: &str) -> bool {
    HUB_ORIGINS.contains(&origin)
}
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

    /// Advisory report, never a reservation or permission. Only the
    /// authenticated live Android turn can project the original ledger.
    /// The host coalesces unchanged observations without an expiry timer.
    pub fn report_android_capacity(&self,r:&TurnRequest,b:&EnrollmentBinding,s:&StatusEvidence,
        device:&aegis_node_core::device::store::CpuTimeDevice)->Result<(),u8>{
        let now=self.clock_ms();
        let generation=r.owner_policy_generation.ok_or(9u8)?;
        let remaining=device.remaining_cpu_us();
        let expiry=now.saturating_add(60_000).min(s.expires_at_ms).min(b.expires_at_ms)
            .min(r.consent_expires_at_ms).min(device.expires_at_ms());
        if !self.stop_clear()||b.identity.node!=r.node_id||b.identity.owner!=r.owner_id||
            b.identity.agent.as_deref()!=Some(r.agent_id.as_str())||device.node_id()!=r.node_id||
            !r.supply().matches_device(device)||remaining>r.per_day_cpu_us||
            now==0||now<s.checked_at_ms||expiry<=now{return Err(9);}
        let bytes=serde_json::to_vec(&serde_json::json!({
            "origin":r.origin,"owner_id":r.owner_id,"agent_id":r.agent_id,"node_id":r.node_id,
            "credential_id":b.credential_id,"key_generation":b.identity.key_generation,
            "policy_generation":generation,"day_start_ms":device.starts_at_ms(),
            "day_end_ms":device.expires_at_ms(),"owner_limit":r.per_day_cpu_us,
            "remaining":remaining,"observed_at_ms":now,"expires_at_ms":expiry
        })).map_err(|_|9u8)?;
        self.op(20,&bytes,0).map(|_|()).map_err(|_|10u8)
    }
    /// Closed local reason codes; no remote titles, text, IDs or secrets.
    pub fn report_eligibility(&self,reasons:&[u8]){
        if !reasons.is_empty()&&reasons.len()<=11&&reasons.iter().all(|&r|(1..=11).contains(&r)){
            let _=self.op(21,reasons,0);
        }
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

// Same private spool and journal schema as the existing Connect CLI.
// A partial or mismatched marker is a recovery blocker, never permission
// to recreate the original send. No secrets or mission-supplied paths.
fn journal_path(path:&Path,suffix:&str)->PathBuf{
    let mut name=path.as_os_str().to_os_string();name.push(suffix);PathBuf::from(name)
}
fn read_private_text(path:&Path,allow_linked:bool)->Result<Option<String>,TransportError>{
    let m=match fs::symlink_metadata(path){
        Ok(m)=>m,
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),
        Err(_)=>return Err(TransportError::Configuration),
    };
    let parent=path.parent().ok_or(TransportError::Configuration)?;
    let d=fs::symlink_metadata(parent).map_err(|_|TransportError::Configuration)?;
    if !d.is_dir()||d.mode()&0o077!=0||!m.is_file()||m.uid()!=d.uid()||m.mode()&0o077!=0||
        (!allow_linked&&m.nlink()!=1)||m.len()==0||m.len()>MAX_REPLY_BYTES as u64{
        return Err(TransportError::Configuration);
    }
    let mut raw=Vec::new();
    fs::File::open(path).map_err(|_|TransportError::Configuration)?.take((MAX_REPLY_BYTES+1) as u64)
        .read_to_end(&mut raw).map_err(|_|TransportError::Configuration)?;
    if raw.len() as u64!=m.len(){return Err(TransportError::Configuration);}
    String::from_utf8(raw).map(Some).map_err(|_|TransportError::Configuration)
}
fn publish_marker(path:&Path,body:&str,existing_ok:bool)->Result<(),TransportError>{
    if let Some(previous)=read_private_text(path,true)?{
        return if existing_ok&&previous==body{Ok(())}else{Err(TransportError::Uncertain)};
    }
    let mut f=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)
        .map_err(|_|TransportError::Uncertain)?;
    f.write_all(body.as_bytes()).and_then(|_|f.sync_all()).map_err(|_|TransportError::Uncertain)?;
    fs::File::open(path.parent().ok_or(TransportError::Configuration)?)
        .and_then(|d|d.sync_all()).map_err(|_|TransportError::Uncertain)?;
    Ok(())
}
impl Host{
    fn return_journal(&self,path:&Path)->Result<(String,serde_json::Value,String,String),TransportError>{
        let raw=read_private_text(path,false)?.ok_or(TransportError::Configuration)?;
        let entry:serde_json::Value=serde_json::from_str(&raw).map_err(|_|TransportError::Configuration)?;
        let c=entry.get("candidate").ok_or(TransportError::Configuration)?;
        if entry.get("version").and_then(|v|v.as_u64())!=Some(1)||
            !entry.get("hub_origin").and_then(|v|v.as_str()).is_some_and(hub_origin_ok)||
            c.get("local_allowed").and_then(|v|v.as_bool())!=Some(true)||
            c.get("required").and_then(|v|v.get("profile")).and_then(|v|v.as_str())!=Some("cpu_time_us_v1")||
            c.get("uses").is_some(){return Err(TransportError::Configuration);}
        let key=c.get("retry_key").and_then(|v|v.as_str()).filter(|k|(8..=80).contains(&k.len())&&
            k.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-')).ok_or(TransportError::Configuration)?;
        let hash=self.op(2,raw.as_bytes(),32).map_err(|_|TransportError::Configuration)?;
        if hash.len()!=32{return Err(TransportError::Configuration);}
        let sha=hash.iter().map(|b|format!("{b:02x}")).collect::<String>();
        let intent=format!("{{\"version\":1,\"candidate_sha256\":\"{}\",\"retry_key\":\"{}\"}}\n",sha,key);
        Ok((raw,entry,sha,intent))
    }
    fn verified_return_marker(&self,path:&Path,c:&Candidate)->Result<String,TransportError>{
        let (_,entry,sha,intent)=self.return_journal(path)?;
        if read_private_text(&journal_path(path,".intent"),true)?.as_deref()!=Some(intent.as_str()){
            return Err(TransportError::Uncertain);
        }
        let row=entry.get("candidate").ok_or(TransportError::Configuration)?;
        let digest=c.artifact_sha256.iter().map(|b|format!("{b:02x}")).collect::<String>();
        let a=&c.attempt;let revision=c.policy_revision.ok_or(TransportError::Configuration)?;
        if row.get("issue_id").and_then(|v|v.as_str())!=Some(a.scope.mission.as_str())||
            row.get("agent_id").and_then(|v|v.as_str())!=Some(a.scope.agent.as_str())||
            row.get("lease_id").and_then(|v|v.as_str())!=Some(a.scope.lease.as_str())||
            row.get("artifact_sha256").and_then(|v|v.as_str())!=Some(digest.as_str())||
            row.get("policy_revision").and_then(|v|v.as_u64())!=Some(revision){
            return Err(TransportError::Configuration);
        }
        #[derive(Serialize)]
        struct Receipt<'a>{status:&'static str,issue_id:&'a str,agent_id:&'a str,lease_id:&'a str,
            artifact_sha256:&'a str,criteria_revision:u64}
        #[derive(Serialize)]
        struct Marker<'a>{version:u8,candidate_sha256:&'a str,receipt:Receipt<'a>}
        let marker=Marker{version:1,candidate_sha256:&sha,receipt:Receipt{status:"SUBMITTED_FOR_REVIEW",
            issue_id:&a.scope.mission,agent_id:&a.scope.agent,lease_id:&a.scope.lease,artifact_sha256:&digest,criteria_revision:revision}};
        Ok(serde_json::to_string(&marker).map_err(|_|TransportError::Configuration)?+"\n")
    }
    /// The caller may record this only after the existing typed Connect
    /// verifier returns SubmittedForReview for the exact durable candidate.
    pub fn record_verified_return(&self,path:&Path,c:&Candidate)->Result<(),TransportError>{
        let marker=self.verified_return_marker(path,c)?;
        publish_marker(&journal_path(path,".receipt"),&marker,true)
    }
    pub fn has_verified_return(&self,path:&Path,c:&Candidate)->Result<bool,TransportError>{
        let Some(previous)=read_private_text(&journal_path(path,".receipt"),true)?else{return Ok(false);};
        if previous!=self.verified_return_marker(path,c)?{return Err(TransportError::Uncertain);}
        Ok(true)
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
        if !hub_origin_ok(origin) {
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
        if !hub_origin_ok(origin) {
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
        if !hub_origin_ok(origin) {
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

    // The shared CPU admission and return engine invokes binding(), not
    // binding_within(). Use the SAME authenticated read-only op14 instead
    // of the trait's fail-closed default. Match the existing HTTPS ceiling.
    fn binding(&self, issue: &str) -> Result<ConnectReply, TransportError> {
        self.binding_within(issue, Duration::from_secs(15))
    }

    fn binding_within(&self, issue: &str, remaining: Duration) -> Result<ConnectReply, TransportError> {
        let remaining_ms=remaining.as_millis().min(15_000) as u64;
        if remaining_ms==0{return Err(TransportError::Configuration);}
        #[derive(Serialize)]
        struct Req<'a> {
            issue: &'a str,
            remaining_ms: u64,
        }
        self.transport_call(
            14,
            &Req {
                issue,
                remaining_ms,
            },
        )
    }

    fn submit(&self, candidate: &Path) -> Result<ConnectReply, TransportError> {
        let (raw,_,_,intent)=self.return_journal(candidate)?;
        if !self.stop_clear(){return Err(TransportError::Configuration);}
        publish_marker(&journal_path(candidate,".intent"),&intent,false)?;
        if !self.stop_clear(){return Err(TransportError::Uncertain);}
        #[derive(Serialize)]
        struct Req {candidate:String}
        self.transport_call(15,&Req{candidate:raw})
    }

    fn recover(&self, candidate: &Path) -> Result<ConnectReply, TransportError> {
        let (raw,_,_,intent)=self.return_journal(candidate)?;
        if read_private_text(&journal_path(candidate,".intent"),true)?.as_deref()!=Some(intent.as_str()){
            return Err(TransportError::Uncertain);
        }
        #[derive(Serialize)]
        struct Req {candidate:String}
        self.transport_call(16,&Req{candidate:raw})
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
        if !hub_origin_ok(&r.origin)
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

#[cfg(test)]
mod journal_tests {
    // 3209 beta: the beta flavor pairs with hub.aegishome.org while this file
    // accepted only staging, so every turn was refused before its claim.
    #[test]
    fn every_android_flavor_origin_is_accepted_by_the_native_turn() {
        let gradle = include_str!("../../platform/android/app/build.gradle.kts");
        let mut seen = 0;
        for line in gradle.lines().filter(|l| l.contains("buildConfigField(\"String\", \"HUB_ORIGIN\"")) {
            let origin = line.split("\\\"").nth(1).expect("quoted origin");
            assert!(super::hub_origin_ok(origin), "flavor origin refused by native code: {origin}");
            seen += 1;
        }
        assert_eq!(seen, super::HUB_ORIGINS.len(), "one accepted origin per flavor, no extra");
        for bad in ["", "http://hub.aegishome.org", "https://hub.aegishome.org/", "https://hub.aegishome.org.evil.example",
            "https://staging.aegishome.org", "https://evil.example"] {
            assert!(!super::hub_origin_ok(bad), "{bad}");
        }
    }

    use super::*;
    use std::{cell::RefCell,os::unix::fs::DirBuilderExt,sync::atomic::{AtomicU64,Ordering}};
    use aegis_node_core::Scope;
    static SEQ:AtomicU64=AtomicU64::new(0);
    struct Temp(PathBuf);
    impl Temp{
        fn new()->Self{
            let p=std::env::temp_dir().join(format!("aegis-android-return-{}-{}",std::process::id(),SEQ.fetch_add(1,Ordering::Relaxed)));
            fs::DirBuilder::new().mode(0o700).create(&p).unwrap();Self(p)
        }
    }
    impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    unsafe extern "C" fn callback(ctx:*mut c_void,op:u32,_in:*const u8,_n:usize,out:*mut u8,cap:usize)->i32{
        let ops=unsafe{&*(ctx as *const RefCell<Vec<u32>>)};
        ops.borrow_mut().push(op);
        let reply=match op{
            2=>vec![2u8;32],
            17=>return 0,
            15|16=>serde_json::to_vec(&ConnectReplyWire{exit:0,envelope:"fixture".into()}).unwrap(),
            _=>return -1,
        };
        if reply.len()>cap{return -1;}
        unsafe{std::ptr::copy_nonoverlapping(reply.as_ptr(),out,reply.len());}
        reply.len() as i32
    }
    // Real Android Host trait implementation + shared CPU binding
    // verifier. A synthetic callback supplies the existing op14 response;
    // no Hub, device credentials, claim, worker or submission mutation.
    #[test]
    fn android_host_cpu_binding_uses_existing_read_only_callback(){
        struct Local(AdmissionGrant);
        impl LocalAuthority for Local{
            fn now_ms(&mut self)->u64{110}
            fn current(&mut self,_:&Attempt)->Option<AdmissionGrant>{None}
            fn current_cpu_time(&mut self,_:&Attempt)->Option<AdmissionGrant>{Some(self.0.clone())}
        }
        unsafe extern "C" fn binding_callback(ctx:*mut c_void,op:u32,input:*const u8,n:usize,out:*mut u8,cap:usize)->i32{
            let ops=unsafe{&*(ctx as *const RefCell<Vec<u32>>)};
            ops.borrow_mut().push(op);
            if op!=14{return -1;}
            let input=unsafe{std::slice::from_raw_parts(input,n)};
            let Ok(req)=serde_json::from_slice::<serde_json::Value>(input)else{return -1;};
            if req["issue"]!="m"||req["remaining_ms"]!=15_000{return -1;}
            let envelope=serde_json::json!({"ok":true,"contract":1,"command":"execution-binding",
                "as":"agent","data":{"issue_id":"m","agent_id":"agent","lease_id":"lease","policy_revision":1,
                "required":{"compute_units":2_000_000,"ai_tokens":0,"profile":"cpu_time_us_v1"},
                "checked_at":100,"expires_at":500}}).to_string();
            let Ok(reply)=serde_json::to_vec(&ConnectReplyWire{exit:0,envelope})else{return -1;};
            if reply.len()>cap{return -1;}
            unsafe{std::ptr::copy_nonoverlapping(reply.as_ptr(),out,reply.len());}
            reply.len() as i32
        }
        let ops=RefCell::new(Vec::<u32>::new());
        let host=Host{context:(&ops as *const RefCell<Vec<u32>>).cast_mut().cast(),call:binding_callback};
        let a=Attempt{scope:Scope{mission:"m".into(),agent:"agent".into(),node:"node".into(),
            lease:"lease".into(),epoch:1,expires_at_ms:500},id:1,reservation:Budget{compute_units:2_000_000,ai_tokens:0}};
        let mut local=Local(AdmissionGrant{scope:a.scope.clone(),policy_revision:1,required:a.reservation,
            owner_limit:Budget{compute_units:4_000_000,ai_tokens:0},allowed:true,expires_at_ms:400});
        let session=crate::ConnectSession::with_transport(host,"agent".into(),100).unwrap();
        assert!(host.binding_within("m",Duration::ZERO).is_err());
        assert!(ops.borrow().is_empty());
        let (binding,_,now)=session.cpu_time_binding(&a,1,&mut local).expect("Android Host must implement binding()");
        assert_eq!(binding.lease_id,"lease");
        assert_eq!(now,110);
        assert_eq!(&*ops.borrow(),&[14]);
        let mut wrong=a.clone();wrong.scope.lease="other".into();
        assert!(session.cpu_time_binding(&wrong,1,&mut local).is_none());
        assert_eq!(&*ops.borrow(),&[14,14]);
    }
    #[test]
    fn original_intent_fences_second_send_and_recovery_is_read_only(){
        let dir=Temp::new();let path=dir.0.join("return-l-1-1.json");
        let c=Candidate{attempt:Attempt{scope:Scope{mission:"m".into(),agent:"a".into(),node:"n".into(),
            lease:"l".into(),epoch:1,expires_at_ms:1000},id:1,reservation:Budget{compute_units:20,ai_tokens:0}},
            policy_revision:Some(1),artifact_sha256:[1;32]};
        let body=serde_json::json!({"version":1,"hub_origin":STAGING_ORIGIN,"agent_handle":"a","candidate":{
            "issue_id":"m","agent_id":"a","lease_id":"l","policy_revision":1,
            "required":{"compute_units":20,"ai_tokens":0,"profile":"cpu_time_us_v1"},
            "artifact_sha256":"01".repeat(32),"retry_key":"original_key","local_allowed":true,"content":"fixture"
        }}).to_string();
        let mut file=fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(&path).unwrap();
        file.write_all(body.as_bytes()).unwrap();file.sync_all().unwrap();drop(file);
        let ops=RefCell::new(Vec::<u32>::new());
        let host=Host{context:(&ops as *const RefCell<Vec<u32>>).cast_mut().cast(),call:callback};
        assert!(host.recover(&path).is_err());
        assert!(!ops.borrow().contains(&16));
        assert!(host.submit(&path).is_ok());
        assert!(host.submit(&path).is_err());
        assert_eq!(ops.borrow().iter().filter(|&&op|op==15).count(),1);
        assert!(host.recover(&path).is_ok());
        assert_eq!(ops.borrow().iter().filter(|&&op|op==16).count(),1);
        assert!(!host.has_verified_return(&path,&c).unwrap());
        host.record_verified_return(&path,&c).unwrap();
        host.record_verified_return(&path,&c).unwrap();
        assert!(host.has_verified_return(&path,&c).unwrap());
        fs::write(journal_path(&path,".intent"),"wrong").unwrap();
        assert!(host.recover(&path).is_err());
        assert!(host.has_verified_return(&path,&c).is_err());
        assert_eq!(ops.borrow().iter().filter(|&&op|op==15).count(),1);
        assert_eq!(ops.borrow().iter().filter(|&&op|op==16).count(),1);
    }
}

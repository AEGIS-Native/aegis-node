//! Synchronous trusted Mac installer policy adapter. The Swift host reads
//! the existing protected policy/authorization; the remote attempt is a
//! lookup key only. No fallback to default consent or synthetic grant.
use crate::{LocalAuthority,android_turn_wire::Host,
    device_authority::{DeviceConsent,DeviceConsentSource,DeviceIdentity,check_consent},
    node_enrollment::Platform,platform_consent::{PlatformSafety,PlatformSafetySource},
    macos_observation::MacObservation};
use aegis_node_core::{Attempt,Budget,admission::{AdmissionGrant,JSON_SAFE_MAX}};
use serde::Deserialize;
use serde_json::{json,Value};
use std::path::PathBuf;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallRequest{
    pub store_dir:PathBuf,pub native_dir:PathBuf,pub memory_bytes:u64,
    pub daily_cpu_us:u64,pub diagnostic_cpu_us:u64,pub diagnostic_sequence:u64,pub owner_policy_generation:u64,
    pub consent_age_ms:u64,pub status_age_ms:u64,pub min_free_bytes:u64,
}
impl InstallRequest{
    pub fn decode(raw:&[u8])->Option<Self>{
        let r:Self=serde_json::from_slice(raw).ok()?;
        if !r.store_dir.is_absolute()||!r.native_dir.is_absolute()||
            !(1..=JSON_SAFE_MAX).contains(&r.memory_bytes)||r.min_free_bytes<r.memory_bytes||
            r.min_free_bytes>JSON_SAFE_MAX||!(2_000_000..=JSON_SAFE_MAX).contains(&r.daily_cpu_us)||
            r.diagnostic_cpu_us!=4_000_000||!(1..=16).contains(&r.diagnostic_sequence)||
            !(1..=JSON_SAFE_MAX).contains(&r.owner_policy_generation)||
            !(1..=60_000).contains(&r.consent_age_ms)||!(1..=60_000).contains(&r.status_age_ms){return None;}
        Some(r)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection{pub issue:String,pub key:String}
impl Selection{
    pub fn decode(raw:&[u8])->Option<Self>{
        let r:Self=serde_json::from_slice(raw).ok()?;
        if r.issue.is_empty()||r.issue.len()>256||r.issue.chars().any(char::is_control)||
            !(8..=80).contains(&r.key.len())||
            !r.key.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-'){return None;}
        Some(r)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsentWire{
    origin:String,owner_id:String,agent_id:String,node_id:String,key_generation:u64,
    public_key_fingerprint:[u8;32],owner_policy_generation:u64,
    profile:String,enabled:bool,checked_at_ms:u64,expires_at_ms:u64,daily_cpu_us:u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerScopeWire{
    consent:ConsentWire,day_start_ms:u64,day_end_ms:u64,per_turn_cpu_us:u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredScope{day_start_ms:u64,day_end_ms:u64,per_turn_cpu_us:u64}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredResource{require_ac:bool,min_battery_percent:u64,min_free_bytes:u64,allow_low_power:bool}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredDiagnostic{day_start_ms:u64,day_end_ms:u64,diagnostic_cpu_us:u64,diagnostic_sequence:u64,approved:bool}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredPolicy{
    version:u64,key_service:String,consent:ConsentWire,scope:StoredScope,
    execution_allowed:bool,owner_priority_clear:bool,local_stop_clear:bool,
    resource_policy:StoredResource,diagnostics:Vec<StoredDiagnostic>,grants:Vec<Value>,
}
/// Initial publication only. The original enrollment and independently
/// authenticated Agent are verified by the caller, and the original ledger
/// stays locked through both add-only writes. No stored lease grant accepted.
pub fn validate_install_policy(raw:&[u8],service:&str,binding:&crate::node_enrollment::EnrollmentBinding,
    device:&aegis_node_core::device::store::CpuTimeDevice,now:u64)->bool{
    let Ok(p)=serde_json::from_slice::<StoredPolicy>(raw)else{return false;};
    let c=p.consent;let s=p.scope;let r=p.resource_policy;
    let Some(agent)=binding.identity.agent.as_deref()else{return false;};
    let start=device.starts_at_ms();let end=device.expires_at_ms();
    let _explicit_resource_choices=(r.require_ac,r.allow_low_power);
    if raw.is_empty()||raw.len()>16384||service.is_empty()||service.len()>128||
        p.version!=1||p.key_service!=service||binding.platform!=Platform::Macos||
        device.node_id()!=binding.identity.node||!device.unresolved().is_empty()||device.pending_claim().is_some()||
        c.origin!=binding.identity.origin||c.owner_id!=binding.identity.owner||c.agent_id!=agent||
        c.node_id!=binding.identity.node||c.key_generation!=binding.identity.key_generation||
        c.public_key_fingerprint!=binding.identity.public_key_fingerprint||
        c.owner_policy_generation==0||c.owner_policy_generation>JSON_SAFE_MAX||
        c.profile!="cpu_time_us_v1"||!c.enabled||!p.execution_allowed||!p.owner_priority_clear||!p.local_stop_clear||
        start==0||end<=start||end-start>86_400_000||now<start||now>=end||
        s.day_start_ms!=start||s.day_end_ms!=end||s.per_turn_cpu_us!=2_000_000||
        c.daily_cpu_us<s.per_turn_cpu_us||c.daily_cpu_us>JSON_SAFE_MAX||
        !device.matches_allocated_day(start,end,c.daily_cpu_us)||
        c.checked_at_ms<start||c.checked_at_ms>now||c.expires_at_ms<=now||
        c.expires_at_ms>end||c.expires_at_ms>binding.expires_at_ms||
        now-c.checked_at_ms>=60_000||r.min_battery_percent>100||
        r.min_free_bytes==0||r.min_free_bytes>JSON_SAFE_MAX||!p.grants.is_empty()||p.diagnostics.len()>16{
        return false;
    }
    let mut seen=std::collections::BTreeSet::new();
    p.diagnostics.iter().all(|d|d.day_start_ms==start&&d.day_end_ms==end&&
        d.diagnostic_cpu_us==4_000_000&&(1..=16).contains(&d.diagnostic_sequence)&&
        d.approved&&seen.insert(d.diagnostic_sequence))
}
// Memory-only local scope resolution. Not a Hub lease issuer. The common
// execution/return engine independently checks the fresh authenticated
// Hub binding before a debit, worker launch or result mutation.
fn hold_matches(a:&Attempt,h:&aegis_node_core::device::ClaimHold,key:&str)->bool{
    h.key==key&&h.mission==a.scope.mission&&h.agent==a.scope.agent&&
        h.required==a.reservation&&h.policy_revision>0&&h.policy_revision<=JSON_SAFE_MAX&&
        a.id==1&&a.scope.epoch==1&&a.reservation.ai_tokens==0&&a.reservation.compute_units==2_000_000
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SafetyWire{
    observed_at_ms:u64,valid_until_ms:u64,execution_allowed:bool,
    owner_priority_clear:bool,power_thermal_safe:bool,local_stop_clear:bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservationWire{idle_cpu_us:u64,free_bytes:u64,observed_at_ms:u64,valid_until_ms:u64}
#[derive(Clone)]
pub struct MacPolicy{
    host:Host,identity:DeviceIdentity,daily:u64,generation:u64,max_age:u64,min_free:u64,diagnostic_sequence:u64,
    last_valid:Option<u64>,window:Option<(u64,u64)>,turn:Option<(Attempt,u64)>,
}
impl MacPolicy{
    pub fn new(host:Host,identity:DeviceIdentity,r:&InstallRequest)->Self{
        Self{host,identity,daily:r.daily_cpu_us,generation:r.owner_policy_generation,
            max_age:r.consent_age_ms,min_free:r.min_free_bytes,diagnostic_sequence:r.diagnostic_sequence,last_valid:Some(0),window:None,turn:None}
    }
    fn call<T:for<'de> Deserialize<'de>>(&self,op:u32,input:Value)->Option<T>{
        let raw=serde_json::to_vec(&input).ok()?;
        if raw.len()>4096{return None;}
        serde_json::from_slice(&self.host.op(op,&raw,4096).ok()?).ok()
    }
    fn identity_request(&self)->Value{
        json!({"origin":self.identity.origin,"owner_id":self.identity.owner,
            "agent_id":self.identity.agent,"node_id":self.identity.node,
            "key_generation":self.identity.key_generation,
            "public_key_fingerprint":self.identity.public_key_fingerprint,
            "owner_policy_generation":self.generation,"profile":"cpu_time_us_v1"})
    }
    pub fn now(&self)->u64{self.host.clock_ms()}
    pub fn with_window(mut self,start:u64,end:u64)->Option<Self>{
        if start==0||end<=start||end-start>86_400_000||end>JSON_SAFE_MAX{return None;}
        self.window=Some((start,end));self.turn=None;Some(self)
    }
    fn consent_from(&self,d:ConsentWire,agent:&str,now:u64)->Option<DeviceConsent>{
        if d.owner_policy_generation!=self.generation||d.profile!="cpu_time_us_v1"||
            d.daily_cpu_us!=self.daily{return None;}
        let c=DeviceConsent{identity:DeviceIdentity{origin:d.origin,owner:d.owner_id,
            agent:Some(d.agent_id.clone()),node:d.node_id,key_generation:d.key_generation,
            public_key_fingerprint:d.public_key_fingerprint},authorized_agent:d.agent_id,
            enabled:d.enabled,checked_at_ms:d.checked_at_ms,expires_at_ms:d.expires_at_ms,
            limit:Budget{compute_units:d.daily_cpu_us,ai_tokens:0}};
        check_consent(&self.identity,agent,&c,now,self.max_age)?;Some(c)
    }
    fn scope(&self,agent:&str)->Option<(DeviceConsent,u64,u64)>{
        let (start,end)=self.window?;
        // op33 returns ONLY the independently stored owner scope, not a
        // lease, attempt, grant or policy revision supplied by the caller.
        let d:OwnerScopeWire=self.call(33,self.identity_request())?;
        let now=self.now();
        if d.day_start_ms!=start||d.day_end_ms!=end||now<start||now>=end||
            d.per_turn_cpu_us!=2_000_000||d.per_turn_cpu_us>self.daily||
            d.consent.expires_at_ms>end{return None;}
        let per_turn=d.per_turn_cpu_us;
        let c=self.consent_from(d.consent,agent,now)?;
        Some((c,per_turn,end))
    }
    pub fn scope_ready(&self)->bool{
        self.identity.agent.as_deref().is_some_and(|a|self.scope(a).is_some())
    }
    pub fn bind_turn(mut self,a:&Attempt,h:&aegis_node_core::device::ClaimHold,key:&str)->Option<Self>{
        if !hold_matches(a,h,key)||a.scope.node!=self.identity.node||
            self.identity.agent.as_deref()!=Some(a.scope.agent.as_str())||
            a.scope.expires_at_ms<=self.now()||!self.scope_ready(){return None;}
        self.turn=Some((a.clone(),h.policy_revision));Some(self)
    }
    pub fn ready(&self)->bool{
        let mut source=self.clone();
        let Some(agent)=self.identity.agent.as_deref()else{return false;};
        let Some(c)=DeviceConsentSource::current_cpu_time(&mut source,agent)else{return false;};
        let Some((s,now))=PlatformSafetySource::current(&mut source)else{return false;};
        check_consent(&self.identity,agent,&c,now,self.max_age).is_some()&&
            [s.execution_allowed,s.owner_priority_clear,s.power_thermal_safe,s.local_stop_clear]
                .iter().all(|v|*v==Some(true))
    }
    // This is a separate existing installer approval; it is not permission
    // to run a mission, nor a way to increase the main CPU allocation.
    pub fn diagnostic_approved(&self,start:u64,end:u64,cpu_us:u64)->bool{
        if cpu_us!=4_000_000||!self.ready(){return false;}
        let req=json!({"identity":self.identity_request(),"day_start_ms":start,"day_end_ms":end,
            "diagnostic_cpu_us":cpu_us,"diagnostic_sequence":self.diagnostic_sequence});
        let Ok(raw)=serde_json::to_vec(&req)else{return false;};
        self.host.op(34,&raw,0).is_ok()
    }
    pub fn observation(&self)->Option<MacObservation>{
        let o:ObservationWire=self.call(32,json!({}))?;
        let mut source=self.clone();
        let (s,now)=PlatformSafetySource::current(&mut source)?;
        MacObservation::checked(o.idle_cpu_us,o.observed_at_ms,o.valid_until_ms,
            o.free_bytes,self.min_free,s,now)
    }
}
impl DeviceConsentSource for MacPolicy{
    fn current(&mut self,_:&str)->Option<DeviceConsent>{None}
    fn current_cpu_time(&mut self,agent:&str)->Option<DeviceConsent>{
        let d:ConsentWire=self.call(30,self.identity_request())?;
        self.consent_from(d,agent,self.now())
    }
}
impl PlatformSafetySource for MacPolicy{
    fn current(&mut self)->Option<(PlatformSafety,u64)>{
        let d:SafetyWire=self.call(31,json!({}))?;
        let now=self.now();
        if d.observed_at_ms==0||d.observed_at_ms>now||now>=d.valid_until_ms||
            d.valid_until_ms>JSON_SAFE_MAX||d.valid_until_ms-d.observed_at_ms>1000{return None;}
        Some((PlatformSafety{platform:Platform::Macos,observed_at_ms:d.observed_at_ms,
            valid_until_ms:d.valid_until_ms,execution_allowed:Some(d.execution_allowed),
            owner_priority_clear:Some(d.owner_priority_clear),power_thermal_safe:Some(d.power_thermal_safe),
            local_stop_clear:Some(d.local_stop_clear)},now))
    }
}
impl LocalAuthority for MacPolicy{
    fn now_ms(&mut self)->u64{self.now()}
    fn current(&mut self,_:&Attempt)->Option<AdmissionGrant>{None}
    fn observation_valid_until_ms(&self)->Option<u64>{self.last_valid}
    fn current_cpu_time(&mut self,a:&Attempt)->Option<AdmissionGrant>{
        self.last_valid=Some(0);
        if a.scope.agent!=self.identity.agent.as_deref()?||a.scope.node!=self.identity.node||
            a.reservation.ai_tokens!=0||a.reservation.compute_units!=2_000_000{return None;}
        let (exact,revision)=self.turn.as_ref()?;
        if exact!=a{return None;}
        let revision=*revision;
        let (c,per_turn,end)=self.scope(&a.scope.agent)?;
        let now=self.now();
        if a.reservation.compute_units>per_turn{return None;}
        let until=c.checked_at_ms.checked_add(self.max_age)?.min(c.expires_at_ms)
            .min(a.scope.expires_at_ms).min(end);
        if now>=until{return None;}
        self.last_valid=Some(until);
        Some(AdmissionGrant{scope:a.scope.clone(),policy_revision:revision,required:a.reservation,
            owner_limit:Budget{compute_units:self.daily,ai_tokens:0},allowed:true,expires_at_ms:until})
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn mac_install_policy_binds_existing_window_identity_and_no_stored_grant(){
        use aegis_node_core::{device::store::CpuTimeDevice,admission::{ProfiledBudget,CPU_TIME_US_V1}};
        use std::{fs,os::unix::fs::DirBuilderExt};
        let dir=std::env::temp_dir().join(format!("aegis-mac-install-policy-{}",std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
        let _cleanup=Cleanup(dir.clone());
        let device=CpuTimeDevice::create(&dir,"nod_3333333333333333".into(),
            ProfiledBudget{profile:CPU_TIME_US_V1,budget:Budget{compute_units:10_000_000,ai_tokens:0}},100,500,10).unwrap();
        let binding=crate::node_enrollment::EnrollmentBinding{identity:DeviceIdentity{
            origin:"https://hub.example".into(),owner:"own_1111111111111111".into(),
            agent:Some("agt_2222222222222222".into()),node:"nod_3333333333333333".into(),
            key_generation:1,public_key_fingerprint:[3;32]},platform:Platform::Macos,
            credential_id:"fixture".into(),public_key_b64:"fixture".into(),expires_at_ms:600};
        let p=json!({"version":1,"key_service":"fixture","consent":{
            "origin":"https://hub.example","owner_id":"own_1111111111111111","agent_id":"agt_2222222222222222",
            "node_id":"nod_3333333333333333","key_generation":1,"public_key_fingerprint":vec![3u8;32],
            "owner_policy_generation":1,"profile":"cpu_time_us_v1","enabled":true,"checked_at_ms":100,
            "expires_at_ms":500,"daily_cpu_us":10_000_000},
            "scope":{"day_start_ms":100,"day_end_ms":500,"per_turn_cpu_us":2_000_000},
            "execution_allowed":true,"owner_priority_clear":true,"local_stop_clear":true,
            "resource_policy":{"require_ac":true,"min_battery_percent":50,"min_free_bytes":4096,"allow_low_power":false},
            "diagnostics":[{"day_start_ms":100,"day_end_ms":500,"diagnostic_cpu_us":4_000_000,
                "diagnostic_sequence":1,"approved":true}],"grants":[]});
        let check=|x:&Value|validate_install_policy(&serde_json::to_vec(x).unwrap(),"fixture",&binding,&device,110);
        assert!(check(&p));
        for (key,value) in [("version",json!(2)),("key_service",json!("other")),("grants",json!([{}])),
            ("local_stop_clear",json!(false)),("extra",json!(true))]{
            let mut bad=p.clone();bad[key]=value;assert!(!check(&bad));
        }
        let mut bad=p.clone();bad["scope"]["day_end_ms"]=json!(501);assert!(!check(&bad));
        let mut bad=p.clone();bad["consent"]["daily_cpu_us"]=json!(10_000_001);assert!(!check(&bad));
        let mut bad=p.clone();bad["consent"]["agent_id"]=json!("other");assert!(!check(&bad));
        let mut bad=p.clone();bad["diagnostics"]=json!([p["diagnostics"][0].clone(),p["diagnostics"][0].clone()]);
        assert!(!check(&bad));
        assert!(!validate_install_policy(&serde_json::to_vec(&p).unwrap(),"fixture",&binding,&device,500));
    }
    #[test]fn mac_scope_resolution_requires_original_hold_and_fixed_cpu_profile(){
        use aegis_node_core::{Scope,device::ClaimHold};
        let a=Attempt{scope:Scope{mission:"m".into(),agent:"a".into(),node:"n".into(),lease:"l".into(),
            epoch:1,expires_at_ms:500},id:1,reservation:Budget{compute_units:2_000_000,ai_tokens:0}};
        let mut h=ClaimHold{key:"original".into(),mission:"m".into(),agent:"a".into(),policy_revision:1,required:a.reservation};
        assert!(hold_matches(&a,&h,"original"));
        assert!(!hold_matches(&a,&h,"other"));
        h.required.compute_units+=1;assert!(!hold_matches(&a,&h,"original"));
        h.required=a.reservation;h.policy_revision=0;assert!(!hold_matches(&a,&h,"original"));
    }
    #[test]fn mac_execution_wire_rejects_unbounded_or_implicit_configuration(){
        let mut r=json!({"store_dir":"/private/store","native_dir":"/private/native",
            "memory_bytes":4096,"daily_cpu_us":10000000,"diagnostic_cpu_us":4000000,"diagnostic_sequence":1,
            "owner_policy_generation":1,"consent_age_ms":1000,"status_age_ms":1000,"min_free_bytes":4096});
        let decode=|x:&Value|InstallRequest::decode(&serde_json::to_vec(x).unwrap()).is_some();
        assert!(decode(&r));
        r["diagnostic_sequence"]=json!(0);assert!(!decode(&r));
        r["diagnostic_sequence"]=json!(17);assert!(!decode(&r));
        r["diagnostic_sequence"]=json!(1);
        r["owner_policy_generation"]=json!(0);assert!(!decode(&r));
        r["owner_policy_generation"]=json!(1);r["diagnostic_cpu_us"]=json!(8000000);assert!(!decode(&r));
        r["diagnostic_cpu_us"]=json!(4000000);r["min_free_bytes"]=json!(1);assert!(!decode(&r));
        assert!(Selection::decode(br#"{"issue":"mission","key":"original-key"}"#).is_some());
        assert!(Selection::decode(br#"{"issue":"mission","key":"short"}"#).is_none());
        assert!(Selection::decode(br#"{"issue":"mission","key":"original-key","allow":true}"#).is_none());
    }
}

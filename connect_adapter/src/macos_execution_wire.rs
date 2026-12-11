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
struct GrantWire{
    mission:String,agent:String,node:String,lease:String,epoch:u64,lease_expires_at_ms:u64,
    attempt_id:u64,policy_revision:u64,required_cpu_us:u64,owner_cpu_us:u64,
    owner_policy_generation:u64,checked_at_ms:u64,expires_at_ms:u64,allowed:bool,profile:String,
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
    last_valid:Option<u64>,
}
impl MacPolicy{
    pub fn new(host:Host,identity:DeviceIdentity,r:&InstallRequest)->Self{
        Self{host,identity,daily:r.daily_cpu_us,generation:r.owner_policy_generation,
            max_age:r.consent_age_ms,min_free:r.min_free_bytes,diagnostic_sequence:r.diagnostic_sequence,last_valid:Some(0)}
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
        if d.owner_policy_generation!=self.generation||d.profile!="cpu_time_us_v1"||
            d.daily_cpu_us!=self.daily{return None;}
        let c=DeviceConsent{identity:DeviceIdentity{origin:d.origin,owner:d.owner_id,
            agent:Some(d.agent_id.clone()),node:d.node_id,key_generation:d.key_generation,
            public_key_fingerprint:d.public_key_fingerprint},authorized_agent:d.agent_id,
            enabled:d.enabled,checked_at_ms:d.checked_at_ms,expires_at_ms:d.expires_at_ms,
            limit:Budget{compute_units:d.daily_cpu_us,ai_tokens:0}};
        check_consent(&self.identity,agent,&c,self.now(),self.max_age)?;
        Some(c)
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
        // Independent local grant lookup, not permission inferred from the
        // remote lease. Provider must reread its protected authorized task.
        let d:GrantWire=self.call(33,json!({"identity":self.identity_request(),"mission":a.scope.mission,
            "agent":a.scope.agent,"node":a.scope.node,"lease":a.scope.lease,"epoch":a.scope.epoch,
            "lease_expires_at_ms":a.scope.expires_at_ms,"attempt_id":a.id,
            "required_cpu_us":a.reservation.compute_units}))?;
        let now=self.now();
        if d.owner_policy_generation!=self.generation||d.profile!="cpu_time_us_v1"||
            d.mission!=a.scope.mission||d.agent!=a.scope.agent||d.node!=a.scope.node||
            d.lease!=a.scope.lease||d.epoch!=a.scope.epoch||d.lease_expires_at_ms!=a.scope.expires_at_ms||
            d.attempt_id!=a.id||d.required_cpu_us!=a.reservation.compute_units||d.owner_cpu_us!=self.daily||
            d.policy_revision==0||d.policy_revision>JSON_SAFE_MAX||!d.allowed||
            d.checked_at_ms==0||d.checked_at_ms>now||d.expires_at_ms<=now||
            d.expires_at_ms>a.scope.expires_at_ms||d.expires_at_ms>JSON_SAFE_MAX{return None;}
        let until=d.checked_at_ms.checked_add(self.max_age)?.min(d.expires_at_ms);
        if now>=until{return None;}
        self.last_valid=Some(until);
        Some(AdmissionGrant{scope:a.scope.clone(),policy_revision:d.policy_revision,required:a.reservation,
            owner_limit:Budget{compute_units:self.daily,ai_tokens:0},allowed:true,expires_at_ms:d.expires_at_ms})
    }
}

#[cfg(test)]
mod tests{
    use super::*;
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

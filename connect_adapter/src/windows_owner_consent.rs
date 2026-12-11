//! Actual protected Windows DeviceConsentSource, not a caller-provided
//! bool or mission-derived authorization. Uses existing DPAPI/NTFS root,
//! exact original enrollment identity and current immutable local policy.
use crate::device_authority::{DeviceConsent,DeviceConsentSource,DeviceIdentity};
use aegis_node_core::{Budget,admission::JSON_SAFE_MAX,
    device::{windows_owner_consent::{self,ProtectedConsent},windows_key::DeviceKeyVault}};
use serde::{Deserialize,Serialize};
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    version:u32, origin:String, owner:String, agent:String,node:String,
    key_generation:u64, fingerprint:[u8;32], cpu_us:u64,expires_at_ms:u64,
}
fn tag(slot:&[u8;32],owner:&str,agent:&str)->Option<[u8;32]>{
    if *slot==[0;32]||!crate::node_enrollment::id(owner,"own_")||!crate::node_enrollment::id(agent,"agt_"){return None;}
    let mut bytes=b"aegis.windows.owner-consent.v1\0".to_vec();
    bytes.extend_from_slice(slot);bytes.extend_from_slice(owner.as_bytes());bytes.push(0);
    bytes.extend_from_slice(agent.as_bytes());
    Some(DeviceKeyVault::sha256(&bytes))
}
impl Policy{
    fn valid(&self,owner:&str,agent:&str,now:u64)->bool{
        self.version==1&&self.owner==owner&&self.agent==agent&&
        self.origin=="https://ai-agent-world-staging.tradefabric-ops.workers.dev"&&
        !self.node.is_empty()&&self.node.len()<=256&&self.key_generation>0&&self.fingerprint!=[0;32]&&
        now>0&&now<self.expires_at_ms&&self.expires_at_ms<=JSON_SAFE_MAX&&
        self.cpu_us>0&&self.cpu_us<=JSON_SAFE_MAX
    }
    fn identity(&self)->DeviceIdentity{
        DeviceIdentity{origin:self.origin.clone(),owner:self.owner.clone(),agent:Some(self.agent.clone()),
            node:self.node.clone(),key_generation:self.key_generation,public_key_fingerprint:self.fingerprint}
    }
}
pub(crate) fn create(receipt:&std::path::Path,slot:&[u8;32],identity:&DeviceIdentity,agent:&str,
    cpu_us:u64,expires_at_ms:u64,now:u64,reauthorize:bool)->Result<(),()>{
    if identity.agent.as_deref()!=Some(agent){return Err(());}
    let policy=Policy{version:1,origin:identity.origin.clone(),owner:identity.owner.clone(),agent:agent.into(),
        node:identity.node.clone(),key_generation:identity.key_generation,fingerprint:identity.public_key_fingerprint,
        cpu_us,expires_at_ms};
    if !policy.valid(&identity.owner,agent,now){return Err(());}
    let bytes=serde_json::to_vec(&policy).map_err(|_|())?;
    windows_owner_consent::create_installation_consent(receipt,&tag(slot,&identity.owner,agent).ok_or(())?,&bytes,reauthorize).map_err(|_|())
}
pub(crate) fn stop(receipt:&std::path::Path,slot:&[u8;32],owner:&str,agent:&str)->Result<(),()>{
    windows_owner_consent::stop_installation_consent(receipt,&tag(slot,owner,agent).ok_or(())?).map_err(|_|())
}
pub(crate) struct OwnerConsent<T>{
    guard:ProtectedConsent, policy:Policy,clock:T,last:u64,stopped:bool,
}
impl<T:Fn()->u64> OwnerConsent<T>{
    pub(crate) fn stop_directory(&self)->&std::path::Path{self.guard.stop_directory()}
    pub(crate) fn open(receipt:&std::path::Path,slot:&[u8;32],owner:&str,agent:&str,clock:T)->Result<Self,()>{
        let now=clock();
        let (guard,policy)=windows_owner_consent::read_installation_consent(receipt,&tag(slot,owner,agent).ok_or(())?,|bytes|{
            let p:Policy=serde_json::from_slice(bytes).ok()?;
            p.valid(owner,agent,now).then_some(p)
        }).map_err(|_|())?;
        Ok(Self{guard,policy,clock,last:now,stopped:false})
    }
}
impl<T:Fn()->u64> DeviceConsentSource for OwnerConsent<T>{
    fn current(&mut self,_:&str)->Option<DeviceConsent>{None} // CPU-only profile
    fn current_cpu_time(&mut self,agent:&str)->Option<DeviceConsent>{
        let now=(self.clock)();
        if self.stopped||now<self.last||!self.guard.stop_clear()||
            !self.policy.valid(&self.policy.owner,agent,now){
            self.stopped=true;return None;
        }
        self.last=now;
        Some(DeviceConsent{identity:self.policy.identity(),authorized_agent:agent.to_owned(),
            enabled:true,checked_at_ms:now,expires_at_ms:self.policy.expires_at_ms,
            limit:Budget{compute_units:self.policy.cpu_us,ai_tokens:0}})
    }
}

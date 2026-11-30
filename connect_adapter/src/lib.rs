//! Owner-runtime composition. Reuses the existing supervisor, durable device
//! and Connect transport; no new grant issuer, queue, scheduler or worker engine.
//! JSON library versions are shared with AEGIS OS; Core remains dependency-free.
use aegis_node_core::{Attempt,Budget,Candidate};
use aegis_node_core::admission::{AdmissionGrant,Resources,JSON_SAFE_MAX};
use aegis_node_core::hub_binding::HubBinding;
use aegis_node_core::supervisor::{Supervisor,WorkerProvider,Progress,RunError};
use aegis_node_core::device::store::{DurableDevice,StoreError};
use aegis_node_core::connect_transport::{ConnectTransport,ConnectReply,TransportError};
use serde::Deserialize;
use std::path::Path;

#[derive(Debug)]
pub enum BridgeError{Transport(TransportError),Envelope,Store(StoreError),Runtime(RunError)}
impl From<TransportError> for BridgeError{fn from(e:TransportError)->Self{Self::Transport(e)}}
impl From<StoreError> for BridgeError{fn from(e:StoreError)->Self{Self::Store(e)}}
impl From<RunError> for BridgeError{fn from(e:RunError)->Self{Self::Runtime(e)}}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<T>{ok:bool,contract:u64,command:String,#[serde(rename="as")]handle:String,data:T}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireBudget{compute_units:u64,ai_tokens:u64}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireBinding{issue_id:String,agent_id:String,lease_id:String,policy_revision:u64,
    required:WireBudget,checked_at:u64,expires_at:u64}
#[derive(Deserialize)]
#[serde(tag="status",deny_unknown_fields)]
enum WireReceipt{
    #[serde(rename="UNKNOWN")] Unknown,
    #[serde(rename="SUBMITTED_FOR_REVIEW")] Submitted{issue_id:String,agent_id:String,lease_id:String,
        artifact_sha256:String,criteria_revision:u64}
}
#[derive(Debug,PartialEq,Eq)]
pub enum ReturnState{Unknown,SubmittedForReview}
fn decode<T:serde::de::DeserializeOwned>(reply:ConnectReply,command:&str,handle:&str)->Result<T,BridgeError>{
    if reply.exit!=0{return Err(BridgeError::Envelope)}
    let e:Envelope<T>=serde_json::from_str(&reply.envelope).map_err(|_|BridgeError::Envelope)?;
    if !e.ok||e.contract!=1||e.command!=command||e.handle!=handle{return Err(BridgeError::Envelope)}
    Ok(e.data)
}
fn safe_id(s:&str)->bool{!s.is_empty()&&s.len()<=256&&s.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'|b'.'|b':'))}
fn binding(reply:ConnectReply,handle:&str,a:&Attempt,revision:u64)->Result<HubBinding,BridgeError>{
    let b:WireBinding=decode(reply,"execution-binding",handle)?;
    let required=Budget{compute_units:b.required.compute_units,ai_tokens:b.required.ai_tokens};
    if !safe_id(&b.issue_id)||!safe_id(&b.agent_id)||!safe_id(&b.lease_id)||
        b.issue_id!=a.scope.mission||b.agent_id!=a.scope.agent||b.lease_id!=a.scope.lease||
        b.policy_revision!=revision||revision==0||revision>JSON_SAFE_MAX||
        required!=a.reservation||required.compute_units>JSON_SAFE_MAX||required.ai_tokens>JSON_SAFE_MAX||
        (required.compute_units==0&&required.ai_tokens==0)||b.checked_at==0||
        b.checked_at>JSON_SAFE_MAX||b.expires_at>JSON_SAFE_MAX||b.expires_at<=b.checked_at{
        return Err(BridgeError::Envelope)
    }
    Ok(HubBinding{issue_id:b.issue_id,agent_id:b.agent_id,lease_id:b.lease_id,policy_revision:revision,
        required,checked_at_ms:b.checked_at,expires_at_ms:b.expires_at})
}
fn receipt(reply:ConnectReply,handle:&str,c:&Candidate)->Result<ReturnState,BridgeError>{
    match decode::<WireReceipt>(reply,"execution-return",handle)?{
        WireReceipt::Unknown=>Ok(ReturnState::Unknown),
        WireReceipt::Submitted{issue_id,agent_id,lease_id,artifact_sha256,criteria_revision}=>{
            let digest=c.artifact_sha256.iter().map(|b|format!("{b:02x}")).collect::<String>();
            if issue_id!=c.attempt.scope.mission||agent_id!=c.attempt.scope.agent||lease_id!=c.attempt.scope.lease||
                c.policy_revision!=Some(criteria_revision)||artifact_sha256!=digest{return Err(BridgeError::Envelope)}
            Ok(ReturnState::SubmittedForReview)
        }
    }
}
/// Caller-owned live local authorization. No value from the Hub or candidate
/// file can manufacture this grant. Time must be trusted UTC milliseconds.
pub trait LocalAuthority{
    fn now_ms(&mut self)->u64;
    fn current(&mut self,attempt:&Attempt)->Option<AdmissionGrant>;
}
pub struct ConnectSession{transport:ConnectTransport,handle:String,max_age_ms:u64}
impl ConnectSession{
    pub fn new(transport:ConnectTransport,handle:String,max_age_ms:u64)->Result<Self,BridgeError>{
        if !safe_id(&handle)||max_age_ms==0||max_age_ms>60_000{return Err(BridgeError::Envelope)}
        Ok(Self{transport,handle,max_age_ms})
    }
    fn refresh<A:LocalAuthority>(&self,a:&Attempt,revision:u64,local:&mut A)->Option<(HubBinding,AdmissionGrant,u64)>{
        // Read the independent local authority AFTER the bounded network read.
        let reply=self.transport.binding(&a.scope.mission).ok()?;
        let b=binding(reply,&self.handle,a,revision).ok()?;
        let g=local.current(a)?;
        let now=local.now_ms();
        b.admission(&g,now,self.max_age_ms).ok()?;
        Some((b,g,now))
    }
    /// One existing OS trigger/tick, not a scheduling loop. A failed refresh
    /// drives the active worker's existing cancellation path rather than
    /// returning early and leaving the worker running.
    pub fn step<P:WorkerProvider,A:LocalAuthority>(&self,supervisor:&mut Supervisor<P>,attempt:&Attempt,
        revision:u64,resources:Resources,local:&mut A)->Result<Progress,BridgeError>{
        let fresh=self.refresh(attempt,revision,local);
        let now=local.now_ms();
        let (b,g)=fresh.as_ref().map(|(b,g,_)|(Some(b),Some(g))).unwrap_or((None,None));
        Ok(supervisor.drive_bound(attempt,resources,now,b,g,self.max_age_ms)?)
    }
    /// Exact result from trusted worker output. No mutation outside the
    /// durable device lock and the two fresh local/Hub authorization checks.
    pub fn dispatch<A:LocalAuthority>(&self,store:&DurableDevice,c:&Candidate,origin:&str,key:&str,
        content:&str,local:&mut A)->Result<ReturnState,BridgeError>{
        let revision=c.policy_revision.ok_or(BridgeError::Envelope)?;
        let exact=store.candidate(&c.attempt.scope.lease)?.ok_or(BridgeError::Envelope)?;
        if &exact!=c{return Err(BridgeError::Envelope)}
        let reply=store.dispatch_return(&c.attempt.scope.lease,origin,&self.handle,key,content,c.artifact_sha256,
            self.max_age_ms,|persisted|self.refresh(&persisted.attempt,revision,local),|path|self.transport.submit(path))??;
        receipt(reply,&self.handle,c)
    }
    /// Read-only recovery can proceed after local grant or lease expiry.
    /// Only exact persisted candidate identity and artifact are returned.
    pub fn recover(&self,c:&Candidate,path:&Path)->Result<ReturnState,BridgeError>{
        receipt(self.transport.recover(path)?,&self.handle,c)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use aegis_node_core::Scope;
    fn attempt()->Attempt{Attempt{scope:Scope{mission:"issue-1".into(),agent:"agt_a".into(),node:"node".into(),
        lease:"lease_a".into(),epoch:1,expires_at_ms:200},id:1,reservation:Budget{compute_units:30,ai_tokens:10}}}
    fn reply(command:&str,data:&str)->ConnectReply{ConnectReply{exit:0,envelope:format!(r#"{{"ok":true,"contract":1,"command":"{command}","as":"agent","data":{data}}}"#)}}
    #[test]fn exact_binding_rejects_duplicate_wrong_scope_and_bad_numbers(){
        let a=attempt();
        let data=r#"{"issue_id":"issue-1","agent_id":"agt_a","lease_id":"lease_a","policy_revision":1,"required":{"compute_units":30,"ai_tokens":10},"checked_at":100,"expires_at":200}"#;
        assert_eq!(binding(reply("execution-binding",data),"agent",&a,1).unwrap().agent_id,"agt_a");
        for bad in [data.replace("agt_a","agt_b"),data.replace("lease_a","lease_b"),
            data.replace("\"policy_revision\":1","\"policy_revision\":1,\"policy_revision\":1"),
            data.replace("\"compute_units\":30","\"compute_units\":30.5"),data.replace("\"checked_at\":100","\"checked_at\":0")]{
            assert!(binding(reply("execution-binding",&bad),"agent",&a,1).is_err());
        }
        assert!(binding(reply("execution-return",data),"agent",&a,1).is_err());
        assert!(binding(reply("execution-binding",data),"other",&a,1).is_err());
    }
    #[test]fn receipt_is_exact_and_never_acceptance(){
        let c=Candidate{attempt:attempt(),policy_revision:Some(1),artifact_sha256:[1;32]};
        let data=format!(r#"{{"status":"SUBMITTED_FOR_REVIEW","issue_id":"issue-1","agent_id":"agt_a","lease_id":"lease_a","artifact_sha256":"{}","criteria_revision":1}}"#,"01".repeat(32));
        assert_eq!(receipt(reply("execution-return",&data),"agent",&c).unwrap(),ReturnState::SubmittedForReview);
        assert_eq!(receipt(reply("execution-return",r#"{"status":"UNKNOWN"}"#),"agent",&c).unwrap(),ReturnState::Unknown);
        for bad in [data.replace("SUBMITTED_FOR_REVIEW","ACCEPTED"),data.replace("lease_a","lease_b"),data.replace("01","02"),
            data.replace("\"criteria_revision\":1","\"criteria_revision\":2")]{
            assert!(receipt(reply("execution-return",&bad),"agent",&c).is_err());
        }
    }
}

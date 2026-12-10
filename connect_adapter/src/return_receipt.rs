//! Portable historical execution receipt validator. No work authority.
use serde::Deserialize;
use aegis_node_core::Candidate;
use crate::exact_cpu_contract::{present_profile,WireBudget,safe_id};
#[derive(Deserialize)]
#[serde(tag="status",deny_unknown_fields)]
pub(crate) enum WireReceipt{
    // Internally tagged unit variants discard extra map fields in Serde.
    // An empty struct variant applies deny_unknown_fields to UNKNOWN too.
    #[serde(rename="UNKNOWN")] Unknown{},
    #[serde(rename="SUBMITTED_FOR_REVIEW")] Submitted{issue_id:String,agent_id:String,lease_id:String,
        artifact_sha256:String,criteria_revision:u64,#[serde(default,deserialize_with="present_uses")] uses:Option<Vec<WireUse>>,
        #[serde(default,deserialize_with="present_profile")] resource_profile:Option<String>}
}
#[derive(Deserialize,Debug,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct WireUse{pub(crate) artifact_id:String,pub(crate) sha256:String}
// Missing means legacy. A present field must be a real, nonempty list;
 // null or [] cannot impersonate an omitted declaration.
pub(crate) fn present_uses<'de,D:serde::Deserializer<'de>>(d:D)->Result<Option<Vec<WireUse>>,D::Error>{
    let raw=Vec::<WireUse>::deserialize(d)?;
    if raw.is_empty(){return Err(serde::de::Error::custom("empty uses field"))}
    Ok(Some(raw))
}

#[derive(Debug,PartialEq,Eq)]
pub enum ReturnState{Unknown,SubmittedForReview}

pub(crate) fn validate_receipt(receipt:WireReceipt,c:&Candidate,expected:&[WireUse],profile:Option<&str>)->Result<ReturnState,()>{
    match receipt{
        WireReceipt::Unknown{}=>Ok(ReturnState::Unknown),
        WireReceipt::Submitted{issue_id,agent_id,lease_id,artifact_sha256,criteria_revision,uses,resource_profile}=>{
            let digest=hex(&c.artifact_sha256);
            if issue_id!=c.attempt.scope.mission||agent_id!=c.attempt.scope.agent||lease_id!=c.attempt.scope.lease||
                c.policy_revision!=Some(criteria_revision)||artifact_sha256!=digest||resource_profile.as_deref()!=profile{return Err(());}
            match uses{
                None if expected.is_empty()=>{},
                Some(raw) if !expected.is_empty()&&raw.as_slice()==expected=>{},
                _=>return Err(())
            }
            Ok(ReturnState::SubmittedForReview)
        }
    }
}
fn hex(bytes:&[u8])->String{bytes.iter().map(|b|format!("{b:02x}")).collect()}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Spool{version:u32,hub_origin:String,agent_handle:String,candidate:FixedCandidate}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FixedCandidate{issue_id:String,agent_id:String,lease_id:String,policy_revision:u64,required:WireBudget,
    content:String,artifact_sha256:String,retry_key:String,local_allowed:bool}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent{version:u32,candidate_sha256:String,retry_key:String}
// Windows fixed worker has no artifact inputs. Reject any other spool
// shape rather than invent its declarations, normalized content or key.
pub(crate) fn fixed_return_payload(raw:&[u8],intent:&[u8],c:&Candidate,origin:&str,handle:&str,
    hash:impl Fn(&[u8])->[u8;32])->Result<serde_json::Value,()>{
    if raw.is_empty()||raw.len()>262144||intent.is_empty()||intent.len()>4096{return Err(());}
    let s:Spool=serde_json::from_slice(raw).map_err(|_|())?;
    let i:Intent=serde_json::from_slice(intent).map_err(|_|())?;
    let a=&c.attempt;let v=s.candidate;
    let digest=hex(&c.artifact_sha256);
    if s.version!=1||s.hub_origin!=origin||s.agent_handle!=handle||!v.local_allowed||
        i.version!=1||i.candidate_sha256!=hex(&hash(raw))||i.retry_key!=v.retry_key||
        !(8..=80).contains(&v.retry_key.len())||!v.retry_key.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'))||
        !safe_id(&v.issue_id)||!safe_id(&v.agent_id)||!safe_id(&v.lease_id)||
        v.issue_id!=a.scope.mission||v.agent_id!=a.scope.agent||v.lease_id!=a.scope.lease||
        c.policy_revision!=Some(v.policy_revision)||v.policy_revision==0||
        v.required.profile.as_deref()!=Some(aegis_node_core::admission::CPU_TIME_US_V1)||
        !v.required.valid_profile()||v.required.compute_units!=a.reservation.compute_units||
        v.required.ai_tokens!=a.reservation.ai_tokens||v.artifact_sha256!=digest||
        v.content!=aegis_node_core::worker_contract::fixed_artifact()||hex(&hash(v.content.as_bytes()))!=digest{
        return Err(());
    }
    Ok(serde_json::json!({"issue_id":v.issue_id,"execution_receipt":{
        "agent_id":v.agent_id,"lease_id":v.lease_id,"criteria_revision":v.policy_revision,
        "artifact_sha256":digest,"retry_key":v.retry_key,"content":v.content,
        "resource_profile":aegis_node_core::admission::CPU_TIME_US_V1}}))
}
// Build first submission from the exact original immutable journal.
#[cfg(any(windows,test))]
pub(crate) fn first_fixed_return_payload(raw:&[u8],intent:&[u8],c:&Candidate,origin:&str,handle:&str,
    hash:impl Fn(&[u8])->[u8;32])->Result<(String,serde_json::Value),()>{
    let v=fixed_return_payload(raw,intent,c,origin,handle,hash)?;
    let e=&v["execution_receipt"];
    let key=e["retry_key"].as_str().ok_or(())?.to_owned();
    let payload=serde_json::json!({"issue_id":v["issue_id"],"criteria_revision":e["criteria_revision"],
        "content":e["content"],"execution_return":{"lease_id":e["lease_id"],
        "artifact_sha256":e["artifact_sha256"],"resource_profile":e["resource_profile"]}});
    Ok((key,payload))
}
#[cfg(any(windows,test))]
pub(crate) fn parse_first_fixed_return(raw:&[u8],c:&Candidate)->Result<ReturnState,()>{
    let v:serde_json::Value=serde_json::from_slice(raw).map_err(|_|())?;
    let digest=hex(&c.artifact_sha256);
    if v["issue_id"].as_str()!=Some(c.attempt.scope.mission.as_str())||
        v["artifact_sha256"].as_str()!=Some(digest.as_str())||
        v["criteria_revision"].as_u64()!=c.policy_revision||
        v["resource_profile"].as_str()!=Some(aegis_node_core::admission::CPU_TIME_US_V1)||
        v.get("uses").is_some(){return Err(());}
    // Not durable receipt authority: an exact historical review.get is required.
    Ok(ReturnState::SubmittedForReview)
}
pub(crate) fn parse_fixed_return(raw:&[u8],c:&Candidate)->Result<ReturnState,()>{
    let v:serde_json::Value=serde_json::from_slice(raw).map_err(|_|())?;
    let receipt=serde_json::from_value(v.get("execution_receipt").cloned().ok_or(())?).map_err(|_|())?;
    validate_receipt(receipt,c,&[],Some(aegis_node_core::admission::CPU_TIME_US_V1))
}

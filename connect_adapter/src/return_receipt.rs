//! Portable historical execution receipt validator. No work authority.
use serde::Deserialize;
use aegis_node_core::{Candidate,admission::JSON_SAFE_MAX,device::execution_proof::{CpuUsageClaim,NodeExecutionProof}};
use crate::exact_cpu_contract::{present_profile,WireBudget,safe_id};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VerifiedNode{node_id:String,key_generation:u64,verified_at:u64}
#[derive(Deserialize,Debug,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct WireCpuUsage{pub(crate) attempt_id:u64,pub(crate) reserved_cpu_us:u64,pub(crate) used_cpu_us:u64}
pub(crate) fn present_cpu_usage<'de,D:serde::Deserializer<'de>>(d:D)->Result<Option<WireCpuUsage>,D::Error>{
    Ok(Some(WireCpuUsage::deserialize(d)?))
}
#[derive(Deserialize)]
#[serde(tag="status",deny_unknown_fields)]
pub(crate) enum WireReceipt{
    // Internally tagged unit variants discard extra map fields in Serde.
    // An empty struct variant applies deny_unknown_fields to UNKNOWN too.
    #[serde(rename="UNKNOWN")] Unknown{},
    #[serde(rename="SUBMITTED_FOR_REVIEW")] Submitted{issue_id:String,agent_id:String,lease_id:String,
        artifact_sha256:String,criteria_revision:u64,#[serde(default,deserialize_with="present_uses")] uses:Option<Vec<WireUse>>,
        #[serde(default,deserialize_with="present_profile")] resource_profile:Option<String>,
        #[serde(default)] verified_node:Option<VerifiedNode>,
        #[serde(default,deserialize_with="present_cpu_usage")] cpu_usage:Option<WireCpuUsage>}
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

pub(crate) fn validate_receipt(receipt:WireReceipt,c:&Candidate,expected:&[WireUse],profile:Option<&str>,proof:Option<&NodeExecutionProof>)->Result<ReturnState,()>{
    match receipt{
        WireReceipt::Unknown{}=>Ok(ReturnState::Unknown),
        WireReceipt::Submitted{issue_id,agent_id,lease_id,artifact_sha256,criteria_revision,uses,resource_profile,verified_node,cpu_usage}=>{
            let digest=hex(&c.artifact_sha256);
            if issue_id!=c.attempt.scope.mission||agent_id!=c.attempt.scope.agent||lease_id!=c.attempt.scope.lease||
                c.policy_revision!=Some(criteria_revision)||artifact_sha256!=digest||resource_profile.as_deref()!=profile{return Err(());}
            match (proof,verified_node){
                (None,None)=>{},
                (Some(p),Some(v)) if v.node_id==p.node_id&&v.key_generation==p.key_generation&&v.verified_at>=p.issued_at_ms&&v.verified_at<=JSON_SAFE_MAX=>{},
                _=>return Err(()),
            }
            match (proof.and_then(|p|p.cpu_usage.as_ref()),cpu_usage){
                (None,None)=>{},
                (Some(p),Some(u)) if p.attempt_id==u.attempt_id&&p.reserved_cpu_us==u.reserved_cpu_us&&p.used_cpu_us==u.used_cpu_us=>{},
                _=>return Err(()),
            }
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
    content:String,artifact_sha256:String,retry_key:String,local_allowed:bool,
    node_proof:SpooledProof,cpu_usage:WireCpuUsage}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpooledProof{node_id:String,key_generation:u64,issued_at_ms:u64,signature_b64:String}
/// The original journal as a request body, with the proof its answer must echo.
pub(crate) struct FixedReturn{pub(crate) payload:serde_json::Value,pub(crate) proof:NodeExecutionProof}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent{version:u32,candidate_sha256:String,retry_key:String}
// Windows fixed worker has no artifact inputs. Reject any other spool
// shape rather than invent its declarations, normalized content or key.
pub(crate) fn fixed_return_payload(raw:&[u8],intent:&[u8],c:&Candidate,origin:&str,handle:&str,
    hash:impl Fn(&[u8])->[u8;32])->Result<FixedReturn,()>{
    if raw.is_empty()||raw.len()>262144||intent.is_empty()||intent.len()>4096{return Err(());}
    let s:Spool=serde_json::from_slice(raw).map_err(|_|())?;
    let i:Intent=serde_json::from_slice(intent).map_err(|_|())?;
    let a=&c.attempt;let v=s.candidate;
    let digest=hex(&c.artifact_sha256);
    let (p,u)=(&v.node_proof,&v.cpu_usage);
    if s.version!=2||p.node_id!=a.scope.node||p.key_generation==0||p.key_generation>JSON_SAFE_MAX||
        p.issued_at_ms==0||p.issued_at_ms>JSON_SAFE_MAX||p.signature_b64.len()!=88||!p.signature_b64.ends_with("==")||
        !p.signature_b64.as_bytes()[..86].iter().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'+'|b'/'))||
        u.attempt_id!=a.id||u.reserved_cpu_us!=a.reservation.compute_units||u.used_cpu_us==0||u.used_cpu_us>u.reserved_cpu_us||
        s.hub_origin!=origin||s.agent_handle!=handle||!v.local_allowed||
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
    let proof=NodeExecutionProof{node_id:v.node_proof.node_id,key_generation:v.node_proof.key_generation,
        issued_at_ms:v.node_proof.issued_at_ms,signature_b64:v.node_proof.signature_b64,
        cpu_usage:Some(CpuUsageClaim{attempt_id:v.cpu_usage.attempt_id,reserved_cpu_us:v.cpu_usage.reserved_cpu_us,used_cpu_us:v.cpu_usage.used_cpu_us})};
    let (node_proof,cpu_usage)=(
        serde_json::json!({"node_id":proof.node_id,"key_generation":proof.key_generation,"issued_at_ms":proof.issued_at_ms,"signature_b64":proof.signature_b64}),
        serde_json::json!({"attempt_id":v.cpu_usage.attempt_id,"reserved_cpu_us":v.cpu_usage.reserved_cpu_us,"used_cpu_us":v.cpu_usage.used_cpu_us}));
    let payload=serde_json::json!({"issue_id":v.issue_id,"execution_receipt":{
        "agent_id":v.agent_id,"lease_id":v.lease_id,"criteria_revision":v.policy_revision,
        "artifact_sha256":digest,"retry_key":v.retry_key,"content":v.content,
        "resource_profile":aegis_node_core::admission::CPU_TIME_US_V1,"node_proof":node_proof,"cpu_usage":cpu_usage}});
    Ok(FixedReturn{payload,proof})
}
// Build first submission from the exact original immutable journal.
#[cfg(any(windows,test))]
pub(crate) fn first_fixed_return_payload(raw:&[u8],intent:&[u8],c:&Candidate,origin:&str,handle:&str,
    hash:impl Fn(&[u8])->[u8;32])->Result<(String,serde_json::Value),()>{
    let v=fixed_return_payload(raw,intent,c,origin,handle,hash)?.payload;
    let e=&v["execution_receipt"];
    let key=e["retry_key"].as_str().ok_or(())?.to_owned();
    let payload=serde_json::json!({"issue_id":v["issue_id"],"criteria_revision":e["criteria_revision"],
        "content":e["content"],"execution_return":{"lease_id":e["lease_id"],
        "artifact_sha256":e["artifact_sha256"],"resource_profile":e["resource_profile"],
        "node_proof":e["node_proof"],"cpu_usage":e["cpu_usage"]}});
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
/// Names of the fields only, for support: never a value.
#[cfg(any(windows,test))]
pub(crate) fn shape(raw:&[u8])->String{
    let v:serde_json::Value=serde_json::from_slice(raw).unwrap_or_default();
    let keys=|v:&serde_json::Value|v.as_object().map(|o|o.keys().cloned().collect::<Vec<_>>().join(",")).unwrap_or_default();
    format!("[{}] [{}] [{}] [{}]",keys(&v),keys(&v["execution_receipt"]),keys(&v["execution_receipt"]["verified_node"]),keys(&v["execution_receipt"]["cpu_usage"]))
}
pub(crate) fn parse_fixed_return(raw:&[u8],c:&Candidate,proof:&NodeExecutionProof)->Result<ReturnState,()>{
    let v:serde_json::Value=serde_json::from_slice(raw).map_err(|_|())?;
    let receipt=serde_json::from_value(v.get("execution_receipt").cloned().ok_or(())?).map_err(|_|())?;
    validate_receipt(receipt,c,&[],Some(aegis_node_core::admission::CPU_TIME_US_V1),Some(proof))
}

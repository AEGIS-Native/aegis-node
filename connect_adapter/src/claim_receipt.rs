//! Common historical claim receipt validation. No grant, join or retry.
use serde::Deserialize;
use aegis_node_core::admission::JSON_SAFE_MAX;
use crate::exact_cpu_contract::{R4_MODE,present_mode,present_profile,safe_id};
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ClaimedLease{pub issue_id:String,pub agent_id:String,pub lease_id:String,pub expires_at_ms:u64}

/// NI13 s7: a PARALLEL mission answers a claim with the agent's own ATTEMPT: the issue id "<mission>:<16 lowercase hex>", the mission id and candidate:true,
/// all three together or none. A legacy answer must name exactly the selected id and carry neither field.
pub(crate) fn answers_selected(selected:&str,issue_id:&str,mission_id:Option<&str>,candidate:Option<bool>)->bool{
    match (mission_id,candidate){
        (None,None)=>issue_id==selected,
        (Some(m),Some(true))=>m==selected&&issue_id.strip_prefix(selected).and_then(|r|r.strip_prefix(':'))
            .is_some_and(|hex|hex.len()==16&&hex.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))),
        _=>false,
    }
}

#[derive(Debug,PartialEq,Eq)]
pub enum ClaimReceipt{Unknown,Claimed(ClaimedLease)}
#[derive(Deserialize)]
#[serde(tag="status",deny_unknown_fields)]
pub(crate) enum WireClaimReceipt{
    #[serde(rename="UNKNOWN")] Unknown{},
    #[serde(rename="CLAIMED")] Claimed{issue_id:String,agent_id:String,lease_id:String,expires_at:u64,
        #[serde(default)] mission_id:Option<String>,#[serde(default)] candidate:Option<bool>,
        #[serde(default,deserialize_with="present_profile")] resource_profile:Option<String>,
        #[serde(default,deserialize_with="present_mode")] execution_mode:Option<String>},
}

pub(crate) fn validate_claim_receipt(receipt:WireClaimReceipt,selected:&str,agent:&str,
    profile:Option<&str>,mode:Option<&str>,serial_only:bool)->Result<ClaimReceipt,()>{
    if !safe_id(selected)||!safe_id(agent){return Err(());}
    match receipt{
        WireClaimReceipt::Unknown{}=>Ok(ClaimReceipt::Unknown),
        WireClaimReceipt::Claimed{issue_id,agent_id,lease_id,expires_at,mission_id,candidate,resource_profile,execution_mode}=>{
            if execution_mode.as_deref()!=mode||resource_profile.as_deref()!=profile||!answers_selected(selected,&issue_id,mission_id.as_deref(),candidate)||
                (serial_only&&(mission_id.is_some()||candidate.is_some()))||
                agent_id!=agent||!safe_id(&agent_id)||!safe_id(&lease_id)||expires_at==0||expires_at>JSON_SAFE_MAX{
                return Err(());
            }
            Ok(ClaimReceipt::Claimed(ClaimedLease{issue_id,agent_id,lease_id,expires_at_ms:expires_at}))
        }
    }
}
// Exact first serial claim, projected into the existing receipt validator.
#[cfg(any(windows,test))]
pub(crate) fn parse_first_cpu_claim(raw:&[u8],hold:&aegis_node_core::device::ClaimHold)->Result<ClaimedLease,()>{
    use aegis_node_core::admission::CPU_TIME_US_V1;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct First{issue_id:String,holder:String,lease_id:String,expires_at:u64,resource_profile:String,execution_mode:String}
    let v:First=serde_json::from_slice(raw).map_err(|_|())?;
    if hold.required.ai_tokens!=0||hold.required.compute_units==0||
        hold.required.compute_units>JSON_SAFE_MAX||hold.policy_revision==0||hold.policy_revision>JSON_SAFE_MAX{return Err(());}
    let wire=WireClaimReceipt::Claimed{issue_id:v.issue_id,agent_id:v.holder,lease_id:v.lease_id,
        expires_at:v.expires_at,mission_id:None,candidate:None,resource_profile:Some(v.resource_profile),execution_mode:Some(v.execution_mode)};
    match validate_claim_receipt(wire,&hold.mission,&hold.agent,Some(CPU_TIME_US_V1),Some(R4_MODE),true)?{
        ClaimReceipt::Claimed(v)=>Ok(v),_=>Err(())
    }
}
pub(crate) fn parse_cpu_claim_data(raw:&[u8],hold:&aegis_node_core::device::ClaimHold)->Result<ClaimReceipt,()>{
    if hold.required.ai_tokens!=0||hold.required.compute_units==0||
        hold.required.compute_units>JSON_SAFE_MAX||hold.policy_revision==0||hold.policy_revision>JSON_SAFE_MAX{
        return Err(());
    }
    let v:serde_json::Value=serde_json::from_slice(raw).map_err(|_|())?;
    let receipt=serde_json::from_value(v.get("claim_receipt").cloned().ok_or(())?).map_err(|_|())?;
    validate_claim_receipt(receipt,&hold.mission,&hold.agent,Some(aegis_node_core::admission::CPU_TIME_US_V1),Some(R4_MODE),true)
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn first_serial_claim_rejects_wrong_identity_profile_or_parallel(){
        let h=aegis_node_core::device::ClaimHold{key:"original_key".into(),mission:"m1".into(),agent:"a1".into(),
            policy_revision:1,required:aegis_node_core::Budget{compute_units:20,ai_tokens:0}};
        let v=serde_json::json!({"issue_id":"m1","holder":"a1","lease_id":"lease1","expires_at":1000,"resource_profile":"cpu_time_us_v1","execution_mode":R4_MODE});
        let parse=|v:&serde_json::Value|parse_first_cpu_claim(&serde_json::to_vec(v).unwrap(),&h);
        assert_eq!(parse(&v).unwrap().lease_id,"lease1");
        for (k,x) in [("holder",serde_json::json!("wrong")),("issue_id",serde_json::json!("wrong")),
            ("resource_profile",serde_json::json!("legacy")),("execution_mode",serde_json::json!("OTHER")),("expires_at",serde_json::json!(0)),
            ("candidate",serde_json::json!(true))]{
            let mut bad=v.clone();bad[k]=x;assert!(parse(&bad).is_err());
        }
    }
    #[test]fn historical_serial_claim_requires_exact_profile_agent_and_issue(){
        let h=aegis_node_core::device::ClaimHold{key:"original-task".into(),mission:"m".into(),agent:"a".into(),
            policy_revision:1,required:aegis_node_core::Budget{compute_units:10,ai_tokens:0}};
        let ok=serde_json::json!({"claim_receipt":{"status":"CLAIMED","issue_id":"m","agent_id":"a",
            "lease_id":"l","expires_at":50,"resource_profile":aegis_node_core::admission::CPU_TIME_US_V1,"execution_mode":R4_MODE}});
        let parse=|v:&serde_json::Value|parse_cpu_claim_data(&serde_json::to_vec(v).unwrap(),&h);
        assert!(matches!(parse(&ok),Ok(ClaimReceipt::Claimed(_))));
        assert_eq!(parse(&serde_json::json!({"claim_receipt":{"status":"UNKNOWN"}})).unwrap(),ClaimReceipt::Unknown);
        for (k,v) in [("agent_id",serde_json::json!("b")),("issue_id",serde_json::json!("other")),
            ("resource_profile",serde_json::json!("wrong")),("candidate",serde_json::json!(true))]{
            let mut bad=ok.clone();bad["claim_receipt"][k]=v;assert!(parse(&bad).is_err());
        }
    }
}

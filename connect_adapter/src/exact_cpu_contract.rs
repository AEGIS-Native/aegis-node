//! Shared exact CPU mission read validator for Unix Connect and Windows.
//! Selection is metadata, not a grant, claim, capacity advertisement or work.
use serde::Deserialize;
use aegis_node_core::admission::JSON_SAFE_MAX;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WireBudget{pub(crate) compute_units:u64,pub(crate) ai_tokens:u64,
    #[serde(default,deserialize_with="present_profile")] pub(crate) profile:Option<String>}
pub(crate) fn present_profile<'de,D:serde::Deserializer<'de>>(d:D)->Result<Option<String>,D::Error>{
    let p=String::deserialize(d)?;
    if p.is_empty()||p.len()>64||!p.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'_'){
        return Err(serde::de::Error::custom("invalid resource profile"));
    }
    Ok(Some(p))
}
impl WireBudget{
    pub(crate) fn valid_profile(&self)->bool{
        // Unknown versioned profiles remain unselectable; only the known
        // CPU-only profile has local semantics here. Never strip its tag.
        self.profile.as_deref()!=Some(aegis_node_core::admission::CPU_TIME_US_V1)||
            (self.compute_units>0&&self.ai_tokens==0)
    }
}

pub(crate) fn safe_id(s:&str)->bool{!s.is_empty()&&s.len()<=256&&s.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'|b'.'|b':'))}
/// The Hub checks this Node's signature on the returned result.
pub(crate) const R4_MODE:&str="NODE_VERIFIED_V2";
pub(crate) fn present_mode<'de,D:serde::Deserializer<'de>>(d:D)->Result<Option<String>,D::Error>{
    let s=String::deserialize(d)?;
    if s!=R4_MODE{return Err(serde::de::Error::custom("unknown execution mode"));}
    Ok(Some(s))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WireRequest {
    pub(crate) requester_id:String, pub(crate) request_id:String, pub(crate) program:String, pub(crate) program_version:String,
    pub(crate) program_sha256:String, pub(crate) input_sha256:String, pub(crate) criteria_sha256:String,
    pub(crate) output_schema_sha256:String, pub(crate) memory_bytes:u64, pub(crate) wall_ms:u64, pub(crate) output_bytes:u64,
    pub(crate) purpose:String, pub(crate) task_sha256:String,
}
// An explicit null means no request, exactly as an absent field did before
// this field was read; any present object must be a complete request.
pub(crate) fn present_request<'de,D:serde::Deserializer<'de>>(d:D)->Result<Option<WireRequest>,D::Error>{
    Option::<WireRequest>::deserialize(d)
}
#[derive(Deserialize)]
pub(crate) struct ExactCpuContract{issue_id:String,project_id:String,policy_revision:u64,mode:String,state:String,
    #[serde(default,deserialize_with="present_request")] execution_request:Option<WireRequest>,
    #[serde(default)] operation_scope:Option<String>,#[serde(default)] criteria_hash:Option<String>,
    visibility:String,needs:ExactCpuNeeds,#[serde(default)]parallel:bool,#[serde(default)]hidden:bool,
    #[serde(default)]blocked:bool,#[serde(default)]candidate_of:Option<String>}
#[derive(Deserialize)]
struct ExactCpuNeeds{resources:WireBudget}

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ExactCpuSelection{pub issue_id:String,pub project_id:String,pub policy_revision:u64,pub required_cpu_us:u64}
pub(crate) fn validate_exact_cpu_contract(b:ExactCpuContract,issue:&str)->Result<(ExactCpuSelection,Option<WireRequest>),()>{
    if b.issue_id!=issue||!safe_id(issue)||!safe_id(&b.project_id)||
        b.mode!="ARTIFACT_NATIVE"||b.state!="OPEN"||!matches!(b.visibility.as_str(),"private"|"public")||
        b.execution_request.as_ref().is_some_and(|r|b.visibility!="public"||
            b.operation_scope.as_deref()!=Some("alliance_public")||b.criteria_hash.as_ref()!=Some(&r.criteria_sha256))||
        b.parallel||b.hidden||b.blocked||b.candidate_of.is_some()||
        b.policy_revision==0||b.policy_revision>JSON_SAFE_MAX||
        b.needs.resources.profile.as_deref()!=Some(aegis_node_core::admission::CPU_TIME_US_V1)||
        !b.needs.resources.valid_profile()||b.needs.resources.compute_units>JSON_SAFE_MAX{return Err(());}
    Ok((ExactCpuSelection{issue_id:b.issue_id,project_id:b.project_id,
        policy_revision:b.policy_revision,required_cpu_us:b.needs.resources.compute_units},b.execution_request))
}
pub(crate) fn parse_exact_cpu_data(raw:&[u8],issue:&str)->Result<ExactCpuSelection,()>{
    let b:ExactCpuContract=serde_json::from_slice(raw).map_err(|_|())?;
    // A Linux program request is not a fixed CPU mission: refuse, never drop it.
    match validate_exact_cpu_contract(b,issue)?{(s,None)=>Ok(s),_=>Err(())}
}
// Existing CURRENT_LEASE contract. No authority from a listing.
#[cfg(any(windows,test))]
pub(crate) fn parse_windows_execution_binding(raw:&[u8],selected:&ExactCpuSelection,
    lease:&crate::claim_receipt::ClaimedLease,now:u64,max_age_ms:u64)
    ->Result<aegis_node_core::hub_binding::HubBinding,()>{
    use aegis_node_core::{Budget,hub_binding::{HubBinding,HUB_CLOCK_AHEAD_MS},admission::CPU_TIME_US_V1};
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Binding{status:String,issue_id:String,agent_id:String,lease_id:String,policy_revision:u64,
        required:WireBudget,checked_at:u64,expires_at:u64,execution_mode:String}
    let data:serde_json::Value=serde_json::from_slice(raw).map_err(|_|())?;
    let b:Binding=serde_json::from_value(data.get("execution_binding").cloned().ok_or(())?).map_err(|_|())?;
    if b.status!="CURRENT_LEASE"||b.execution_mode!=R4_MODE||b.issue_id!=selected.issue_id||b.issue_id!=lease.issue_id||
        b.agent_id!=lease.agent_id||b.lease_id!=lease.lease_id||
        b.policy_revision!=selected.policy_revision||b.policy_revision==0||b.policy_revision>JSON_SAFE_MAX||
        b.required.profile.as_deref()!=Some(CPU_TIME_US_V1)||!b.required.valid_profile()||
        b.required.compute_units!=selected.required_cpu_us||b.required.compute_units>JSON_SAFE_MAX||
        b.expires_at!=lease.expires_at_ms||b.expires_at>JSON_SAFE_MAX||
        now==0||now>JSON_SAFE_MAX||b.checked_at==0||b.checked_at>now.saturating_add(HUB_CLOCK_AHEAD_MS)||b.expires_at<=now||
        !(1..=60_000).contains(&max_age_ms)||now.saturating_sub(b.checked_at)>=max_age_ms{return Err(());}
    Ok(HubBinding{issue_id:b.issue_id,agent_id:b.agent_id,lease_id:b.lease_id,
        policy_revision:b.policy_revision,required:Budget{compute_units:b.required.compute_units,ai_tokens:0},
        checked_at_ms:b.checked_at,expires_at_ms:b.expires_at})
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn windows_binding_must_match_original_claim_and_fresh_selection(){
        let selected=ExactCpuSelection{issue_id:"m1".into(),project_id:"p1".into(),policy_revision:1,required_cpu_us:20};
        let lease=crate::claim_receipt::ClaimedLease{issue_id:"m1".into(),agent_id:"a1".into(),lease_id:"lease1".into(),expires_at_ms:1000};
        let v=serde_json::json!({"execution_binding":{"status":"CURRENT_LEASE","issue_id":"m1","agent_id":"a1",
            "lease_id":"lease1","policy_revision":1,"required":{"compute_units":20,"ai_tokens":0,"profile":"cpu_time_us_v1"},
            "checked_at":100,"expires_at":1000,"execution_mode":R4_MODE}});
        let parse=|v:&serde_json::Value,at|parse_windows_execution_binding(&serde_json::to_vec(v).unwrap(),&selected,&lease,at,200);
        assert_eq!(parse(&v,101).unwrap().required.compute_units,20);
        assert!(parse(&v,300).is_err());
        // a computer behind the Hub's clock may still run what it claimed, within the bound
        assert!(parse(&v,99).is_ok());
        let mut late=v.clone();late["execution_binding"]["checked_at"]=serde_json::json!(101+aegis_node_core::hub_binding::HUB_CLOCK_AHEAD_MS+1);
        assert!(parse(&late,101).is_err());
        for (k,x) in [("lease_id",serde_json::json!("wrong")),("agent_id",serde_json::json!("wrong")),
            ("policy_revision",serde_json::json!(2)),("execution_mode",serde_json::json!("OTHER")),("expires_at",serde_json::json!(1001)),
            ("required",serde_json::json!({"compute_units":21,"ai_tokens":0,"profile":"cpu_time_us_v1"}))]{
            let mut bad=v.clone();bad["execution_binding"][k]=x;assert!(parse(&bad,101).is_err());
        }
    }
    #[test]fn same_profile_and_exact_issue_required(){
        let v=serde_json::json!({"issue_id":"m1","project_id":"p1","policy_revision":1,
            "mode":"ARTIFACT_NATIVE","state":"OPEN","visibility":"private",
            "needs":{"resources":{"profile":"cpu_time_us_v1","compute_units":5,"ai_tokens":0}}});
        let check=|v:&serde_json::Value,issue|parse_exact_cpu_data(&serde_json::to_vec(v).unwrap(),issue);
        assert_eq!(check(&v,"m1").unwrap().required_cpu_us,5);
        assert!(check(&v,"m2").is_err());
        for (key,val) in [("parallel",serde_json::json!(true)),("hidden",serde_json::json!(true)),
            ("blocked",serde_json::json!(true)),("state",serde_json::json!("CLOSED"))]{
            let mut x=v.clone();x[key]=val;assert!(check(&x,"m1").is_err());
        }
        let mut x=v.clone();x["needs"]["resources"]["ai_tokens"]=serde_json::json!(1);
        assert!(check(&x,"m1").is_err());
    }
}

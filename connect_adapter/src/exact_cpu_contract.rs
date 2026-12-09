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
#[derive(Deserialize)]
pub(crate) struct ExactCpuContract{issue_id:String,project_id:String,policy_revision:u64,mode:String,state:String,
    visibility:String,needs:ExactCpuNeeds,#[serde(default)]parallel:bool,#[serde(default)]hidden:bool,
    #[serde(default)]blocked:bool,#[serde(default)]candidate_of:Option<String>}
#[derive(Deserialize)]
struct ExactCpuNeeds{resources:WireBudget}

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ExactCpuSelection{pub issue_id:String,pub project_id:String,pub policy_revision:u64,pub required_cpu_us:u64}
pub(crate) fn validate_exact_cpu_contract(b:ExactCpuContract,issue:&str)->Result<ExactCpuSelection,()>{
    if b.issue_id!=issue||!safe_id(issue)||!safe_id(&b.project_id)||
        b.mode!="ARTIFACT_NATIVE"||b.state!="OPEN"||!matches!(b.visibility.as_str(),"private"|"public")||
        b.parallel||b.hidden||b.blocked||b.candidate_of.is_some()||
        b.policy_revision==0||b.policy_revision>JSON_SAFE_MAX||
        b.needs.resources.profile.as_deref()!=Some(aegis_node_core::admission::CPU_TIME_US_V1)||
        !b.needs.resources.valid_profile()||b.needs.resources.compute_units>JSON_SAFE_MAX{return Err(());}
    Ok(ExactCpuSelection{issue_id:b.issue_id,project_id:b.project_id,
        policy_revision:b.policy_revision,required_cpu_us:b.needs.resources.compute_units})
}
pub(crate) fn parse_exact_cpu_data(raw:&[u8],issue:&str)->Result<ExactCpuSelection,()>{
    let b:ExactCpuContract=serde_json::from_slice(raw).map_err(|_|())?;
    validate_exact_cpu_contract(b,issue)
}
#[cfg(test)]
mod tests{
    use super::*;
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

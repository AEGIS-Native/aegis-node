//! Canonical Connect submission record, shared by Unix and Windows.
//! Serialization only: callers must verify exact current authorization.
use super::snapshot::{Result,StoreError};
use crate::{Candidate,hub_binding::HubBinding};
/// Explicit model-declared reuse; never a grant or proof of merit.
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ArtifactUse{pub artifact_id:String,pub sha256:String}
pub fn valid_artifact_uses(uses:&[ArtifactUse])->bool{
    uses.len()<=5&&uses.iter().enumerate().all(|(i,u)|{
        let id=u.artifact_id.as_bytes();
        id.len()>=3&&id.len()<=64&&id[0].is_ascii_alphanumeric()&&
        id.iter().all(|b|b.is_ascii_alphanumeric()||matches!(*b,b'_'|b'-'|b'.'|b':'))&&
        u.sha256.len()==64&&u.sha256.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))&&
        !uses[..i].contains(u)
    })
}


pub(super) fn return_name(c:&Candidate)->Result<String>{
    let a=&c.attempt;let lease=&a.scope.lease;
    if lease.is_empty()||lease.len()>128||!lease.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-'){
        return Err(StoreError::ReturnDenied)
    }
    Ok(format!("return-{}-{}-{}.json",lease,a.scope.epoch,a.id))
}
pub(super) fn encode_return(binding:&HubBinding,origin:&str,handle:&str,retry_key:&str,
    content:&str,verified_digest:[u8;32],cpu:bool,uses:&[ArtifactUse])->Result<String>{
    if !valid_artifact_uses(uses){return Err(StoreError::ReturnDenied);}
        let safe=|s:&str,min:usize,max:usize|s.len()>=min&&s.len()<=max&&
            s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-');
        if !safe(&binding.lease_id,1,128)||!safe(retry_key,8,80)||
            origin.is_empty()||origin.len()>512||handle.is_empty()||handle.len()>256||
            origin.chars().any(char::is_control)||handle.chars().any(char::is_control)||
            content.trim().is_empty()||content.len()>32768||
            content.chars().any(|ch|ch.is_ascii_control()&&ch!='\n'&&ch!='\t'){
            return Err(StoreError::ReturnDenied)
        }
        // These strings come from the authenticated runtime, not mission text.
        // Connect binds origin/handle to its existing credential before sending.
        fn quote(s:&str)->String{
            let mut out=String::from("\"");
            for ch in s.chars(){match ch{
                '"'=>out.push_str("\\\""),'\\'=>out.push_str("\\\\"),
                '\n'=>out.push_str("\\n"),'\t'=>out.push_str("\\t"),
                ch if ch.is_control()=>out.push_str(&format!("\\u{:04x}",ch as u32)),
                _=>out.push(ch)
            }}
            out.push('"');out
        }
        let digest=verified_digest.iter().map(|b|format!("{b:02x}")).collect::<String>();
        // Omit empty uses so old immutable candidate bytes remain compatible.
        let use_field=if uses.is_empty(){String::new()}else{
            let entries=uses.iter().map(|u|format!("{{\"artifact_id\":{},\"sha256\":{}}}",quote(&u.artifact_id),quote(&u.sha256))).collect::<Vec<_>>().join(",");
            format!(",\"uses\":[{}]",entries)
        };
        // A profiled window must carry its immutable unit in the existing
        // Connect candidate; legacy bytes stay exactly unchanged.
        let profile_field=if cpu{",\"profile\":\"cpu_time_us_v1\""}else{""};
        let bytes=format!(concat!(
            "{{\"version\":1,\"hub_origin\":{},\"agent_handle\":{},\"candidate\":{{",
            "\"issue_id\":{},\"agent_id\":{},\"lease_id\":{},\"policy_revision\":{},",
            "\"required\":{{\"compute_units\":{},\"ai_tokens\":{}{}}},",
            "\"content\":{},\"artifact_sha256\":\"{}\",\"retry_key\":{},\"local_allowed\":true{}}}}}\n"),
            quote(origin),quote(handle),quote(&binding.issue_id),quote(&binding.agent_id),
            quote(&binding.lease_id),binding.policy_revision,binding.required.compute_units,
            binding.required.ai_tokens,profile_field,quote(content),digest,quote(retry_key),use_field);

    Ok(bytes)
}

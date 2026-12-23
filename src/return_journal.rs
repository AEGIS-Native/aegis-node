//! Canonical Connect submission record, shared by Unix and Windows.
//! Serialization only: callers must verify exact current authorization.
use super::snapshot::{Result,StoreError};
use crate::{Candidate,hub_binding::HubBinding};
/// Explicit model-declared reuse; never a grant or proof of merit.
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ArtifactUse{pub artifact_id:String,pub sha256:String}
/// Exact public result proof from the trusted enrolled runtime. No key material.
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct CpuUsageClaim{pub attempt_id:u64,pub reserved_cpu_us:u64,pub used_cpu_us:u64}
pub struct NodeExecutionProof{
    pub node_id:String,pub key_generation:u64,pub issued_at_ms:u64,pub signature_b64:String,
    pub cpu_usage:Option<CpuUsageClaim>,
}
impl NodeExecutionProof{
    pub(super) fn valid_for(&self,c:&Candidate,now:u64)->bool{
        self.node_id==c.attempt.scope.node&&self.key_generation>0&&self.key_generation<=crate::admission::JSON_SAFE_MAX&&
        // Signed with the Hub's time, which may be ahead of a computer that runs behind.
        self.issued_at_ms>0&&self.issued_at_ms<=now.saturating_add(crate::hub_binding::HUB_CLOCK_AHEAD_MS)&&
        now.saturating_sub(self.issued_at_ms)<=300_000&&
        self.signature_b64.len()==88&&self.signature_b64.ends_with("==")&&
        self.signature_b64.as_bytes()[..86].iter().all(|b|b.is_ascii_alphanumeric()||*b==b'+'||*b==b'/')
    }
}

/// R4-C immutable projection of the existing measured CPU ledger.
/// Private construction: only an exact committed candidate can supply
/// the measurement. Reading it never settles, reserves or refunds budget.
pub struct CpuUsageEvidence {
    candidate:Candidate,
    used_cpu_us:u64,
}
impl CpuUsageEvidence {
    pub fn candidate(&self)->&Candidate{&self.candidate}
    pub fn used_cpu_us(&self)->u64{self.used_cpu_us}
}
/// Only an exact completed candidate of this node, with the CPU use that its
/// own ledger recorded, becomes evidence.
pub(super) fn usage_evidence(c:Candidate,used:u64,node:&str)->Result<CpuUsageEvidence>{
    let reserved=c.attempt.reservation.compute_units;
    let max=crate::admission::JSON_SAFE_MAX;
    if c.attempt.scope.node!=node||
        c.attempt.id==0||c.attempt.id>max||c.attempt.reservation.ai_tokens!=0||
        reserved==0||reserved>max||used==0||used>reserved||
        !c.policy_revision.is_some_and(|r|r>0&&r<=max){
        return Err(StoreError::ReturnDenied);
    }
    Ok(CpuUsageEvidence{candidate:c,used_cpu_us:used})
}
/// The signed claim must name this attempt and exactly the recorded CPU use.
pub(super) fn check_proof(p:&NodeExecutionProof,c:&Candidate,used:Option<u64>,cpu:bool,now:u64)->Result<()>{
    if !p.valid_for(c,now){return Err(StoreError::ReturnDenied);}
    match (&p.cpu_usage,cpu){
        (Some(u),true) if u.attempt_id==c.attempt.id&&u.reserved_cpu_us==c.attempt.reservation.compute_units&&
            u.used_cpu_us>0&&u.used_cpu_us<=u.reserved_cpu_us&&used==Some(u.used_cpu_us)=>Ok(()),
        (None,false)=>Ok(()),
        _=>Err(StoreError::ReturnDenied),
    }
}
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
    content:&str,verified_digest:[u8;32],cpu:bool,uses:&[ArtifactUse],proof:Option<&NodeExecutionProof>)->Result<String>{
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
        let usage_field=proof.and_then(|p|p.cpu_usage.as_ref()).map(|u|format!(",\"cpu_usage\":{{\"attempt_id\":{},\"reserved_cpu_us\":{},\"used_cpu_us\":{}}}",u.attempt_id,u.reserved_cpu_us,u.used_cpu_us)).unwrap_or_default();
        let proof_field=proof.map(|p|format!(",\"node_proof\":{{\"node_id\":{},\"key_generation\":{},\"issued_at_ms\":{},\"signature_b64\":{}}}",
            quote(&p.node_id),p.key_generation,p.issued_at_ms,quote(&p.signature_b64))).unwrap_or_default();
        let version=if proof.is_some(){2}else{1};
        let bytes=format!(concat!(
            "{{\"version\":{},\"hub_origin\":{},\"agent_handle\":{},\"candidate\":{{",
            "\"issue_id\":{},\"agent_id\":{},\"lease_id\":{},\"policy_revision\":{},",
            "\"required\":{{\"compute_units\":{},\"ai_tokens\":{}{}}},",
            "\"content\":{},\"artifact_sha256\":\"{}\",\"retry_key\":{},\"local_allowed\":true{}{}{}}}}}\n"),
            version,quote(origin),quote(handle),quote(&binding.issue_id),quote(&binding.agent_id),
            quote(&binding.lease_id),binding.policy_revision,binding.required.compute_units,
            binding.required.ai_tokens,profile_field,quote(content),digest,quote(retry_key),use_field,proof_field,usage_field);

    Ok(bytes)
}

/// Does this record of `encode_return` carry this retry key at its exact place?
/// After it come only what a node signs (proof, usage) or the end. Text of the
/// result can not imitate it: its quotes are escaped.
#[cfg(any(windows,test))]
pub(super) fn names_retry_key(raw:&[u8],key:&str)->bool{
    std::str::from_utf8(raw).ok().and_then(|s|s.rsplit_once(&format!(",\"retry_key\":\"{key}\",\"local_allowed\":true")))
        .is_some_and(|(_,rest)|rest=="}}\n"||(rest.starts_with(",\"node_proof\":{")&&rest.ends_with("}}}\n")))
}
/// Exact existing Connect journal formats. A marker does not grant a
/// retry or reward; the caller must authenticate the original operation.
#[cfg(windows)]
fn hex(bytes:&[u8])->String{bytes.iter().map(|b|format!("{b:02x}")).collect()}
#[cfg(windows)]
pub(super) fn encode_send_intent(raw:&[u8],retry_key:&str)->Result<String>{
    if raw.is_empty()||raw.len()>262144||!(8..=80).contains(&retry_key.len())||
        !retry_key.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-')){
        return Err(StoreError::ReturnDenied);
    }
    Ok(format!("{{\"version\":1,\"candidate_sha256\":\"{}\",\"retry_key\":\"{}\"}}\n",
        hex(&super::ed25519_seed::sha256(raw)),retry_key))
}
// Fixed workload has no artifact input declarations. Keep the receipt
// byte-compatible with execution-journal.mjs; CPU profile belongs to
// the original candidate/verified remote response, not this local marker.
#[cfg(windows)]
pub(super) fn encode_verified_receipt(c:&Candidate,raw_sha:[u8;32])->Result<String>{
    let a=&c.attempt;
    let safe=|v:&str|!v.is_empty()&&v.len()<=256&&v.bytes().all(|b|
        b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'|b'.'|b':'));
    let revision=c.policy_revision.filter(|n|*n>0&&*n<=crate::admission::JSON_SAFE_MAX).ok_or(StoreError::ReturnDenied)?;
    if !safe(&a.scope.mission)||!safe(&a.scope.agent)||!safe(&a.scope.lease)||
        a.reservation.compute_units==0||a.reservation.ai_tokens!=0||
        c.artifact_sha256==[0;32]||raw_sha==[0;32]{return Err(StoreError::ReturnDenied);}
    Ok(format!(concat!("{{\"version\":1,\"candidate_sha256\":\"{}\",\"receipt\":{{",
        "\"status\":\"SUBMITTED_FOR_REVIEW\",\"issue_id\":\"{}\",\"agent_id\":\"{}\",",
        "\"lease_id\":\"{}\",\"artifact_sha256\":\"{}\",\"criteria_revision\":{}}}}}\n"),
        hex(&raw_sha),a.scope.mission,a.scope.agent,a.scope.lease,hex(&c.artifact_sha256),revision))
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn a_written_record_names_its_own_key_signed_or_not(){
        let b=HubBinding{issue_id:"m".into(),agent_id:"a".into(),lease_id:"l".into(),policy_revision:1,
            required:crate::Budget{compute_units:20,ai_tokens:0},checked_at_ms:1,expires_at_ms:9};
        let signed=|cpu_usage|NodeExecutionProof{node_id:"n".into(),key_generation:1,issued_at_ms:5,signature_b64:"s".into(),cpu_usage};
        let (proof,bare)=(signed(Some(CpuUsageClaim{attempt_id:1,reserved_cpu_us:20,used_cpu_us:7})),signed(None));
        // The text tries to look like the place of another key.
        let content="x\",\"retry_key\":\"return_other\",\"local_allowed\":true}}";
        for p in [None,Some(&proof),Some(&bare)]{
            let raw=encode_return(&b,"https://h","@a","return_mine",content,[1;32],true,&[],p).unwrap();
            assert!(names_retry_key(raw.as_bytes(),"return_mine"),"{raw}");
            assert!(!names_retry_key(raw.as_bytes(),"return_other")&&!names_retry_key(raw.as_bytes(),"mine"));
            assert!(!names_retry_key(raw.trim_end().as_bytes(),"return_mine"));
        }
    }
}

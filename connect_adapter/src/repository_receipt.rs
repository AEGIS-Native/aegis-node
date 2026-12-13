//! DR22 candidate receipt binding. Internal, default-off; no transport, launch,
//! credential, publication, or new authority. Call only from the trusted
//! owner runtime after independent repository measurement, never model text.
use aegis_node_core::{Candidate,admission::JSON_SAFE_MAX};
#[cfg(test)]
use aegis_node_core::{admission::AdmissionGrant,hub_binding::HubBinding};
use crate::node_pop::DeviceCrypto;
use serde_json::{Value,json};

/// The approved plan must already be bound to this exact local attempt by
/// the authenticated adapter. This struct is not proof of authentication.
pub(crate) struct RepositoryPlan<'a>{
    pub binding:&'a Value,pub repository_id:u64,pub base_sha:&'a str,
    pub work_branch:&'a str,pub target_branch:&'a str,pub plan_digest:&'a str,
}
/// Only the trusted test runner may provide these independently observed
/// values; arbitrary artifact text or a claimed PR is not a measurement.
pub(crate) struct MeasuredRepositoryTest<'a>{
    // Observed by the trusted checkout/test boundary, not copied from the
    // requested plan or the submitted result. The target is resolved from
    // the authenticated plan, not inferred from the worktree branch.
    pub repository_id:u64,pub base_sha:&'a str,pub work_branch:&'a str,
    pub target_branch:&'a str,pub plan_digest:&'a str,
    pub tested_tree:&'a str,pub final_tree:&'a str,pub exit:i32,
    pub passed:u64,pub failed:u64,pub receipt_bytes:&'a [u8],
}
fn id(s:&str)->bool{!s.is_empty()&&s.encode_utf16().count()<=256&&
    !s.chars().any(|c|c<='\u{1f}'||c=='\u{7f}')}
fn hex(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn digest_hex(b:&[u8;32])->String{b.iter().map(|v|format!("{v:02x}")).collect()}

/// Validate the C05 v1 schema against the exact persisted candidate, approved
/// plan and independent test evidence. Return canonical bytes only; this
/// never grants permission to publish. The existing durable dispatch still
/// owns post-fsync authority refresh, single send and recovery.
pub(crate) fn canonical_measured_repository_receipt<C:DeviceCrypto>(
    candidate:&Candidate,plan:&RepositoryPlan<'_>,measured:&MeasuredRepositoryTest<'_>,
    receipt:&Value,crypto:&mut C,
)->Option<(Vec<u8>,[u8;32])>{
    let scope=&candidate.attempt.scope;
    let revision=candidate.policy_revision?;
    if ![&scope.mission,&scope.agent,&scope.lease,&scope.node].iter().all(|s|id(s))||
        revision==0||revision>JSON_SAFE_MAX||scope.epoch==0||scope.epoch>JSON_SAFE_MAX||
        plan.repository_id==0||plan.repository_id>JSON_SAFE_MAX||
        !hex(plan.base_sha,40)||!hex(plan.plan_digest,64)||
        !id(plan.work_branch)||!id(plan.target_branch)||plan.work_branch==plan.target_branch||
        measured.repository_id!=plan.repository_id||measured.base_sha!=plan.base_sha||
        measured.work_branch!=plan.work_branch||measured.target_branch!=plan.target_branch||
        measured.plan_digest!=plan.plan_digest||
        !hex(measured.tested_tree,40)||measured.final_tree!=measured.tested_tree||
        measured.exit!=0||measured.passed==0||measured.failed!=0||
        measured.receipt_bytes.is_empty()||measured.receipt_bytes.len()>262144{return None;}
    let exact_binding=json!({"issue_id":scope.mission,"agent_id":scope.agent,"lease_id":scope.lease,
        "policy_revision":revision,"node_id":scope.node,"node_epoch":scope.epoch});
    if plan.binding!=&exact_binding{return None;}
    let test_digest=crypto.sha256(measured.receipt_bytes).ok()?;
    if test_digest==[0;32]{return None;}
    let expected=json!({"schema_version":1,"execution_binding":exact_binding,
        "repository_id":plan.repository_id,"base_sha":plan.base_sha,"tree_sha":measured.tested_tree,
        "work_branch":plan.work_branch,"target_branch":plan.target_branch,"plan_digest":plan.plan_digest,
        "test_receipt_sha256":digest_hex(&test_digest),"test_status":"PASS","test_exit":0});
    // Equality rejects unknown fields, altered scope and forged success.
    if receipt!=&expected{return None;}
    // Explicit lexical field order, including nested binding, matches Hub
    // canonicalTestedRepositoryReceipt even if serde_json map features change.
    #[derive(serde::Serialize)]
    struct Binding<'a>{agent_id:&'a str,issue_id:&'a str,lease_id:&'a str,
        node_epoch:u64,node_id:&'a str,policy_revision:u64}
    #[derive(serde::Serialize)]
    struct Receipt<'a>{base_sha:&'a str,execution_binding:Binding<'a>,plan_digest:&'a str,
        repository_id:u64,schema_version:u8,target_branch:&'a str,test_exit:i32,
        test_receipt_sha256:&'a str,test_status:&'a str,tree_sha:&'a str,work_branch:&'a str}
    let log_digest=digest_hex(&test_digest);
    let canonical=serde_json::to_vec(&Receipt{base_sha:measured.base_sha,
        execution_binding:Binding{agent_id:&scope.agent,issue_id:&scope.mission,lease_id:&scope.lease,
            node_epoch:scope.epoch,node_id:&scope.node,policy_revision:revision},
        plan_digest:measured.plan_digest,repository_id:measured.repository_id,schema_version:1,
        target_branch:measured.target_branch,test_exit:0,test_receipt_sha256:&log_digest,
        test_status:"PASS",tree_sha:measured.tested_tree,work_branch:measured.work_branch}).ok()?;
    let artifact_digest=crypto.sha256(&canonical).ok()?;
    if artifact_digest==[0;32]||artifact_digest!=candidate.artifact_sha256{return None;}
    Some((canonical,artifact_digest))
}

// Existing validation fixture and non-dispatch callers use the exact same
// byte preparation and fresh return gate. The durable dispatcher itself
// refreshes authority before and after fsync; do not add a third Hub read.
#[cfg(test)]
pub(crate) fn bind_tested_repository_receipt<C:DeviceCrypto>(
    candidate:&Candidate,plan:&RepositoryPlan<'_>,measured:&MeasuredRepositoryTest<'_>,
    receipt:&Value,crypto:&mut C,
    refresh:impl FnOnce()->Option<(HubBinding,AdmissionGrant,u64)>,max_age_ms:u64,
)->Option<Vec<u8>>{
    let (canonical,digest)=canonical_measured_repository_receipt(candidate,plan,measured,receipt,crypto)?;
    let (binding,grant,now)=refresh()?;
    binding.prepare_return(candidate,&grant,digest,now,max_age_ms).ok()?;
    Some(canonical)
}

#[cfg(test)]
mod tests{
    use super::*;
    use aegis_node_core::{Attempt,Scope,Budget};
    struct Crypto;
    impl DeviceCrypto for Crypto{
        fn public_key(&mut self)->Result<[u8;32],()>{Err(())}
        fn sha256(&mut self,b:&[u8])->Result<[u8;32],()>{
            // Synthetic deterministic fixture; actual platform hash is reused.
            if b==b"measured test output"{Ok([7;32])}else{Ok([8;32])}
        }
        fn sign_ed25519(&mut self,_:&[u8])->Result<[u8;64],()>{Err(())}
    }
    #[test]
    fn exact_current_receipt_only(){
        let budget=Budget{compute_units:100,ai_tokens:0};
        let scope=Scope{mission:"m".into(),agent:"a".into(),node:"n".into(),lease:"l".into(),epoch:1,expires_at_ms:1000};
        let c=Candidate{attempt:Attempt{scope:scope.clone(),id:1,reservation:budget},
            policy_revision:Some(2),artifact_sha256:[8;32]};
        let binding=json!({"issue_id":"m","agent_id":"a","lease_id":"l","policy_revision":2,"node_id":"n","node_epoch":1});
        let base="a".repeat(40);let tree="b".repeat(40);let plan_digest="c".repeat(64);
        let plan=RepositoryPlan{binding:&binding,repository_id:1,base_sha:&base,work_branch:"work",target_branch:"main",plan_digest:&plan_digest};
        let receipt=json!({"schema_version":1,"execution_binding":binding,"repository_id":1,
            "base_sha":base,"tree_sha":tree,"work_branch":"work","target_branch":"main","plan_digest":plan_digest,
            "test_receipt_sha256":"07".repeat(32),"test_status":"PASS","test_exit":0});
        let b=HubBinding{issue_id:"m".into(),agent_id:"a".into(),lease_id:"l".into(),policy_revision:2,
            required:budget,checked_at_ms:100,expires_at_ms:1000};
        let g=AdmissionGrant{scope,policy_revision:2,required:budget,owner_limit:budget,allowed:true,expires_at_ms:900};
        for case in 0..17{
            let mut r=receipt.clone();let mut candidate=c.clone();let mut grant=g.clone();let mut hub=b.clone();
            let mut m=MeasuredRepositoryTest{repository_id:1,base_sha:&base,work_branch:"work",
                target_branch:"main",plan_digest:&plan_digest,tested_tree:&tree,final_tree:&tree,
                exit:0,passed:1,failed:0,receipt_bytes:b"measured test output"};
            let mut now=101;
            match case{
                0=>{},1=>r["test_status"]=json!("FAIL"),2=>r["execution_binding"]["node_epoch"]=json!(2),
                3=>r["tree_sha"]=json!(base),4=>r["extra"]=json!(true),
                5=>m.final_tree=&base,6=>m.exit=1,7=>m.passed=0,8=>m.failed=1,
                9=>candidate.artifact_sha256=[9;32],10=>grant.allowed=false,
                11=>{hub.checked_at_ms=100;now=130;},12=>m.repository_id=2,13=>m.base_sha=&tree,
                14=>m.work_branch="other",15=>m.target_branch="other",16=>m.plan_digest=&base,
                _=>unreachable!(),
            }
            let got=bind_tested_repository_receipt(&candidate,&plan,&m,&r,&mut Crypto,||Some((hub,grant,now)),30);
            assert_eq!(got.is_some(),case==0,"case {case}");
            if case==0{
                let golden=format!(r#"{{"base_sha":"{}","execution_binding":{{"agent_id":"a","issue_id":"m","lease_id":"l","node_epoch":1,"node_id":"n","policy_revision":2}},"plan_digest":"{}","repository_id":1,"schema_version":1,"target_branch":"main","test_exit":0,"test_receipt_sha256":"{}","test_status":"PASS","tree_sha":"{}","work_branch":"work"}}"#,base,plan_digest,"07".repeat(32),tree);
                assert_eq!(got.unwrap(),golden.into_bytes());
            }
        }
    }
}

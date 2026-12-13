//! DR22 candidate receipt binding. Internal, default-off; no transport, launch,
//! credential, publication, or new authority. Call only from the trusted
//! owner runtime after independent repository measurement, never model text.
use aegis_node_core::{Attempt,Candidate,admission::JSON_SAFE_MAX};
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

/// Producer side of the exact C05 receipt: the trusted existing worker
/// measures after its test process is reaped, before candidate settlement.
/// No caller-supplied result, new execution permission or signature here.
fn prepare_measured_repository_receipt<C:DeviceCrypto>(
    attempt:&Attempt,revision:u64,plan:&RepositoryPlan<'_>,measured:&MeasuredRepositoryTest<'_>,
    crypto:&mut C,
)->Option<(Vec<u8>,[u8;32])>{
    let scope=&attempt.scope;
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
    if artifact_digest==[0;32]{return None;}
    Some((canonical,artifact_digest))
}

/// Internal producer seam for the existing CPU supervisor. Only a trusted
/// provider with exact stop/reap and CPU accounting can supply these inputs.
/// The caller must retain the measured receipt bytes for the return boundary.
/// Invalid evidence is NOT proof of a stopped worker; the existing provider
/// remains responsible for deciding ProvenStopped versus Uncertain.
pub(crate) fn measured_repository_worker_result<C:DeviceCrypto>(
    attempt:&Attempt,revision:u64,plan:&RepositoryPlan<'_>,measured:&MeasuredRepositoryTest<'_>,
    used_cpu_us:u64,crypto:&mut C,
)->Option<(Vec<u8>,aegis_node_core::worker_contract::CpuWorkerResult)>{
    if attempt.reservation.ai_tokens!=0||used_cpu_us==0||used_cpu_us>attempt.reservation.compute_units{return None;}
    let (bytes,digest)=prepare_measured_repository_receipt(attempt,revision,plan,measured,crypto)?;
    Some((bytes,aegis_node_core::worker_contract::CpuWorkerResult::Completed{digest,used_cpu_us}))
}

/// Consumer re-derives identical bytes from the retained trusted measurement
/// and verifies the already settled candidate; never accepts model text as
/// measurement or treats an earlier proof as a current grant.
pub(crate) fn canonical_measured_repository_receipt<C:DeviceCrypto>(
    candidate:&Candidate,plan:&RepositoryPlan<'_>,measured:&MeasuredRepositoryTest<'_>,
    receipt:&Value,crypto:&mut C,
)->Option<(Vec<u8>,[u8;32])>{
    let (bytes,digest)=prepare_measured_repository_receipt(&candidate.attempt,candidate.policy_revision?,plan,measured,crypto)?;
    if digest!=candidate.artifact_sha256||serde_json::from_slice::<Value>(&bytes).ok()?.ne(receipt){return None;}
    Some((bytes,digest))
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
    // Explicit cross-language gate, not another production signer or
    // worker. RFC8032 public test vector only; no installed key or network.
    // Run once with the existing trusted Linux CI node executable and exact
    // C05 canonical module supplied by the CI owner. No live lease implied.
    #[cfg(target_os="linux")]
    #[test]
    #[ignore = "requires exact C05 module and Node.js in the cross-language CI fixture"]
    fn real_repository_receipt_cross_language(){
        use std::{io::Write,process::{Command,Stdio}};
        use crate::node_enrollment::{EnrollmentBinding,Platform};
        use crate::device_authority::DeviceIdentity;
        fn node(script:&str,input:&[u8])->Vec<u8>{
            let mut p=Command::new("node").args(["--input-type=module","-e",script])
                .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().unwrap();
            p.stdin.take().unwrap().write_all(input).unwrap();
            let out=p.wait_with_output().unwrap();assert!(out.status.success());out.stdout
        }
        const HASH:&str=r#"import {readFileSync} from 'node:fs';import {createHash} from 'node:crypto';process.stdout.write(createHash('sha256').update(readFileSync(0)).digest());"#;
        const SIGN:&str=r#"import {readFileSync} from 'node:fs';import {createPrivateKey,sign} from 'node:crypto';const key=createPrivateKey({key:Buffer.from('302e020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60','hex'),format:'der',type:'pkcs8'});process.stdout.write(sign(null,readFileSync(0),key));"#;
        struct RealCrypto;
        impl DeviceCrypto for RealCrypto{
            fn public_key(&mut self)->Result<[u8;32],()>{let s="d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
                let mut b=[0;32];for i in 0..32{b[i]=u8::from_str_radix(&s[2*i..2*i+2],16).unwrap();}Ok(b)}
            fn sha256(&mut self,b:&[u8])->Result<[u8;32],()>{node(HASH,b).try_into().map_err(|_|())}
            fn sign_ed25519(&mut self,b:&[u8])->Result<[u8;64],()>{node(SIGN,b).try_into().map_err(|_|())}
        }
        let mut crypto=RealCrypto;
        let scope=Scope{mission:"issue-fixture".into(),agent:format!("agt_{}","2".repeat(16)),
            node:format!("nod_{}","3".repeat(16)),lease:"lease-fixture".into(),epoch:1,expires_at_ms:2000};
        let a=Attempt{scope:scope.clone(),id:1,reservation:Budget{compute_units:100,ai_tokens:0}};
        let binding=json!({"issue_id":scope.mission,"agent_id":scope.agent,"lease_id":scope.lease,
            "policy_revision":2,"node_id":scope.node,"node_epoch":1});
        let base="a".repeat(40);let tree="b".repeat(40);let pd="c".repeat(64);
        let plan=RepositoryPlan{binding:&binding,repository_id:1,base_sha:&base,work_branch:"work",target_branch:"main",plan_digest:&pd};
        let measured=MeasuredRepositoryTest{repository_id:1,base_sha:&base,work_branch:"work",target_branch:"main",plan_digest:&pd,
            tested_tree:&tree,final_tree:&tree,exit:0,passed:1,failed:0,receipt_bytes:b"measured test output"};
        let (bytes,result)=measured_repository_worker_result(&a,2,&plan,&measured,7,&mut crypto).unwrap();
        let aegis_node_core::worker_contract::CpuWorkerResult::Completed{digest,..}=result else{panic!("not completed")};
        let c=Candidate{attempt:a,policy_revision:Some(2),artifact_sha256:digest};
        let receipt:Value=serde_json::from_slice(&bytes).unwrap();
        assert_eq!(receipt["test_receipt_sha256"],"fd7e8395a220812f71a8bb8d6839b052babbe6f095b3b369425133406726957e");
        assert_eq!(canonical_measured_repository_receipt(&c,&plan,&measured,&receipt,&mut crypto).unwrap().0,bytes);
        let public=crypto.public_key().unwrap();let fingerprint=crypto.sha256(&public).unwrap();
        let enrolled=EnrollmentBinding{identity:DeviceIdentity{origin:"https://hub.example".into(),
            owner:format!("own_{}","1".repeat(16)),agent:Some(scope.agent.clone()),node:scope.node.clone(),
            key_generation:1,public_key_fingerprint:fingerprint},platform:Platform::Linux,
            credential_id:format!("nodcred_{}","5".repeat(16)),public_key_b64:crate::node_pop::base64(&public),expires_at_ms:2000};
        let signed=crate::node_pop::current_repository_receipt_proof(&mut crypto,&enrolled,&digest_hex(&digest),"original_return",1000).unwrap();
        let wire=json!({"text":String::from_utf8(bytes).unwrap(),"sha256":digest_hex(&digest),
            "public_key_b64":enrolled.public_key_b64,"proof":signed,"origin":enrolled.identity.origin,
            "owner":enrolled.identity.owner,"agent":scope.agent,"node":scope.node,"credential_id":enrolled.credential_id,
            "retry_key":"original_return"});
        // Import the exact existing C05 byte validator, not a second copy of
        // the schema. Use WebCrypto (same primitive as G2) to verify the
        // actual Rust-built domain bytes and reject changed key/digest/retry.
        const VERIFY:&str=r#"import {readFileSync} from 'node:fs';import {pathToFileURL} from 'node:url';
import {createHash,webcrypto} from 'node:crypto';import assert from 'node:assert/strict';
const v=JSON.parse(readFileSync(0,'utf8'));const {exactTestedRepositoryReceiptBytes}=await import(pathToFileURL(process.env.C05_RECEIPT_MODULE).href);
const p=JSON.parse(v.text);assert.ok(exactTestedRepositoryReceiptBytes(v.text,p));assert.equal(createHash('sha256').update(v.text).digest('hex'),v.sha256);
assert.equal(exactTestedRepositoryReceiptBytes(v.text+' ',p),null);
const key=await webcrypto.subtle.importKey('raw',Buffer.from(v.public_key_b64,'base64'),{name:'Ed25519'},false,['verify']);
const a=['aegis-node-repository-receipt/v1',v.origin,v.owner,v.agent,v.node,v.credential_id,v.proof.key_generation,v.sha256,v.retry_key,v.proof.issued_at_ms];
const sig=Buffer.from(v.proof.signature_b64,'base64');const verify=msg=>webcrypto.subtle.verify('Ed25519',key,sig,new TextEncoder().encode(JSON.stringify(msg)));
assert.equal(await verify(a),true);for(const [i,b] of [[0,'aegis-node-receipt/v1'],[7,'0'.repeat(64)],[8,'changed_return']]){const x=[...a];x[i]=b;assert.equal(await verify(x),false);}
process.stdout.write('DR22_REAL_CROSS_LANGUAGE_PASS');"#;
        assert_eq!(node(VERIFY,&serde_json::to_vec(&wire).unwrap()),b"DR22_REAL_CROSS_LANGUAGE_PASS");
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
                let (produced,result)=measured_repository_worker_result(&candidate.attempt,2,&plan,&m,7,&mut Crypto).unwrap();
                assert!(matches!(result,aegis_node_core::worker_contract::CpuWorkerResult::Completed{digest,used_cpu_us:7} if digest==candidate.artifact_sha256));
                assert_eq!(got.as_ref(),Some(&produced));
                for usage in [0,101]{assert!(measured_repository_worker_result(&candidate.attempt,2,&plan,&m,usage,&mut Crypto).is_none());}
                let mut other=plan.binding.clone();other["node_epoch"]=json!(2);
                let wrong=RepositoryPlan{binding:&other,..plan};
                assert!(measured_repository_worker_result(&candidate.attempt,2,&wrong,&m,7,&mut Crypto).is_none());
                let golden=format!(r#"{{"base_sha":"{}","execution_binding":{{"agent_id":"a","issue_id":"m","lease_id":"l","node_epoch":1,"node_id":"n","policy_revision":2}},"plan_digest":"{}","repository_id":1,"schema_version":1,"target_branch":"main","test_exit":0,"test_receipt_sha256":"{}","test_status":"PASS","tree_sha":"{}","work_branch":"work"}}"#,base,plan_digest,"07".repeat(32),tree);
                assert_eq!(got.unwrap(),golden.into_bytes());
            }
        }
    }
}

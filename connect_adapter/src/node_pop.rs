//! NE9 enrollment/rotation proof construction. Canonical bytes agreed with
//! Hub (ATLAS MAIL-0FC0400D, GEMINI MAIL-7B38B67C). Crypto operations are
//! delegated to a trusted platform implementation; no private key export.
//! This is not a transport, key store, or authenticated response verifier.
use super::node_enrollment::{EnrollmentBinding,id,lower_hex};
use aegis_node_core::admission::JSON_SAFE_MAX;

#[derive(Debug,PartialEq,Eq)]
pub enum ProofError{InvalidInput,Crypto}
/// Implement with established platform crypto and owner-private key storage.
/// The caller selects an existing key for enrollment, the NEW key for rotation.
pub trait DeviceCrypto{
    fn public_key(&mut self)->Result<[u8;32],()>;
    fn sha256(&mut self,bytes:&[u8])->Result<[u8;32],()>;
    fn sign_ed25519(&mut self,message:&[u8])->Result<[u8;64],()>;
}
/// Not Debug/Serialize: caller explicitly maps the public key, signature and
/// time to the agreed request fields. Never log a proof or connect code.
pub struct Proof{
    pub public_key_b64:String,
    pub signature_b64:String,
    pub issued_at_ms:u64,
    pub public_key_fingerprint:[u8;32],
}
pub(super) fn hex(bytes:&[u8])->String{
    bytes.iter().map(|b|format!("{b:02x}")).collect::<String>()
}
// RFC4648 standard padded encoding, only used on fixed-size public proof
// fields. No custom hash or signature implementation.
pub fn base64(bytes:&[u8])->String{
    const A:&[u8;64]=b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out=String::with_capacity(((bytes.len()+2)/3)*4);
    for c in bytes.chunks(3){
        let a=c[0] as usize;
        let b=c.get(1).copied().unwrap_or(0) as usize;
        let d=c.get(2).copied().unwrap_or(0) as usize;
        out.push(A[a>>2] as char);
        out.push(A[((a&3)<<4)|(b>>4)] as char);
        out.push(if c.len()>1{A[((b&15)<<2)|(d>>6)] as char}else{'='});
        out.push(if c.len()>2{A[d&63] as char}else{'='});
    }
    out
}
// First-network HTTPS origins only: trusted canonical DNS/IPv4 host with
// optional non-default port. Reject delimiters, path, userinfo, ambiguity.
// This is a syntax fence; transport MUST verify TLS and the pinned origin.
pub(super) fn origin_ok(origin:&str)->bool{
    if origin.len()>256{return false;}
    let Some(authority)=origin.strip_prefix("https://") else{return false;};
    let (host,port)=match authority.split_once(':'){
        Some((h,p))=>(h,Some(p)),None=>(authority,None),
    };
    if host.is_empty()||!host.split('.').all(|l|!l.is_empty()&&l.len()<=63&&
        l.as_bytes()[0].is_ascii_alphanumeric()&&l.as_bytes()[l.len()-1].is_ascii_alphanumeric()&&
        l.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')){return false;}
    port.map_or(true,|p|p.parse::<u16>().ok().is_some_and(|n|
        n!=0&&n!=443&&p==n.to_string()))
}
fn code_ok(code:&str)->bool{
    let Some(t)=code.strip_prefix("aaw_cc_") else{return false;};
    let Some((a,b))=t.split_once('_') else{return false;};
    a.len()==8&&b.len()==32&&a.bytes().chain(b.bytes()).all(lower_hex)
}
fn time_ok(t:u64)->bool{t>0&&t<=JSON_SAFE_MAX}
fn key<C:DeviceCrypto>(c:&mut C)->Result<([u8;32],String),ProofError>{
    let public=c.public_key().map_err(|_|ProofError::Crypto)?;
    if public==[0;32]{return Err(ProofError::Crypto);}
    let fp=c.sha256(&public).map_err(|_|ProofError::Crypto)?;
    if fp==[0;32]{return Err(ProofError::Crypto);}
    Ok((fp,base64(&public)))
}
fn finish<C:DeviceCrypto>(c:&mut C,fp:[u8;32],pub64:String,t:u64,msg:&str)->Result<Proof,ProofError>{
    let sig=c.sign_ed25519(msg.as_bytes()).map_err(|_|ProofError::Crypto)?;
    if sig==[0;64]{return Err(ProofError::Crypto);}
    Ok(Proof{public_key_b64:pub64,signature_b64:base64(&sig),issued_at_ms:t,public_key_fingerprint:fp})
}
/// Fresh enrollment uses a host-generated stable Node ID. The raw code is
/// never part of the signed bytes or returned Proof. Owner/agent binding is
/// verified separately from the Hub receipt, as the code owns that scope.
pub fn enrollment<C:DeviceCrypto>(c:&mut C,origin:&str,code:&str,node:&str,t:u64)->Result<Proof,ProofError>{
    if !origin_ok(origin)||!code_ok(code)||!id(node,"nod_")||!time_ok(t){
        return Err(ProofError::InvalidInput);
    }
    let digest=c.sha256(code.as_bytes()).map_err(|_|ProofError::Crypto)?;
    let(fp,p)=key(c)?;
    let msg=format!("aegis-node-enroll/v1|{origin}|{}|{node}|{p}|{t}",hex(&digest));
    finish(c,fp,p,t,&msg)
}
/// Decision 29300: reuse Hub OAuth device enrollment proof domain. Only the
/// already hashed one-use code and exact public key from the original
/// pending request are accepted. Caller supplies the pinned origin and
/// fresh clock; Hub verifies PKCE, time, scope, signature and one-use code.
pub fn device_exchange<C:DeviceCrypto>(c:&mut C,origin:&str,code_hash:&str,expected_public:&str,t:u64)->Result<Proof,ProofError>{
    if !origin_ok(origin)||code_hash.len()!=64||!code_hash.bytes().all(lower_hex)||
        !time_ok(t){return Err(ProofError::InvalidInput);}
    let(fp,p)=key(c)?;
    if p!=expected_public{return Err(ProofError::InvalidInput);}
    // Hub 52eb8d24 assigns Node ID after consent; its signed node slot is empty.
    let msg=format!("aegis-node-enroll/v1|{origin}|{code_hash}||{p}|{t}");
    let proof=finish(c,fp,p,t,&msg)?;
    if base64(&c.public_key().map_err(|_|ProofError::Crypto)?)!=expected_public{return Err(ProofError::Crypto);}
    Ok(proof)
}
/// Rotation is signed by the NEW key, and bound to the old credential ID.
/// This does not commit local key replacement or authorize remote rotation.
pub fn rotation<C:DeviceCrypto>(c:&mut C,old:&EnrollmentBinding,t:u64)->Result<Proof,ProofError>{
    let x=&old.identity;
    if !origin_ok(&x.origin)||!id(&x.node,"nod_")||!id(&old.credential_id,"nodcred_")||
        !time_ok(t)||x.key_generation==0||x.public_key_fingerprint==[0;32]||
        old.expires_at_ms<=t{return Err(ProofError::InvalidInput);}
    let(fp,p)=key(c)?;
    if fp==x.public_key_fingerprint{return Err(ProofError::InvalidInput);}
    let msg=format!("aegis-node-rotate/v1|{}|{}|{}|{p}|{t}",x.origin,x.node,old.credential_id);
    finish(c,fp,p,t,&msg)
}

/// R4 result proof uses the already enrolled key, never an initialization
/// or rotation. The caller must supply the exact persisted candidate and
/// independently refreshed status, binding and local grant from the host.
#[derive(serde::Serialize)]
pub struct ExecutionNodeProof{
    pub node_id:String,pub key_generation:u64,pub issued_at_ms:u64,pub signature_b64:String,
}
pub fn execution_result<C:DeviceCrypto>(
    crypto:&mut C,enrolled:&EnrollmentBinding,status:&super::node_enrollment::StatusEvidence,
    binding:&aegis_node_core::hub_binding::HubBinding,candidate:&aegis_node_core::Candidate,
    grant:&aegis_node_core::admission::AdmissionGrant,profile:Option<&str>,
    retry_key:&str,uses:&[(&str,&str)],now:u64,max_age_ms:u64,
)->Result<ExecutionNodeProof,ProofError>{
    execution_result_inner(crypto,enrolled,status,binding,candidate,grant,profile,retry_key,uses,now,now,max_age_ms,None)
}
/// R4-C v2 signing uses the actual candidate and measured usage from the
/// existing locked CPU ledger. No caller-supplied measurement.
pub fn execution_result_with_usage<C:DeviceCrypto>(
    crypto:&mut C,enrolled:&EnrollmentBinding,status:&super::node_enrollment::StatusEvidence,
    binding:&aegis_node_core::hub_binding::HubBinding,
    evidence:&aegis_node_core::device::execution_proof::CpuUsageEvidence,
    grant:&aegis_node_core::admission::AdmissionGrant,
    retry_key:&str,uses:&[(&str,&str)],now:u64,max_age_ms:u64,
)->Result<ExecutionNodeProof,ProofError>{
    execution_result_inner(crypto,enrolled,status,binding,evidence.candidate(),grant,Some("cpu_time_us_v1"),
        retry_key,uses,now,now,max_age_ms,Some(evidence.used_cpu_us()))
}
/// The same, with another clock's time in the signature: Windows gives the
/// Hub's own, read with the lease just before (`binding.checked_at_ms`). The
/// Hub refuses a time from its future or from before the start it granted, and
/// a Windows computer's clock may be up to two minutes off. The Linux signer
/// compares with its own record instead, so Linux signs its `now`.
pub fn execution_result_with_usage_at<C:DeviceCrypto>(
    crypto:&mut C,enrolled:&EnrollmentBinding,status:&super::node_enrollment::StatusEvidence,
    binding:&aegis_node_core::hub_binding::HubBinding,
    evidence:&aegis_node_core::device::execution_proof::CpuUsageEvidence,
    grant:&aegis_node_core::admission::AdmissionGrant,
    retry_key:&str,uses:&[(&str,&str)],now:u64,issued:u64,max_age_ms:u64,
)->Result<ExecutionNodeProof,ProofError>{
    execution_result_inner(crypto,enrolled,status,binding,evidence.candidate(),grant,Some("cpu_time_us_v1"),
        retry_key,uses,now,issued,max_age_ms,Some(evidence.used_cpu_us()))
}
fn execution_result_inner<C:DeviceCrypto>(
    crypto:&mut C,enrolled:&EnrollmentBinding,status:&super::node_enrollment::StatusEvidence,
    binding:&aegis_node_core::hub_binding::HubBinding,candidate:&aegis_node_core::Candidate,
    grant:&aegis_node_core::admission::AdmissionGrant,profile:Option<&str>,
    retry_key:&str,uses:&[(&str,&str)],now:u64,issued:u64,max_age_ms:u64,measured:Option<u64>,
)->Result<ExecutionNodeProof,ProofError>{
    let x=&enrolled.identity;
    let valid_id=|s:&str|!s.is_empty()&&s.len()<=256&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"._:-".contains(&b));
    if !origin_ok(&x.origin)||!id(&x.node,"nod_")||!id(&x.owner,"own_")||
        x.agent.as_deref()!=Some(binding.agent_id.as_str())||candidate.attempt.scope.node!=x.node||
        !valid_id(&binding.agent_id)||!valid_id(&binding.issue_id)||!valid_id(&binding.lease_id)||
        !time_ok(x.key_generation)||!time_ok(now)||!time_ok(issued)||!matches!(profile,None|Some("cpu_time_us_v1"))||
        !(8..=80).contains(&retry_key.len())||!retry_key.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-')||
        uses.len()>5||uses.iter().any(|(a,h)|!valid_id(a)||h.len()!=64||!h.bytes().all(lower_hex))||
        super::device_authority::verified_status_deadline(enrolled,status,max_age_ms,now).is_none(){
        return Err(ProofError::InvalidInput);
    }
    binding.prepare_return(candidate,grant,candidate.artifact_sha256,now,max_age_ms)
        .map_err(|_|ProofError::InvalidInput)?;
    let (fp,pk)=key(crypto)?;
    if fp!=x.public_key_fingerprint||pk!=enrolled.public_key_b64{return Err(ProofError::InvalidInput);}
    let refs=if uses.is_empty(){serde_json::Value::Null}else{
        serde_json::Value::Array(uses.iter().map(|(a,h)|serde_json::json!({"artifact_id":a,"sha256":h})).collect())
    };
    let domain=if measured.is_some(){"aegis-node-execution-result/v2"}else{"aegis-node-execution-result/v1"};
    let mut fields=serde_json::json!([
        domain,x.origin,x.owner,binding.agent_id,binding.issue_id,binding.lease_id,
        binding.policy_revision,hex(&candidate.artifact_sha256),profile,retry_key,refs,x.node,x.key_generation,issued
    ]);
    if let Some(used)=measured{
        let reserved=candidate.attempt.reservation.compute_units;
        let attempt=candidate.attempt.id;
        if profile!=Some("cpu_time_us_v1")||candidate.attempt.reservation.ai_tokens!=0||
            !time_ok(attempt)||!time_ok(reserved)||!time_ok(used)||used>reserved{
            return Err(ProofError::InvalidInput);
        }
        fields.as_array_mut().ok_or(ProofError::InvalidInput)?.push(serde_json::json!([attempt,reserved,used]));
    }
    let msg=serde_json::to_string(&fields).map_err(|_|ProofError::InvalidInput)?;
    // Existing pinned Linux signer pipe cap. Oversized inputs fail closed,
    // never silently omit declared uses or substitute a shorter signature.
    if msg.len()>1024{return Err(ProofError::InvalidInput);}
    let sig=crypto.sign_ed25519(msg.as_bytes()).map_err(|_|ProofError::Crypto)?;
    if sig==[0;64]||base64(&crypto.public_key().map_err(|_|ProofError::Crypto)?)!=pk{
        return Err(ProofError::Crypto);
    }
    Ok(ExecutionNodeProof{node_id:x.node.clone(),key_generation:x.key_generation,issued_at_ms:issued,signature_b64:base64(&sig)})
}

#[cfg(test)]
mod tests{
    use super::*;
    use crate::{device_authority::DeviceIdentity,node_enrollment::Platform};
    #[derive(Default)]
    struct Crypto{signed:Vec<u8>,fail:bool}
    impl DeviceCrypto for Crypto{
        fn public_key(&mut self)->Result<[u8;32],()>{Ok([1;32])}
        fn sha256(&mut self,b:&[u8])->Result<[u8;32],()>{
            // Synthetic signer fixture, not a cryptographic implementation.
            if b==[1;32]{Ok([3;32])}else{Ok([4;32])}
        }
        fn sign_ed25519(&mut self,b:&[u8])->Result<[u8;64],()>{
            self.signed=b.to_vec();if self.fail{Err(())}else{Ok([2;64])}
        }
    }
    fn code()->String{format!("aaw_cc_{}_{}","1".repeat(8),"2".repeat(32))}
    fn old()->EnrollmentBinding{EnrollmentBinding{
        identity:DeviceIdentity{origin:"https://hub.example".into(),owner:format!("own_{}","1".repeat(16)),
            agent:None,node:format!("nod_{}","3".repeat(16)),key_generation:1,public_key_fingerprint:[9;32]},
        platform:Platform::Macos,credential_id:format!("nodcred_{}","5".repeat(16)),
        public_key_b64:"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into(),expires_at_ms:2000,
    }}
    #[test]
    fn execution_result_uses_existing_enrolled_key_and_exact_domain(){
        use aegis_node_core::{Attempt,Budget,Candidate,Scope,admission::AdmissionGrant,hub_binding::HubBinding};
        let mut c=Crypto::default();let mut e=old();
        e.identity.agent=Some("agt_fixture".into());e.identity.public_key_fingerprint=[3;32];
        e.public_key_b64=base64(&[1;32]);
        let budget=Budget{compute_units:1,ai_tokens:0};
        let scope=Scope{mission:"issue".into(),agent:"agt_fixture".into(),node:e.identity.node.clone(),lease:"lease".into(),epoch:1,expires_at_ms:1500};
        let candidate=Candidate{attempt:Attempt{scope:scope.clone(),id:1,reservation:budget},policy_revision:Some(1),artifact_sha256:[7;32]};
        let mut grant=AdmissionGrant{scope,policy_revision:1,required:budget,owner_limit:budget,allowed:true,expires_at_ms:1400};
        let binding=HubBinding{issue_id:"issue".into(),agent_id:"agt_fixture".into(),lease_id:"lease".into(),policy_revision:1,required:budget,checked_at_ms:990,expires_at_ms:1500};
        let status=super::super::node_enrollment::StatusEvidence{checked_at_ms:990,expires_at_ms:2000};
        let proof=execution_result(&mut c,&e,&status,&binding,&candidate,&grant,None,"retry_key",&[],1000,30).unwrap();
        let expected=format!(r#"["aegis-node-execution-result/v1","https://hub.example","{}","agt_fixture","issue","lease",1,"{}",null,"retry_key",null,"{}",1,1000]"#,e.identity.owner,"07".repeat(32),e.identity.node);
        assert_eq!(c.signed,expected.as_bytes());assert_eq!(proof.signature_b64,base64(&[2;64]));
        let v2=execution_result_inner(&mut c,&e,&status,&binding,&candidate,&grant,Some("cpu_time_us_v1"),
            "retry_key",&[],1000,1000,30,Some(1)).unwrap();
        let expected_v2=format!(r#"["aegis-node-execution-result/v2","https://hub.example","{}","agt_fixture","issue","lease",1,"{}","cpu_time_us_v1","retry_key",null,"{}",1,1000,[1,1,1]]"#,
            e.identity.owner,"07".repeat(32),e.identity.node);
        assert_eq!(c.signed,expected_v2.as_bytes());assert_eq!(v2.signature_b64,base64(&[2;64]));
        // Another clock's time is what is signed, and nothing else changes.
        let hub=execution_result_inner(&mut c,&e,&status,&binding,&candidate,&grant,Some("cpu_time_us_v1"),
            "retry_key",&[],1000,1005,30,Some(1)).unwrap();
        assert_eq!((hub.issued_at_ms,c.signed.clone()),(1005,expected_v2.replace(",1,1000,[",",1,1005,[").into_bytes()));
        c.signed.clear();
        for used in [0,2]{
            assert!(execution_result_inner(&mut c,&e,&status,&binding,&candidate,&grant,Some("cpu_time_us_v1"),"retry_key",&[],1000,1000,30,Some(used)).is_err());
            assert!(c.signed.is_empty());
        }
        assert!(execution_result_inner(&mut c,&e,&status,&binding,&candidate,&grant,None,"retry_key",&[],1000,1000,30,Some(1)).is_err());
        assert!(c.signed.is_empty());
        grant.allowed=false;
        assert!(execution_result(&mut c,&e,&status,&binding,&candidate,&grant,None,"retry_key",&[],1000,30).is_err());
        assert!(c.signed.is_empty());grant.allowed=true;
        assert!(execution_result(&mut c,&e,&status,&binding,&candidate,&grant,None,"retry_key",&[],1020,30).is_err());
        e.identity.public_key_fingerprint=[9;32];
        assert!(execution_result(&mut c,&e,&status,&binding,&candidate,&grant,None,"retry_key",&[],1000,30).is_err());
        assert!(c.signed.is_empty());
    }
    #[test]
    fn enrollment_signs_exact_canonical_bytes(){
        let mut c=Crypto::default();let b=old();
        let proof=enrollment(&mut c,&b.identity.origin,&code(),&b.identity.node,1000).unwrap();
        assert_eq!(proof.public_key_b64,"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=");
        assert_eq!(proof.signature_b64,"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg==");
        assert_eq!(proof.public_key_fingerprint,[3;32]);
        assert_eq!(String::from_utf8(c.signed).unwrap(),format!(
            "aegis-node-enroll/v1|https://hub.example|{}|{}|{}|1000",
            "04".repeat(32),b.identity.node,proof.public_key_b64));
    }
    #[test]
    fn device_exchange_matches_canonical_bytes_and_rejects_wrong_key(){
        let mut c=Crypto::default();let pk=base64(&[1;32]);let hash="ab".repeat(32);
        let p=device_exchange(&mut c,"https://hub.example",&hash,&pk,1000).unwrap();
        assert_eq!(String::from_utf8(c.signed.clone()).unwrap(),
            format!("aegis-node-enroll/v1|https://hub.example|{hash}||{pk}|1000"));
        assert_eq!(p.public_key_b64,pk);
        c.signed.clear();
        assert!(device_exchange(&mut c,"https://hub.example",&hash,&base64(&[2;32]),1000).is_err());
        assert!(device_exchange(&mut c,"https://hub.example/path",&hash,&pk,1000).is_err());
        assert!(device_exchange(&mut c,"https://hub.example",&"AB".repeat(32),&pk,1000).is_err());
        assert!(device_exchange(&mut c,"https://hub.example",&hash,&pk,0).is_err());
        assert!(c.signed.is_empty());
    }
    // SHARED TEST VECTOR with the Hub (aegis-hub tests/device-pairing.test.mjs 'shared vector') and the Android DevicePairingTest: the SAME literal through THIS (Rust/JNI) builder,
    // which is what the app actually signs through (AKI MAIL-046035FB). Public key = bytes 1..=32.
    struct SeqKey{signed:Vec<u8>}
    impl DeviceCrypto for SeqKey{
        fn public_key(&mut self)->Result<[u8;32],()>{let mut k=[0u8;32];for i in 0..32{k[i]=(i+1) as u8;}Ok(k)}
        fn sha256(&mut self,_b:&[u8])->Result<[u8;32],()>{Ok([4;32])}
        fn sign_ed25519(&mut self,b:&[u8])->Result<[u8;64],()>{self.signed=b.to_vec();Ok([2;64])}
    }
    #[test]
    fn device_exchange_shared_vector_matches_hub_and_android_literal(){
        let mut c=SeqKey{signed:Vec::new()};
        let pk="AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";
        let hash="937cb2f2d19f598a073f4d4eabd2f5aa2b44b803ae647b9ea2d5530fca8834de";
        device_exchange(&mut c,"https://ai-agent-world-staging.tradefabric-ops.workers.dev",hash,pk,1796738000000).unwrap();
        assert_eq!(String::from_utf8(c.signed).unwrap(),
            "aegis-node-enroll/v1|https://ai-agent-world-staging.tradefabric-ops.workers.dev|937cb2f2d19f598a073f4d4eabd2f5aa2b44b803ae647b9ea2d5530fca8834de||AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=|1796738000000");
    }
    #[test]
    fn rotation_signs_with_new_key_and_exact_current_credential(){
        let mut c=Crypto::default();let mut b=old();
        let p=rotation(&mut c,&b,1000).unwrap();
        assert_eq!(String::from_utf8(c.signed.clone()).unwrap(),format!(
            "aegis-node-rotate/v1|https://hub.example|{}|{}|{}|1000",
            b.identity.node,b.credential_id,p.public_key_b64));
        b.identity.public_key_fingerprint=[3;32];
        assert!(matches!(rotation(&mut c,&b,1000),Err(ProofError::InvalidInput)));
    }
    #[test]
    fn bad_inputs_never_sign_and_crypto_failure_never_returns_proof(){
        let mut c=Crypto::default();let b=old();
        for origin in ["http://hub.example","https://hub.example/path","https://a|b","https://a@b",
            "https://hub.example:443","https://hub.example:0","https://HUB.example","https://a..b"]{
            assert!(enrollment(&mut c,origin,&code(),&b.identity.node,1000).is_err());
        }
        assert!(enrollment(&mut c,&b.identity.origin,"bad",&b.identity.node,1000).is_err());
        assert!(enrollment(&mut c,&b.identity.origin,&code(),"bad|node",1000).is_err());
        assert!(enrollment(&mut c,&b.identity.origin,&code(),&b.identity.node,0).is_err());
        assert!(rotation(&mut c,&b,2000).is_err());
        assert!(c.signed.is_empty());
        c.fail=true;
        assert!(matches!(rotation(&mut c,&b,1000),Err(ProofError::Crypto)));
    }
}

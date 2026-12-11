//! Validate the data object from the authenticated-origin NE9 enrollment
//! response before handing the one-time bearer to the platform's private store.
//! Hub PoP contract verified at 9bf3a69c913bbff020d9e120e1f86d6f205494ec.
//! This is NOT a transport, signature verifier, keychain implementation, or
//! proof that Hub has verified possession of the device's private key.
use super::device_authority::DeviceIdentity;
use aegis_node_core::admission::JSON_SAFE_MAX;
use serde::Deserialize;

// Authenticated server record timestamps may lead the device UTC clock by
// at most five seconds. Bound the skew so arbitrarily future-dated records
// cannot masquerade as current. Never extend proof age, credential expiry,
// status round-trip freshness, local consent or authorization windows.
const MAX_SERVER_CLOCK_SKEW_MS:u64=5_000;
fn server_timestamp_current(timestamp:u64,local_now:u64)->bool{
    timestamp>0&&timestamp<=JSON_SAFE_MAX&&
        timestamp<=local_now.saturating_add(MAX_SERVER_CLOCK_SKEW_MS)
}

#[derive(Clone,Copy,PartialEq,Eq,Debug)]
pub enum Platform { Linux, Macos, Android }
impl Platform {
    fn wire(self)->&'static str{match self{Self::Linux=>"linux",Self::Macos=>"macos",Self::Android=>"android"}}
}
#[derive(Debug,PartialEq,Eq)]
pub enum EnrollmentError { Invalid, Store }
/// No bearer, raw response, or private key in the public return value.
#[derive(Debug,Clone)]
pub struct EnrollmentBinding {
    pub identity:DeviceIdentity,
    pub platform:Platform,
    pub credential_id:String,
    pub public_key_b64:String,
    pub expires_at_ms:u64,
}
/// The host must atomically save the binding AND bearer in owner-private,
/// platform-protected storage, refusing an occupied enrollment. Never log the
/// bearer; Err means the host must not enable work or auto-redeem another code.
/// This interface is not itself a secure storage implementation.
pub trait EnrollmentStore {
    fn store_new(&mut self,binding:&EnrollmentBinding,bearer:&str)->Result<(),()>;
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Data{node:Node,credential:String,credential_record:Record,bound_tenant:String}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Node{
    node_id:String,owner_id:String,#[serde(deserialize_with="required_nullable")] agent_id:Option<String>,label:String,platform:String,
    public_key_b64:String,public_fingerprint:String,key_generation:u64,status:String,credential_id:String,
    created_at:u64,updated_at:u64,#[serde(deserialize_with="required_nullable")] rotated_at:Option<u64>,
    #[serde(deserialize_with="required_nullable")] revoked_at:Option<u64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record{
    credential_id:String,node_id:String,owner_id:String,#[serde(deserialize_with="required_nullable")] agent_id:Option<String>,
    key_prefix:String,key_generation:u64,public_key_b64:String,public_fingerprint:String,
    issued_at:u64,expires_at:u64,#[serde(deserialize_with="required_nullable")] revoked_at:Option<u64>,status:String,
}
// Wire records carry explicit null for absent bindings and revocations.
// Omission is a malformed record, not proof of owner-only or active status.
fn required_nullable<'de,D:serde::Deserializer<'de>,T:Deserialize<'de>>(d:D)->Result<Option<T>,D::Error>{
    Option::<T>::deserialize(d)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusData{node:Node,credential_record:Record}
/// Observation only: this does not create a mission grant or prove local
/// delegation. The existing LocalAuthority must still check current consent.
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct StatusEvidence{pub checked_at_ms:u64,pub expires_at_ms:u64}
/// Call only for a fresh, correlated authenticated status response from the
/// pinned origin, using the enrolled node's own credential. No cache replay.
/// request_started_ms and received_ms are trusted local UTC times. Reuse the
/// existing bounded check cadence; this function performs no network call.
pub fn validate_status(raw_data:&[u8],binding:&EnrollmentBinding,request_started_ms:u64,
    received_ms:u64,max_roundtrip_ms:u64)->Result<StatusEvidence,EnrollmentError>{
    let deny=EnrollmentError::Invalid;
    if raw_data.len()>16384||request_started_ms==0||received_ms<request_started_ms||
        received_ms>JSON_SAFE_MAX||max_roundtrip_ms==0||max_roundtrip_ms>60_000||
        received_ms-request_started_ms>=max_roundtrip_ms||binding.expires_at_ms<=received_ms{return Err(deny);}
    let d:StatusData=serde_json::from_slice(raw_data).map_err(|_|EnrollmentError::Invalid)?;
    let n=&d.node;let r=&d.credential_record;let x=&binding.identity;
    let fp=fingerprint(x.public_key_fingerprint);
    if n.owner_id!=x.owner||r.owner_id!=x.owner||n.node_id!=x.node||r.node_id!=x.node||
        n.agent_id!=x.agent||r.agent_id!=x.agent||n.platform!=binding.platform.wire()||
        n.public_key_b64!=binding.public_key_b64||r.public_key_b64!=binding.public_key_b64||
        n.public_fingerprint!=fp||r.public_fingerprint!=fp||
        x.key_generation==0||n.key_generation!=x.key_generation||r.key_generation!=x.key_generation||
        n.credential_id!=binding.credential_id||r.credential_id!=binding.credential_id||
        !id(&r.credential_id,"nodcred_")||n.status!="active"||r.status!="ACTIVE"||
        n.revoked_at.is_some()||r.revoked_at.is_some()||n.created_at==0||
        n.created_at>n.updated_at||!server_timestamp_current(n.updated_at,received_ms)||
        r.issued_at<n.created_at||!server_timestamp_current(r.issued_at,received_ms)||
        n.updated_at<r.issued_at||n.rotated_at.is_some_and(|t|t<n.created_at||t>n.updated_at)||
        r.expires_at<=received_ms||r.expires_at<=r.issued_at||r.expires_at>binding.expires_at_ms{return Err(deny);}
    let tail=r.key_prefix.strip_prefix("aaw_nod_").ok_or(EnrollmentError::Invalid)?;
    if tail.len()!=12||!tail.bytes().all(lower_hex){return Err(deny);}
    // Age starts at request initiation, not at completion. A slow response
    // cannot extend the freshness window.
    Ok(StatusEvidence{checked_at_ms:request_started_ms,expires_at_ms:r.expires_at})
}
pub(super) fn id(s:&str,prefix:&str)->bool{
    s.strip_prefix(prefix).is_some_and(|v|v.len()==16&&v.bytes().all(lower_hex))
}
pub(super) fn lower_hex(b:u8)->bool{b.is_ascii_digit()||(b'a'..=b'f').contains(&b)}
fn fingerprint(b:[u8;32])->String{
    format!("sha256:{}",b.iter().map(|v|format!("{v:02x}")).collect::<String>())
}
/// Fresh enrollment only: host-generated unique nod_ ID, expected owner from
/// approved enrollment, exact public SHA256 fingerprint from its local key.
/// Call only after the trusted HTTPS/Connect layer verifies the endpoint and
/// success envelope. Never pass a response supplied by a mission or peer.
/// A lost or refused response requires owner reconciliation, not blind retry.
pub fn accept_fresh_enrollment<S:EnrollmentStore>(
    raw_data:&[u8],expected:&DeviceIdentity,proof:&super::node_pop::Proof,platform:Platform,now_ms:u64,store:&mut S,
)->Result<EnrollmentBinding,EnrollmentError>{
    let deny=EnrollmentError::Invalid;
    if raw_data.len()>16384||now_ms==0||now_ms>JSON_SAFE_MAX||
        expected.key_generation!=1||expected.public_key_fingerprint==[0;32]||
        proof.public_key_fingerprint!=expected.public_key_fingerprint||
        proof.public_key_b64.len()!=44||proof.issued_at_ms==0||proof.issued_at_ms>now_ms||
        now_ms-proof.issued_at_ms>300_000||
        !id(&expected.owner,"own_")||!id(&expected.node,"nod_")||
        expected.agent.as_ref().is_some_and(|a|!id(a,"agt_"))||
        !expected.origin.starts_with("https://")||expected.origin.len()>256{return Err(deny);}
    let d:Data=serde_json::from_slice(raw_data).map_err(|_|EnrollmentError::Invalid)?;
    let n=&d.node;let r=&d.credential_record;
    let fp=fingerprint(expected.public_key_fingerprint);
    if d.bound_tenant!=expected.owner||n.owner_id!=expected.owner||r.owner_id!=expected.owner||
        n.node_id!=expected.node||r.node_id!=expected.node||
        n.agent_id!=expected.agent||r.agent_id!=expected.agent||
        n.platform!=platform.wire()||n.public_key_b64!=proof.public_key_b64||r.public_key_b64!=proof.public_key_b64||
        n.public_fingerprint!=fp||r.public_fingerprint!=fp||
        n.key_generation!=1||r.key_generation!=1||n.status!="active"||r.status!="ACTIVE"||
        n.revoked_at.is_some()||r.revoked_at.is_some()||n.rotated_at.is_some()||
        !id(&n.credential_id,"nodcred_")||r.credential_id!=n.credential_id||
        n.label.trim().is_empty()||n.label.encode_utf16().count()>80||
        n.label.chars().any(|c|c.is_control()||c=='<'||c=='>')||
        !server_timestamp_current(r.issued_at,now_ms)||n.created_at!=r.issued_at||n.updated_at!=r.issued_at||
        r.expires_at<=now_ms||r.expires_at<=r.issued_at||r.expires_at>JSON_SAFE_MAX{return Err(deny);}
    // Wire shape from Hub: prefix + 12 lowercase hex + '_' + 48 lowercase hex.
    // Shape and exact prefix check only; this is not cryptographic validation.
    let tail=r.key_prefix.strip_prefix("aaw_nod_").ok_or(EnrollmentError::Invalid)?;
    if tail.len()!=12||!tail.bytes().all(lower_hex){return Err(EnrollmentError::Invalid);}
    let body=d.credential.strip_prefix(&r.key_prefix).and_then(|s|s.strip_prefix('_')).ok_or(EnrollmentError::Invalid)?;
    if body.len()!=48||!body.bytes().all(lower_hex){return Err(EnrollmentError::Invalid);}
    let binding=EnrollmentBinding{identity:expected.clone(),platform,credential_id:n.credential_id.clone(),
        public_key_b64:proof.public_key_b64.clone(),expires_at_ms:r.expires_at};
    store.store_new(&binding,&d.credential).map_err(|_|EnrollmentError::Store)?;
    Ok(binding)
}

#[cfg(test)]
mod tests{
    use super::*;
    use serde_json::{json,Value};
    #[derive(Default)]
    struct Store{writes:usize,fail:bool}
    impl EnrollmentStore for Store{
        fn store_new(&mut self,_:&EnrollmentBinding,_:&str)->Result<(),()>{
            self.writes+=1;if self.fail{Err(())}else{Ok(())}
        }
    }
    fn fixture()->(DeviceIdentity,Value){
        let x=DeviceIdentity{origin:"https://hub.example".into(),owner:format!("own_{}","1".repeat(16)),
            agent:None,node:format!("nod_{}","2".repeat(16)),key_generation:1,public_key_fingerprint:[3;32]};
        let cid=format!("nodcred_{}","4".repeat(16));
        let prefix=format!("aaw_nod_{}","5".repeat(12));
        let wire=json!({"bound_tenant":x.owner,"credential":format!("{}_{}",prefix,"6".repeat(48)),
            "node":{"node_id":x.node,"owner_id":x.owner,"agent_id":null,"label":"Mac","platform":"macos",
                "public_key_b64":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","public_fingerprint":fingerprint(x.public_key_fingerprint),"key_generation":1,"status":"active",
                "credential_id":cid,"created_at":100,"updated_at":100,"rotated_at":null,"revoked_at":null},
            "credential_record":{"credential_id":cid,"node_id":x.node,"owner_id":x.owner,"agent_id":null,
                "key_prefix":prefix,"public_key_b64":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","public_fingerprint":fingerprint(x.public_key_fingerprint),"key_generation":1,
                "issued_at":100,"expires_at":200,"revoked_at":null,"status":"ACTIVE"}});
        (x,wire)
    }
    fn accept(x:&DeviceIdentity,v:&Value,s:&mut Store)->Result<EnrollmentBinding,EnrollmentError>{
        let proof=super::super::node_pop::Proof{public_key_b64:"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            signature_b64:String::new(),issued_at_ms:99,public_key_fingerprint:x.public_key_fingerprint};
        accept_fresh_enrollment(v.to_string().as_bytes(),x,&proof,Platform::Macos,101,s)
    }
    #[test]
    fn authenticated_server_clock_skew_is_bounded_for_enroll_and_status(){
        let local=100_000u64;
        for (delta,allowed) in [(-1000i64,true),(200,true),(4900,true),(5000,true),(5100,false)]{
            let (x,mut v)=fixture();
            let issued=(local as i64+delta) as u64;
            v["node"]["created_at"]=json!(issued);
            v["node"]["updated_at"]=json!(issued);
            v["credential_record"]["issued_at"]=json!(issued);
            v["credential_record"]["expires_at"]=json!(local+60_000);
            let proof=super::super::node_pop::Proof{public_key_b64:v["node"]["public_key_b64"].as_str().unwrap().into(),
                signature_b64:String::new(),issued_at_ms:local-100,public_key_fingerprint:x.public_key_fingerprint};
            let mut s=Store::default();
            let result=accept_fresh_enrollment(v.to_string().as_bytes(),&x,&proof,Platform::Macos,local,&mut s);
            assert_eq!(result.is_ok(),allowed,"enrollment delta {delta}");
            assert_eq!(s.writes,usize::from(allowed));
            // Independent previously enrolled binding: test status even when
            // enrollment would deny the same server timestamp.
            let binding=EnrollmentBinding{identity:x.clone(),platform:Platform::Macos,
                credential_id:v["node"]["credential_id"].as_str().unwrap().into(),
                public_key_b64:proof.public_key_b64.clone(),expires_at_ms:local+60_000};
            let status=json!({"node":v["node"],"credential_record":v["credential_record"]});
            assert_eq!(validate_status(status.to_string().as_bytes(),&binding,local-1,local,60).is_ok(),allowed,"status delta {delta}");
            if allowed {
                v["credential_record"]["expires_at"]=json!(issued);
                assert!(accept_fresh_enrollment(v.to_string().as_bytes(),&x,&proof,Platform::Macos,local,&mut s).is_err());
                assert_eq!(s.writes,1);
            }
        }
    }
    #[test]
    fn exact_owner_and_agent_bound_enrollment(){
        let (mut x,mut v)=fixture();let mut s=Store::default();
        assert_eq!(accept(&x,&v,&mut s).unwrap().identity,x);assert_eq!(s.writes,1);
        x.agent=Some(format!("agt_{}","7".repeat(16)));
        v["node"]["agent_id"]=json!(x.agent);v["credential_record"]["agent_id"]=json!(x.agent);
        assert_eq!(accept(&x,&v,&mut s).unwrap().identity,x);assert_eq!(s.writes,2);
    }
    #[test]
    fn mismatch_revocation_expiry_or_reenrollment_never_writes(){
        for case in 0..16{
            let (x,mut v)=fixture();let mut s=Store::default();
            match case{
                0=>v["bound_tenant"]=json!("wrong"),
                1=>v["node"]["owner_id"]=json!("wrong"),
                2=>v["credential_record"]["node_id"]=json!("wrong"),
                3=>v["node"]["agent_id"]=json!("wrong"),
                4=>v["node"]["public_fingerprint"]=json!("wrong"),
                5=>v["credential_record"]["key_generation"]=json!(2),
                6=>v["node"]["revoked_at"]=json!(101),
                7=>v["credential_record"]["expires_at"]=json!(101),
                8=>v["node"]["rotated_at"]=json!(100),
                9=>v["node"]["platform"]=json!("android"),
                10=>v["credential"]=json!("wrong"),
                11=>v["credential_record"]["credential_id"]=json!("wrong"),
                12=>v["node"]["public_key_b64"]=json!("wrong"),
                13=>v["credential_record"]["public_key_b64"]=json!(null),
                14=>{v["node"].as_object_mut().unwrap().remove("public_key_b64");},
                _=>v["unexpected"]=json!(true),
            }
            assert!(matches!(accept(&x,&v,&mut s),Err(EnrollmentError::Invalid)),"case {case}");
            assert_eq!(s.writes,0);
        }
    }
    #[test]
    fn status_is_observation_not_new_authority(){
        let(x,v)=fixture();let mut s=Store::default();
        let b=accept(&x,&v,&mut s).unwrap();
        let status=json!({"node":v["node"],"credential_record":v["credential_record"]});
        assert_eq!(validate_status(status.to_string().as_bytes(),&b,110,111,60),
            Ok(StatusEvidence{checked_at_ms:110,expires_at_ms:200}));
        assert_eq!(s.writes,1);
        assert!(validate_status(status.to_string().as_bytes(),&b,110,170,60).is_err());
        assert!(validate_status(status.to_string().as_bytes(),&b,110,109,60).is_err());
        assert!(validate_status(status.to_string().as_bytes(),&b,199,200,60).is_err());
    }
    #[test]
    fn status_refuses_changed_revoked_or_incomplete_device(){
        let(x,v)=fixture();let mut s=Store::default();
        let b=accept(&x,&v,&mut s).unwrap();
        for case in 0..15{
            let mut w=json!({"node":v["node"],"credential_record":v["credential_record"]});
            match case{
                0=>w["node"]["status"]=json!("revoked"),
                1=>w["credential_record"]["revoked_at"]=json!(111),
                2=>w["node"]["key_generation"]=json!(2),
                3=>w["credential_record"]["credential_id"]=json!("nodcred_other"),
                4=>w["credential_record"]["owner_id"]=json!("other"),
                5=>w["node"]["public_fingerprint"]=json!("other"),
                6=>w["credential_record"]["expires_at"]=json!(201),
                7=>w["credential_record"]["expires_at"]=json!(111),
                8=>{w["node"].as_object_mut().unwrap().remove("agent_id");},
                9=>{w["credential_record"].as_object_mut().unwrap().remove("revoked_at");},
                10=>w["credential"]=json!("unexpected"),
                11=>w["node"]["public_key_b64"]=json!("wrong"),
                12=>w["credential_record"]["public_key_b64"]=json!(null),
                13=>{w["node"].as_object_mut().unwrap().remove("public_key_b64");},
                // Keep rejecting future timestamps outside the approved skew bound.
                _=>w["node"]["updated_at"]=json!(111+MAX_SERVER_CLOCK_SKEW_MS+1),
            }
            assert!(validate_status(w.to_string().as_bytes(),&b,110,111,60).is_err(),"case {case}");
        }
    }
    #[test]
    fn missing_nullable_fields_cannot_look_like_valid_enrollment(){
        let(x,mut v)=fixture();let mut s=Store::default();
        v["node"].as_object_mut().unwrap().remove("agent_id");
        assert!(matches!(accept(&x,&v,&mut s),Err(EnrollmentError::Invalid)));
        assert_eq!(s.writes,0);
    }
    #[test]
    fn failed_private_store_does_not_return_a_binding(){
        let (x,v)=fixture();let mut s=Store{writes:0,fail:true};
        assert!(matches!(accept(&x,&v,&mut s),Err(EnrollmentError::Store)));
        assert_eq!(s.writes,1);
    }
}

//! Validate the data object from the authenticated-origin NE9 enrollment
//! response before handing the one-time bearer to the platform's private store.
//! Hub PoP contract verified at 9bf3a69c913bbff020d9e120e1f86d6f205494ec.
//! This is NOT a transport, signature verifier, keychain implementation, or
//! proof that Hub has verified possession of the device's private key.
use super::device_authority::DeviceIdentity;
use super::node_qualification::JobPermission;
use aegis_node_core::admission::JSON_SAFE_MAX;
use serde::Deserialize;

#[derive(Clone,Copy,PartialEq,Eq,Debug)]
pub enum Platform { Linux, Macos, Android, Windows }
impl Platform {
    fn wire(self)->&'static str{match self{Self::Linux=>"linux",Self::Macos=>"macos",Self::Android=>"android",Self::Windows=>"windows"}}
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
    /// The end that the Hub named at the pairing. It proves which record this
    /// is and ends nothing: once on, always on (Founder 3544). Whether the
    /// credential still stands is only in the Hub's fresh answer.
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
struct StatusData{node:Node,credential_record:Record,#[serde(default)] job_permission:Option<JobPermission>}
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
    validate_status_with_permission(raw_data,binding,request_started_ms,received_ms,max_roundtrip_ms,None)
        .map(|(status,_)|status)
}
/// One parse of the existing authenticated status. `asked_build` is the build
/// this node named in its request: only then may the reply carry
/// `job_permission`, and only for that build. No cache, grant or activation.
pub fn validate_status_with_permission(raw_data:&[u8],binding:&EnrollmentBinding,request_started_ms:u64,
    received_ms:u64,max_roundtrip_ms:u64,asked_build:Option<&str>)
    ->Result<(StatusEvidence,Option<JobPermission>),EnrollmentError>{
    let deny=EnrollmentError::Invalid;
    if raw_data.len()>16384||request_started_ms==0||received_ms<request_started_ms||
        received_ms>JSON_SAFE_MAX||max_roundtrip_ms==0||max_roundtrip_ms>60_000||
        received_ms-request_started_ms>=max_roundtrip_ms{return Err(deny);}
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
        n.created_at>n.updated_at||n.updated_at>received_ms.saturating_add(HUB_CLOCK_AHEAD_MS)||
        r.issued_at<n.created_at||r.issued_at>received_ms.saturating_add(HUB_CLOCK_AHEAD_MS)||
        n.updated_at<r.issued_at||n.rotated_at.is_some_and(|t|t<n.created_at||t>n.updated_at)||
        r.expires_at<=received_ms||r.expires_at>JSON_SAFE_MAX{return Err(deny);}
    let tail=r.key_prefix.strip_prefix("aaw_nod_").ok_or(EnrollmentError::Invalid)?;
    if tail.len()!=12||!tail.bytes().all(lower_hex){return Err(deny);}
    // Age starts at request initiation, not at completion. A slow response
    // cannot extend the freshness window.
    let permission=d.job_permission;
    if permission.as_ref().is_some_and(|p|asked_build.is_none_or(|b|p.build_manifest_sha256!=b)){return Err(deny);}
    Ok((StatusEvidence{checked_at_ms:request_started_ms,expires_at_ms:r.expires_at},permission))
}
pub use aegis_node_core::hub_binding::HUB_CLOCK_AHEAD_MS;
pub(super) fn id(s:&str,prefix:&str)->bool{
    s.strip_prefix(prefix).is_some_and(|v|v.len()==16&&v.bytes().all(lower_hex))
}
pub(super) fn lower_hex(b:u8)->bool{b.is_ascii_digit()||(b'a'..=b'f').contains(&b)}
fn fingerprint(b:[u8;32])->String{
    format!("sha256:{}",b.iter().map(|v|format!("{v:02x}")).collect::<String>())
}
// Closed diagnostic label of the check that refused the last
// accept_fresh_enrollment on this thread (0 = none). A log label only: never
// an authority, never a field value, never read to decide anything.
thread_local!{static LAST_ACCEPT_CHECK:std::cell::Cell<u8>=const{std::cell::Cell::new(0)};}
pub fn last_accept_check()->u8{LAST_ACCEPT_CHECK.with(|c|c.get())}
pub mod accept_check{
    pub const PRECONDITION:u8=1;pub const PARSE:u8=2;pub const TENANT:u8=3;pub const NODE_ID:u8=4;
    pub const AGENT:u8=5;pub const PLATFORM:u8=6;pub const PUBLIC_KEY:u8=7;pub const FINGERPRINT:u8=8;
    pub const KEY_GENERATION:u8=9;pub const STATUS:u8=10;pub const REVOKED_OR_ROTATED:u8=11;
    pub const CREDENTIAL_ID:u8=12;pub const LABEL:u8=13;pub const ISSUED_AT:u8=14;
    pub const CREATED_UPDATED:u8=15;pub const EXPIRES_AT:u8=16;pub const KEY_PREFIX:u8=17;
    pub const CREDENTIAL_SHAPE:u8=18;pub const STORE:u8=19;
    pub const PARSE_UNKNOWN_FIELD:u8=20;pub const PARSE_MISSING_FIELD:u8=21;
}
/// Fresh enrollment only: host-generated unique nod_ ID, expected owner from
/// approved enrollment, exact public SHA256 fingerprint from its local key.
/// Call only after the trusted HTTPS/Connect layer verifies the endpoint and
/// success envelope. Never pass a response supplied by a mission or peer.
/// A lost or refused response requires owner reconciliation, not blind retry.
pub fn accept_fresh_enrollment<S:EnrollmentStore>(
    raw_data:&[u8],expected:&DeviceIdentity,proof:&super::node_pop::Proof,platform:Platform,now_ms:u64,store:&mut S,
)->Result<EnrollmentBinding,EnrollmentError>{
    LAST_ACCEPT_CHECK.with(|c|c.set(0));
    let r=accept_classified(raw_data,expected,proof,platform,now_ms,store);
    if let Err((_,check))=&r{LAST_ACCEPT_CHECK.with(|c|c.set(*check));}
    r.map_err(|(e,_)|e)
}
// Same checks, same order of evaluation and the same overall verdict as the
// single combined condition it replaces; each group only carries its label.
fn accept_classified<S:EnrollmentStore>(
    raw_data:&[u8],expected:&DeviceIdentity,proof:&super::node_pop::Proof,platform:Platform,now_ms:u64,store:&mut S,
)->Result<EnrollmentBinding,(EnrollmentError,u8)>{
    use accept_check as c;
    let deny=|k:u8|Err((EnrollmentError::Invalid,k));
    if proof.public_key_fingerprint!=expected.public_key_fingerprint||
        proof.issued_at_ms==0||proof.issued_at_ms>now_ms||
        now_ms-proof.issued_at_ms>300_000{return deny(c::PRECONDITION);}
    let (binding,bearer)=validate_initial_record(raw_data,expected,&proof.public_key_b64,platform,now_ms,Some(proof.issued_at_ms))?;
    store.store_new(&binding,&bearer).map_err(|_|(EnrollmentError::Store,c::STORE))?;
    Ok(binding)
}
// Read-only inspection of a previously sealed initial enrollment receipt.
// This is NOT a fresh enrollment proof, authenticated status, or work grant.
// Caller must verify the actual current key and independently pin the origin,
// owner and agent; fresh remote status is still required for execution.
#[cfg(any(windows,test))]
pub(crate) fn inspect_saved_enrollment(raw_data:&[u8],expected:&DeviceIdentity,public_key_b64:&str,
    platform:Platform,now_ms:u64)->Result<EnrollmentBinding,EnrollmentError>{
    validate_initial_record(raw_data,expected,public_key_b64,platform,now_ms,None).map(|(binding,_)|binding).map_err(|(e,_)|e)
}
// `signed_at_ms` is known only for a fresh reply: its record may not be older
// than the request that this device signed.
fn validate_initial_record(raw_data:&[u8],expected:&DeviceIdentity,public_key_b64:&str,
    platform:Platform,now_ms:u64,signed_at_ms:Option<u64>)->Result<(EnrollmentBinding,String),(EnrollmentError,u8)>{
    use accept_check as c;
    let deny=|k:u8|Err((EnrollmentError::Invalid,k));
    if raw_data.len()>16384||now_ms==0||now_ms>JSON_SAFE_MAX||
        expected.key_generation!=1||expected.public_key_fingerprint==[0;32]||
        public_key_b64.len()!=44||
        !id(&expected.owner,"own_")||!id(&expected.node,"nod_")||
        expected.agent.as_ref().is_some_and(|a|!id(a,"agt_"))||
        !expected.origin.starts_with("https://")||expected.origin.len()>256{return deny(c::PRECONDITION);}
    let d:Data=match serde_json::from_slice(raw_data){
        Ok(d)=>d,
        // Classify by serde's fixed message prefix; the message (which names
        // a field) is never stored or logged.
        Err(e)=>{let m=e.to_string();return deny(if m.starts_with("unknown field"){c::PARSE_UNKNOWN_FIELD}
            else if m.starts_with("missing field"){c::PARSE_MISSING_FIELD}else{c::PARSE});}
    };
    let n=&d.node;let r=&d.credential_record;
    let fp=fingerprint(expected.public_key_fingerprint);
    if d.bound_tenant!=expected.owner||n.owner_id!=expected.owner||r.owner_id!=expected.owner{return deny(c::TENANT);}
    if n.node_id!=expected.node||r.node_id!=expected.node{return deny(c::NODE_ID);}
    if n.agent_id!=expected.agent||r.agent_id!=expected.agent{return deny(c::AGENT);}
    if n.platform!=platform.wire(){return deny(c::PLATFORM);}
    if n.public_key_b64!=public_key_b64||r.public_key_b64!=public_key_b64{return deny(c::PUBLIC_KEY);}
    if n.public_fingerprint!=fp||r.public_fingerprint!=fp{return deny(c::FINGERPRINT);}
    if n.key_generation!=1||r.key_generation!=1{return deny(c::KEY_GENERATION);}
    if n.status!="active"||r.status!="ACTIVE"{return deny(c::STATUS);}
    if n.revoked_at.is_some()||r.revoked_at.is_some()||n.rotated_at.is_some(){return deny(c::REVOKED_OR_ROTATED);}
    if !id(&n.credential_id,"nodcred_")||r.credential_id!=n.credential_id{return deny(c::CREDENTIAL_ID);}
    if n.label.trim().is_empty()||n.label.encode_utf16().count()>80||
        n.label.chars().any(|c|c.is_control()||c=='<'||c=='>'){return deny(c::LABEL);}
    // Hub time vs device time: allow the Hub clock to run ahead by a bounded
    // amount, and never accept a record stamped before this request was signed.
    if r.issued_at==0||r.issued_at>now_ms.saturating_add(HUB_CLOCK_AHEAD_MS)||
        signed_at_ms.is_some_and(|t|r.issued_at.saturating_add(HUB_CLOCK_AHEAD_MS)<t){return deny(c::ISSUED_AT);}
    if n.created_at!=r.issued_at||n.updated_at!=r.issued_at{return deny(c::CREATED_UPDATED);}
    // A saved record is read as long as the computer is connected: only a fresh one has to be before its end.
    if signed_at_ms.is_some()&&r.expires_at<=now_ms||r.expires_at<=r.issued_at||r.expires_at>JSON_SAFE_MAX{return deny(c::EXPIRES_AT);}
    // Wire shape from Hub: prefix + 12 lowercase hex + '_' + 48 lowercase hex.
    // Shape and exact prefix check only; this is not cryptographic validation.
    let Some(tail)=r.key_prefix.strip_prefix("aaw_nod_") else{return deny(c::KEY_PREFIX)};
    if tail.len()!=12||!tail.bytes().all(lower_hex){return deny(c::KEY_PREFIX);}
    let Some(body)=d.credential.strip_prefix(&r.key_prefix).and_then(|s|s.strip_prefix('_')) else{return deny(c::CREDENTIAL_SHAPE)};
    if body.len()!=48||!body.bytes().all(lower_hex){return deny(c::CREDENTIAL_SHAPE);}
    let binding=EnrollmentBinding{identity:expected.clone(),platform,credential_id:n.credential_id.clone(),
        public_key_b64:public_key_b64.to_owned(),expires_at_ms:r.expires_at};
    Ok((binding,d.credential))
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
    fn stamp(v:&mut Value,t:u64){
        v["credential_record"]["issued_at"]=json!(t);v["node"]["created_at"]=json!(t);v["node"]["updated_at"]=json!(t);
        v["credential_record"]["expires_at"]=json!(t+10_000_000);
    }
    fn accept_at(x:&DeviceIdentity,v:&Value,signed:u64,now:u64,s:&mut Store)->Result<EnrollmentBinding,EnrollmentError>{
        let proof=super::super::node_pop::Proof{public_key_b64:"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            signature_b64:String::new(),issued_at_ms:signed,public_key_fingerprint:x.public_key_fingerprint};
        accept_fresh_enrollment(v.to_string().as_bytes(),x,&proof,Platform::Macos,now,s)
    }
    // -109 on 2026-12-12: the Hub stamped issued_at after the device's receipt time.
    #[test]
    fn hub_clock_ahead_is_accepted_only_within_the_allowance(){
        let (signed,now)=(1_765_000_000_000u64,1_765_000_000_700u64);
        for (t,ok) in [(now+1,true),(now+HUB_CLOCK_AHEAD_MS,true),(now+HUB_CLOCK_AHEAD_MS+1,false),
            (signed-HUB_CLOCK_AHEAD_MS,true),(signed-HUB_CLOCK_AHEAD_MS-1,false)]{
            let (x,mut v)=fixture();stamp(&mut v,t);let mut s=Store::default();
            assert_eq!(accept_at(&x,&v,signed,now,&mut s).is_ok(),ok,"issued_at {t}");
            if !ok{assert_eq!(last_accept_check(),accept_check::ISSUED_AT);assert_eq!(s.writes,0);}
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
    fn refusal_carries_a_closed_label_of_the_failing_check(){
        use accept_check as c;
        let (x,v)=fixture();let mut s=Store::default();
        assert!(accept(&x,&v,&mut s).is_ok());assert_eq!(last_accept_check(),0);
        for (case,want) in [(0,c::TENANT),(2,c::NODE_ID),(3,c::AGENT),(4,c::FINGERPRINT),(5,c::KEY_GENERATION),
            (6,c::REVOKED_OR_ROTATED),(7,c::EXPIRES_AT),(9,c::PLATFORM),(10,c::CREDENTIAL_SHAPE),
            (11,c::CREDENTIAL_ID),(12,c::PUBLIC_KEY),(13,c::PARSE),(14,c::PARSE_MISSING_FIELD),
            (15,c::PARSE_UNKNOWN_FIELD),(16,c::ISSUED_AT),(17,c::CREATED_UPDATED),(18,c::STATUS),(19,c::KEY_PREFIX)]{
            let (x,mut v)=fixture();let mut s=Store::default();
            match case{
                0=>v["bound_tenant"]=json!("wrong"),
                2=>v["credential_record"]["node_id"]=json!("wrong"),
                3=>v["node"]["agent_id"]=json!("wrong"),
                4=>v["node"]["public_fingerprint"]=json!("wrong"),
                5=>v["credential_record"]["key_generation"]=json!(2),
                6=>v["node"]["revoked_at"]=json!(101),
                7=>v["credential_record"]["expires_at"]=json!(101),
                9=>v["node"]["platform"]=json!("android"),
                10=>v["credential"]=json!("wrong"),
                11=>v["credential_record"]["credential_id"]=json!("wrong"),
                12=>v["node"]["public_key_b64"]=json!("wrong"),
                13=>v["credential_record"]["public_key_b64"]=json!(null),
                14=>{v["node"].as_object_mut().unwrap().remove("public_key_b64");},
                15=>v["unexpected"]=json!(true),
                // Hub clock ahead of the device clock (now=101) by more than the allowance.
                16=>{let t=101+HUB_CLOCK_AHEAD_MS+1;v["credential_record"]["issued_at"]=json!(t);v["node"]["created_at"]=json!(t);v["node"]["updated_at"]=json!(t);},
                17=>v["node"]["updated_at"]=json!(101),
                18=>v["node"]["status"]=json!("pending"),
                _=>v["credential_record"]["key_prefix"]=json!("aaw_xxx_555555555555"),
            }
            assert!(accept(&x,&v,&mut s).is_err(),"case {case}");
            assert_eq!(last_accept_check(),want,"case {case}");assert_eq!(s.writes,0);
        }
        let (x,v)=fixture();let mut s=Store{fail:true,..Store::default()};
        assert_eq!(accept(&x,&v,&mut s).unwrap_err(),EnrollmentError::Store);
        assert_eq!(last_accept_check(),c::STORE);
        let mut s=Store::default();assert!(accept(&x,&v,&mut s).is_ok());assert_eq!(last_accept_check(),0);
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
    /// Once on, always on (Founder 3544): the end that was written down at
    /// the pairing, 200 here, ends nothing. The Hub's fresh word does.
    #[test]
    fn a_node_goes_on_past_the_end_of_its_pairing(){
        let(x,v)=fixture();let mut s=Store::default();
        let b=accept(&x,&v,&mut s).unwrap();assert_eq!(b.expires_at_ms,200);
        let mut w=json!({"node":v["node"],"credential_record":v["credential_record"]});
        assert!(validate_status(w.to_string().as_bytes(),&b,300,301,60).is_err(),"a Hub that did not move it: over");
        w["credential_record"]["expires_at"]=json!(900);
        for at in [110,300,899]{
            assert_eq!(validate_status(w.to_string().as_bytes(),&b,at,at,60),Ok(StatusEvidence{checked_at_ms:at,expires_at_ms:900}));
        }
        assert!(validate_status(w.to_string().as_bytes(),&b,900,900,60).is_err());
        assert_eq!(inspect_saved_enrollment(v.to_string().as_bytes(),&x,b.public_key_b64.as_str(),b.platform,300).unwrap().expires_at_ms,200);
    }
    #[test]
    fn job_permission_is_read_only_when_this_build_was_asked(){
        let(x,v)=fixture();let mut s=Store::default();
        let b=accept(&x,&v,&mut s).unwrap();
        let status=json!({"node":v["node"],"credential_record":v["credential_record"]});
        let raw=|v:&Value|v.to_string().into_bytes();
        let build="a".repeat(64);
        let perm=json!({"build_manifest_sha256":build,"allowed":true,"reason":"NONE",
            "policy_seq":3,"qualification_max_age_ms":2592000000u64,"checked_at_ms":110});
        let (e,p)=validate_status_with_permission(&raw(&status),&b,110,111,60,Some(build.as_str())).unwrap();
        assert_eq!((e,p),(StatusEvidence{checked_at_ms:110,expires_at_ms:200},None),"asked, none sent");
        let mut w=status.clone();w["job_permission"]=perm.clone();
        let (e,p)=validate_status_with_permission(&raw(&w),&b,110,111,60,Some(build.as_str())).unwrap();
        assert_eq!((e,p.map(|p|p.allowed)),(StatusEvidence{checked_at_ms:110,expires_at_ms:200},Some(true)));
        assert!(validate_status_with_permission(&raw(&w),&b,110,111,60,None).is_err(),"not asked: refused");
        assert!(validate_status(&raw(&w),&b,110,111,60).is_err(),"plain status refuses it too");
        let other="c".repeat(64);
        assert!(validate_status_with_permission(&raw(&w),&b,110,111,60,Some(other.as_str())).is_err(),"another build");
        let mut old=w.clone();old["node"]["activation"]=json!({});
        assert!(validate_status_with_permission(&raw(&old),&b,110,111,60,Some(build.as_str())).is_err(),"the old record is gone");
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
                6=>w["credential_record"]["expires_at"]=json!(JSON_SAFE_MAX+1),
                7=>w["credential_record"]["expires_at"]=json!(111),
                8=>{w["node"].as_object_mut().unwrap().remove("agent_id");},
                9=>{w["credential_record"].as_object_mut().unwrap().remove("revoked_at");},
                10=>w["credential"]=json!("unexpected"),
                11=>w["node"]["public_key_b64"]=json!("wrong"),
                12=>w["credential_record"]["public_key_b64"]=json!(null),
                13=>{w["node"].as_object_mut().unwrap().remove("public_key_b64");},
                // Hub clock ahead of the device by more than the allowance.
                _=>w["node"]["updated_at"]=json!(111+HUB_CLOCK_AHEAD_MS+1),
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
    #[test]
    fn agent_bound_mismatch_and_revocation_fail_closed(){
        let agt_a=format!("agt_{}","7".repeat(16));
        let agt_b=format!("agt_{}","8".repeat(16));
        let make_bound=| |{
            let (mut x,mut v)=fixture();
            x.agent=Some(agt_a.clone());
            v["node"]["agent_id"]=json!(agt_a);
            v["credential_record"]["agent_id"]=json!(agt_a);
            (x,v)
        };
        // Enrollment: cross-agent, dropped agent binding, revoked status/timestamp must never write.
        for case in 0..6{
            let (x,mut v)=make_bound();let mut s=Store::default();
            match case{
                0=>v["node"]["agent_id"]=json!(agt_b),
                1=>v["node"]["agent_id"]=json!(null),
                2=>v["credential_record"]["agent_id"]=json!(agt_b),
                3=>v["credential_record"]["agent_id"]=json!(null),
                4=>v["node"]["revoked_at"]=json!(101),
                _=>v["credential_record"]["status"]=json!("REVOKED"),
            }
            assert!(matches!(accept(&x,&v,&mut s),Err(EnrollmentError::Invalid)),"enroll case {case}");
            let want=match case{0..=3=>accept_check::AGENT,4=>accept_check::REVOKED_OR_ROTATED,_=>accept_check::STATUS};
            assert_eq!(last_accept_check(),want,"enroll label case {case}");
            assert_eq!(s.writes,0);
        }
        // Status: agent-bound binding must reject cross-agent, dropped agent binding, and partial revoke signals.
        let (x,v)=make_bound();let mut s=Store::default();
        let b=accept(&x,&v,&mut s).unwrap();
        let ok_status=json!({"node":v["node"],"credential_record":v["credential_record"]});
        assert!(validate_status(ok_status.to_string().as_bytes(),&b,110,111,60).is_ok());
        for case in 0..6{
            let mut w=ok_status.clone();
            match case{
                0=>w["node"]["agent_id"]=json!(agt_b),
                1=>w["node"]["agent_id"]=json!(null),
                2=>w["credential_record"]["agent_id"]=json!(agt_b),
                3=>w["credential_record"]["agent_id"]=json!(null),
                4=>w["node"]["revoked_at"]=json!(111),
                _=>w["credential_record"]["status"]=json!("REVOKED"),
            }
            assert!(matches!(validate_status(w.to_string().as_bytes(),&b,110,111,60),Err(EnrollmentError::Invalid)),"status case {case}");
        }
    }
}

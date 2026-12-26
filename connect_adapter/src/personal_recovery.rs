//! Recovery of an already committed personal-device enrollment.
//! Uses the same NE9 record shape and status validator as Linux. No key
//! creation, enrollment mutation, repair, retry, or execution permission.
use crate::{device_authority::DeviceIdentity,node_enrollment::{self,EnrollmentBinding,Platform,StatusEvidence},
    node_pop::{self,DeviceCrypto},personal_enrollment::EnrollError};
use aegis_node_core::admission::JSON_SAFE_MAX;
use serde::Deserialize;

pub struct PersonalRecovery<'a>{
    pub origin:&'a str,pub owner_id:&'a str,pub agent_id:Option<&'a str>,pub node_id:&'a str,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record{
    version:u64,origin:String,owner_id:String,
    #[serde(deserialize_with="nullable")]agent_id:Option<String>,
    node_id:String,platform:String,key_generation:u64,public_key_fingerprint:[u8;32],
    public_key_b64:String,credential_id:String,expires_at_ms:u64,credential:String,
}
fn nullable<'de,D:serde::Deserializer<'de>,T:Deserialize<'de>>(d:D)->Result<Option<T>,D::Error>{
    Option::<T>::deserialize(d)
}
/// Only a trusted private vault supplies record. The selected identity
/// originates in owner setup, not the bearer or a mission. The dispatch
/// closure is the pinned read-only identity.node.status Connect operation.
/// The caller must invalidate old status on any failure.
pub fn recover_personal<C,F,T>(record:&[u8],platform:Platform,selection:&PersonalRecovery<'_>,
    crypto:&mut C,mut clock:T,dispatch:F)->Result<(EnrollmentBinding,StatusEvidence),EnrollError>
where C:DeviceCrypto,F:FnOnce(&str,&[u8])->Result<Vec<u8>,()>,T:FnMut()->u64{
    let deny=EnrollError::Invalid;
    let p=match platform{Platform::Android=>"android",Platform::Macos=>"macos",_=>return Err(deny)};
    if record.is_empty()||record.len()>16384{return Err(deny);}
    let r:Record=serde_json::from_slice(record).map_err(|_|EnrollError::Invalid)?;
    if r.version!=1||r.key_generation!=1||r.platform!=p||
        r.origin!=selection.origin||r.owner_id!=selection.owner_id||r.node_id!=selection.node_id||
        r.agent_id.as_deref()!=selection.agent_id||!node_pop::origin_ok(selection.origin)||
        !node_enrollment::id(selection.owner_id,"own_")||!node_enrollment::id(selection.node_id,"nod_")||
        selection.agent_id.is_some_and(|a|!node_enrollment::id(a,"agt_"))||
        !node_enrollment::id(&r.credential_id,"nodcred_"){return Err(deny);}
    let (prefix,tail)=r.credential.rsplit_once('_').ok_or(EnrollError::Invalid)?;
    if !prefix.strip_prefix("aaw_nod_").is_some_and(|s|s.len()==12&&s.bytes().all(node_enrollment::lower_hex))||
        tail.len()!=48||!tail.bytes().all(node_enrollment::lower_hex){return Err(EnrollError::Invalid);}
    let started=clock();
    if started==0||r.expires_at_ms==0||r.expires_at_ms>JSON_SAFE_MAX{return Err(EnrollError::Invalid);}
    let public=crypto.public_key().map_err(|_|EnrollError::Invalid)?;
    let digest=crypto.sha256(&public).map_err(|_|EnrollError::Invalid)?;
    if public==[0;32]||digest==[0;32]||digest!=r.public_key_fingerprint||
        node_pop::base64(&public)!=r.public_key_b64{return Err(EnrollError::Invalid);}
    let binding=EnrollmentBinding{identity:DeviceIdentity{origin:r.origin,owner:r.owner_id,
        agent:r.agent_id,node:r.node_id,key_generation:1,public_key_fingerprint:digest},
        platform,credential_id:r.credential_id,public_key_b64:r.public_key_b64,expires_at_ms:r.expires_at_ms};
    let evidence=verify_existing_status(&binding,&r.credential,public,started,crypto,&mut clock,dispatch)?;
    Ok((binding,evidence))
}

// One common fresh status check for existing sealed platform records.
// Trusted caller has already verified the exact local binding; dispatch
// MUST be the authenticated pinned identity.node.status transport, not a
// reply from a mission, peer or cache. No new enrollment or work grant.
pub(crate) fn verify_existing_status<C,F,T>(binding:&EnrollmentBinding,bearer:&str,public:[u8;32],
    started:u64,crypto:&mut C,clock:T,dispatch:F)->Result<StatusEvidence,EnrollError>
where C:DeviceCrypto,F:FnOnce(&str,&[u8])->Result<Vec<u8>,()>,T:FnMut()->u64{
    verify_existing_status_with_permission(binding,bearer,public,started,crypto,clock,dispatch,None).map(|(e,_)|e)
}
/// `asked_build` is named in the request only by a node that wants
/// `job_permission` back for its own build; None keeps the request bytes unchanged.
pub(crate) fn verify_existing_status_with_permission<C,F,T>(binding:&EnrollmentBinding,bearer:&str,public:[u8;32],
    started:u64,crypto:&mut C,mut clock:T,dispatch:F,asked_build:Option<&str>)
    ->Result<(StatusEvidence,Option<crate::node_qualification::JobPermission>),EnrollError>
where C:DeviceCrypto,F:FnOnce(&str,&[u8])->Result<Vec<u8>,()>,T:FnMut()->u64{
    let (prefix,tail)=bearer.rsplit_once('_').ok_or(EnrollError::Invalid)?;
    if !prefix.strip_prefix("aaw_nod_").is_some_and(|s|s.len()==12&&s.bytes().all(node_enrollment::lower_hex))||
        tail.len()!=48||!tail.bytes().all(node_enrollment::lower_hex)||started==0||
        !node_pop::origin_ok(&binding.identity.origin)||public==[0;32]||
        node_pop::base64(&public)!=binding.public_key_b64||
        crypto.public_key().map_err(|_|EnrollError::Invalid)?!=public||
        crypto.sha256(&public).map_err(|_|EnrollError::Invalid)?!=binding.identity.public_key_fingerprint{
        return Err(EnrollError::Invalid);
    }
    let body=match asked_build{
        None=>serde_json::json!({"credential":bearer}),
        Some(build)=>serde_json::json!({"credential":bearer,"build_manifest_sha256":build}),
    };
    let mut payload=serde_json::to_vec(&body).map_err(|_|EnrollError::Invalid)?;
    let sent=clock();
    if sent<started||sent-started>=20_000{
        payload.fill(0);return Err(EnrollError::Invalid);
    }
    let reply=dispatch(&binding.identity.origin,&payload);payload.fill(0);
    let raw=reply.map_err(|_|EnrollError::Uncertain)?;
    let received=clock();
    let (evidence,permission)=node_enrollment::validate_status_with_permission(&raw,binding,sent,received,20_000,asked_build)
        .map_err(|_|EnrollError::Uncertain)?;
    let v:serde_json::Value=serde_json::from_slice(&raw).map_err(|_|EnrollError::Uncertain)?;
    if v["credential_record"]["key_prefix"].as_str()!=Some(prefix){return Err(EnrollError::Uncertain);}
    if crypto.public_key().map_err(|_|EnrollError::Uncertain)?!=public{return Err(EnrollError::Uncertain);}
    Ok((evidence,permission))
}
#[cfg(test)]
mod tests{
    use super::*;
    use serde_json::{json,Value};
    struct Crypto{changed:bool}
    impl DeviceCrypto for Crypto{
        fn public_key(&mut self)->Result<[u8;32],()>{Ok(if self.changed{[2;32]}else{[1;32]})}
        fn sha256(&mut self,_:&[u8])->Result<[u8;32],()>{Ok([3;32])}
        fn sign_ed25519(&mut self,_:&[u8])->Result<[u8;64],()>{panic!("recovery must not sign enrollment")}
    }
    fn selection()->PersonalRecovery<'static>{PersonalRecovery{origin:"https://hub.example",
        owner_id:"own_1111111111111111",agent_id:None,node_id:"nod_2222222222222222"}}
    fn fixture()->(Value,Value){
        let s=selection();let pk=node_pop::base64(&[1;32]);let fp=format!("sha256:{}","03".repeat(32));
        let cid="nodcred_4444444444444444";let prefix=format!("aaw_nod_{}","5".repeat(12));
        let r=json!({"version":1,"origin":s.origin,"owner_id":s.owner_id,"agent_id":null,
            "node_id":s.node_id,"platform":"android","key_generation":1,"public_key_fingerprint":vec![3u8;32],
            "public_key_b64":pk,"credential_id":cid,"expires_at_ms":200,
            "credential":format!("{}_{}",prefix,"6".repeat(48))});
        let status=json!({"node":{"node_id":s.node_id,"owner_id":s.owner_id,"agent_id":null,
            "label":"Android","platform":"android","public_key_b64":pk,"public_fingerprint":fp,
            "key_generation":1,"status":"active","credential_id":cid,"created_at":100,"updated_at":100,
            "rotated_at":null,"revoked_at":null},
            "credential_record":{"credential_id":cid,"node_id":s.node_id,"owner_id":s.owner_id,
            "agent_id":null,"key_prefix":prefix,"public_key_b64":pk,"public_fingerprint":fp,
            "key_generation":1,"issued_at":100,"expires_at":200,"revoked_at":null,"status":"ACTIVE"}});
        (r,status)
    }
    #[test]fn exact_existing_binding_and_status_only(){
        let(r,s)=fixture();
        let(b,e)=recover_personal(&serde_json::to_vec(&r).unwrap(),Platform::Android,&selection(),
            &mut Crypto{changed:false},||110,|origin,body|{
                assert_eq!(origin,"https://hub.example");
                let p:Value=serde_json::from_slice(body).unwrap();
                assert_eq!(p["credential"],r["credential"]);assert_eq!(p.as_object().unwrap().len(),1);
                Ok(serde_json::to_vec(&s).unwrap())
            }).unwrap();
        assert_eq!(b.identity.node,selection().node_id);assert_eq!(e.checked_at_ms,110);
        // Past the end that the pairing wrote down (200): the Hub is asked, and its word counts.
        for (moved,goes_on) in [(200,false),(900,true)]{
            let mut s=s.clone();s["credential_record"]["expires_at"]=json!(moved);
            assert_eq!(recover_personal(&serde_json::to_vec(&r).unwrap(),Platform::Android,&selection(),
                &mut Crypto{changed:false},||300,|_,_|Ok(serde_json::to_vec(&s).unwrap())).is_ok(),goes_on);
        }
    }
    #[test]fn wrong_key_or_local_record_never_uses_bearer(){
        let(r,_)=fixture();
        assert!(recover_personal(&serde_json::to_vec(&r).unwrap(),Platform::Android,&selection(),
            &mut Crypto{changed:true},||110,|_,_|panic!("no dispatch")).is_err());
        for(k,v)in[("origin",json!("https://other.example")),("platform",json!("macos")),
            ("key_generation",json!(2)),("expires_at_ms",json!(0)),("credential",json!("bad"))]{
            let mut bad=r.clone();bad[k]=v;
            assert!(recover_personal(&serde_json::to_vec(&bad).unwrap(),Platform::Android,&selection(),
                &mut Crypto{changed:false},||110,|_,_|panic!("no dispatch")).is_err());
        }
    }
    #[test]fn revoked_or_wrong_prefix_never_recovers(){
        let(r,s)=fixture();
        for case in 0..2{
            let mut bad=s.clone();
            if case==0{bad["node"]["status"]=json!("revoked");}
            else{bad["credential_record"]["key_prefix"]=json!(format!("aaw_nod_{}","7".repeat(12)));}
            assert!(recover_personal(&serde_json::to_vec(&r).unwrap(),Platform::Android,&selection(),
                &mut Crypto{changed:false},||110,|_,_|Ok(serde_json::to_vec(&bad).unwrap())).is_err());
        }
    }
}

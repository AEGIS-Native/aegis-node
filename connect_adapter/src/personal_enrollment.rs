//! Personal-device enrollment transaction; reuse NE9 proof and receipt
//! verification and the Linux combined-record shape. Only a trusted host
//! supplies a pinned transport and a durable platform vault. No activation.
use crate::{device_authority::DeviceIdentity,node_enrollment::{
    self,EnrollmentBinding,EnrollmentStore,Platform},node_pop::{self,DeviceCrypto}};
use aegis_node_core::admission::JSON_SAFE_MAX;
use serde_json::json;

pub struct PersonalEnrollment<'a>{
    pub origin:&'a str,pub owner_id:&'a str,pub agent_id:Option<&'a str>,
    pub node_id:&'a str,pub label:&'a str,pub connect_code:&'a str,
}
#[derive(Debug,PartialEq,Eq)]
pub enum EnrollError{Invalid,Occupied,Uncertain}
/// reserve must persist a permanent, single-use intent BEFORE returning Ok.
/// publish must atomically seal the entire record with that exact intent.
/// Errors never authorize a retry. Neither method may contact the Hub.
pub trait PersonalEnrollmentVault{
    fn reserve(&mut self,tag:&[u8;32])->Result<(),EnrollError>;
    fn publish(&mut self,tag:&[u8;32],record:&[u8])->Result<(),EnrollError>;
}
struct Staged{platform:&'static str,record:Option<Vec<u8>>}
impl EnrollmentStore for Staged{
    fn store_new(&mut self,b:&EnrollmentBinding,bearer:&str)->Result<(),()>{
        if self.record.is_some(){return Err(());}
        let x=&b.identity;
        let data=json!({"version":1,"origin":x.origin,"owner_id":x.owner,
            "agent_id":x.agent,"node_id":x.node,"platform":self.platform,
            "key_generation":x.key_generation,"public_key_fingerprint":x.public_key_fingerprint,
            "public_key_b64":b.public_key_b64,"credential_id":b.credential_id,
            "expires_at_ms":b.expires_at_ms,"credential":bearer});
        let record=serde_json::to_vec(&data).map_err(|_|())?;
        if record.is_empty()||record.len()>16384{return Err(());}
        self.record=Some(record);Ok(())
    }
}
/// Trusted dispatch MUST use the existing identity.node.enroll contract,
/// a verified HTTPS origin, bounded timeout, no retries, and return ONLY
/// the authenticated success envelope's data. No secrets in diagnostics.
/// The caller serializes local key rotation and supplies trusted UTC time.
/// Does not return a bearer or permission to execute.
pub fn enroll_personal<V,C,F,T>(vault:&mut V,platform:Platform,request:&PersonalEnrollment<'_>,
    crypto:&mut C,mut clock:T,dispatch:F)->Result<EnrollmentBinding,EnrollError>
where V:PersonalEnrollmentVault,C:DeviceCrypto,
      F:FnOnce(&str,&[u8])->Result<Vec<u8>,()>,T:FnMut()->u64{
    let p=match platform{Platform::Android=>"android",Platform::Macos=>"macos",_=>return Err(EnrollError::Invalid)};
    if !node_enrollment::id(request.owner_id,"own_")||
        request.agent_id.is_some_and(|a|!node_enrollment::id(a,"agt_"))||
        request.label.trim().is_empty()||request.label.encode_utf16().count()>80||
        request.label.chars().any(|c|c.is_control()||c=='<'||c=='>'){
        return Err(EnrollError::Invalid);
    }
    let issued=clock();
    let proof=node_pop::enrollment(crypto,request.origin,request.connect_code,request.node_id,issued)
        .map_err(|_|EnrollError::Invalid)?;
    let expected=DeviceIdentity{origin:request.origin.into(),owner:request.owner_id.into(),
        agent:request.agent_id.map(str::to_owned),node:request.node_id.into(),
        key_generation:1,public_key_fingerprint:proof.public_key_fingerprint};
    // Same public intent binding fields as Linux. No code, signature, bearer.
    let public=json!({"version":1,"origin":expected.origin,"owner_id":expected.owner,
        "agent_id":expected.agent,"node_id":expected.node,"platform":p,
        "public_key_b64":proof.public_key_b64,"public_key_fingerprint":expected.public_key_fingerprint});
    let tag=crypto.sha256(&serde_json::to_vec(&public).map_err(|_|EnrollError::Invalid)?)
        .map_err(|_|EnrollError::Invalid)?;
    if tag==[0;32]{return Err(EnrollError::Invalid);}
    let payload=json!({"connect_code":request.connect_code,"node_id":expected.node,
        "agent_id":expected.agent,"label":request.label,"platform":p,
        "public_key_b64":proof.public_key_b64,"signature_b64":proof.signature_b64,
        "issued_at_ms":proof.issued_at_ms});
    let bytes=serde_json::to_vec(&payload).map_err(|_|EnrollError::Invalid)?;
    let started=clock();
    if started<issued||started>JSON_SAFE_MAX||started-issued>300_000{return Err(EnrollError::Invalid);}
    vault.reserve(&tag)?;
    let raw=dispatch(&expected.origin,&bytes).map_err(|_|EnrollError::Uncertain)?;
    let received=clock();
    if received<started||received>JSON_SAFE_MAX||received-started>=20_000{return Err(EnrollError::Uncertain);}
    let mut staged=Staged{platform:p,record:None};
    let binding=node_enrollment::accept_fresh_enrollment(&raw,&expected,&proof,platform,received,&mut staged)
        .map_err(|_|EnrollError::Uncertain)?;
    let record=staged.record.take().ok_or(EnrollError::Uncertain)?;
    vault.publish(&tag,&record).map_err(|_|EnrollError::Uncertain)?;
    Ok(binding)
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::cell::Cell;
    struct Crypto;
    impl DeviceCrypto for Crypto{
        fn public_key(&mut self)->Result<[u8;32],()>{Ok([1;32])}
        fn sha256(&mut self,b:&[u8])->Result<[u8;32],()>{Ok(if b==[1;32]{[3;32]}else{[4;32]})}
        fn sign_ed25519(&mut self,_:&[u8])->Result<[u8;64],()>{Ok([2;64])}
    }
    #[derive(Default)]
    struct Vault{reserved:bool,record:Option<Vec<u8>>,fail_publish:bool}
    impl PersonalEnrollmentVault for Vault{
        fn reserve(&mut self,t:&[u8;32])->Result<(),EnrollError>{
            assert_eq!(*t,[4;32]);
            if self.reserved{return Err(EnrollError::Occupied);}
            self.reserved=true;Ok(())
        }
        fn publish(&mut self,t:&[u8;32],r:&[u8])->Result<(),EnrollError>{
            assert_eq!(*t,[4;32]);assert!(self.reserved);
            if self.fail_publish{return Err(EnrollError::Uncertain);}
            assert!(self.record.is_none());self.record=Some(r.to_vec());Ok(())
        }
    }
    fn request<'a>(code:&'a str)->PersonalEnrollment<'a>{
        PersonalEnrollment{origin:"https://hub.example",owner_id:"own_1111111111111111",
            agent_id:None,node_id:"nod_2222222222222222",label:"Android",connect_code:code}
    }
    fn response()->Vec<u8>{
        let fp=format!("sha256:{}","03".repeat(32));
        let pk="AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let prefix=format!("aaw_nod_{}","5".repeat(12));
        let cid="nodcred_4444444444444444";
        serde_json::to_vec(&json!({"bound_tenant":"own_1111111111111111",
            "credential":format!("{}_{}",prefix,"6".repeat(48)),
            "node":{"node_id":"nod_2222222222222222","owner_id":"own_1111111111111111",
                "agent_id":null,"label":"Android","platform":"android","public_key_b64":pk,
                "public_fingerprint":fp,"key_generation":1,"status":"active","credential_id":cid,
                "created_at":100,"updated_at":100,"rotated_at":null,"revoked_at":null},
            "credential_record":{"credential_id":cid,"node_id":"nod_2222222222222222",
                "owner_id":"own_1111111111111111","agent_id":null,"key_prefix":prefix,
                "public_key_b64":pk,"public_fingerprint":fp,"key_generation":1,
                "issued_at":100,"expires_at":200,"revoked_at":null,"status":"ACTIVE"}})).unwrap()
    }
    #[test]fn writes_combined_record_once_and_no_repeat_after_success(){
        let code=format!("aaw_cc_{}_{}","1".repeat(8),"2".repeat(32));
        let mut v=Vault::default();let calls=Cell::new(0);
        let r=request(&code);
        let b=enroll_personal(&mut v,Platform::Android,&r,&mut Crypto,||101,|origin,body|{
            calls.set(calls.get()+1);assert_eq!(origin,r.origin);
            let x:serde_json::Value=serde_json::from_slice(body).unwrap();
            assert_eq!(x["platform"],"android");assert_eq!(x["node_id"],r.node_id);
            Ok(response())
        }).unwrap();
        assert_eq!(b.identity.node,r.node_id);
        let stored:serde_json::Value=serde_json::from_slice(v.record.as_ref().unwrap()).unwrap();
        assert_eq!(stored["platform"],"android");assert!(stored.get("credential").is_some());
        assert!(stored.get("connect_code").is_none());assert!(stored.get("signature_b64").is_none());
        assert!(matches!(enroll_personal(&mut v,Platform::Android,&r,&mut Crypto,||101,
            |_,_|{calls.set(calls.get()+1);Ok(response())}),Err(EnrollError::Occupied)));
        assert_eq!(calls.get(),1);
    }
    #[test]fn uncertainty_never_replays_or_returns_binding(){
        let code=format!("aaw_cc_{}_{}","1".repeat(8),"2".repeat(32));
        let r=request(&code);
        for case in 0..3{
            let mut v=Vault{fail_publish:case==2,..Vault::default()};
            let result=enroll_personal(&mut v,Platform::Android,&r,&mut Crypto,||101,|_,_|{
                match case{0=>Err(()),1=>Ok(b"{}".to_vec()),_=>Ok(response())}
            });
            assert!(matches!(result,Err(EnrollError::Uncertain)));
            assert!(v.reserved&&v.record.is_none());
            assert!(matches!(enroll_personal(&mut v,Platform::Android,&r,&mut Crypto,||101,
                |_,_|panic!("must not dispatch twice")),Err(EnrollError::Occupied)));
        }
    }
}

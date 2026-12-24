//! Windows OAuth device exchange transaction. Reuse the existing NE9 proof,
//! receipt validator and single-use vault contract; no HTTP implementation,
//! browser launcher, new credential issuer or execution permission.
//! Caller MUST be trusted owner setup, with a verified callback and pinned
//! HTTPS transport. Keep this internal until the complete native host lands.
use crate::{device_authority::DeviceIdentity,node_enrollment::{self,EnrollmentBinding,EnrollmentStore,Platform},
    node_pop::{self,DeviceCrypto},personal_enrollment::{EnrollError,PersonalEnrollmentVault}};
use aegis_node_core::admission::JSON_SAFE_MAX;
use serde::Deserialize;
use serde_json::{json,Value};

pub(crate) const CLIENT:&str="aegisnode_windows";
pub(crate) struct Pending<'a>{
    pub origin:&'a str,pub port:u16,pub state:&'a str,pub verifier:&'a str,
    pub public_key_b64:&'a str,pub created_at_ms:u64,
    // Re-pair: the trusted installation's owner/agent (both Some) must equal
    // the authenticated exchange reply. First pairing (both None, 3209 shared
    // pairing design 3.2): the owner picks the agent on the Hub consent page;
    // the selection is taken ONLY from the authenticated HTTPS token reply
    // (PKCE verifier + one-use code + device signature), never from the
    // loopback callback, which carries only code/state/issuer.
    pub owner:Option<&'a str>,pub agent:Option<&'a str>,
}
pub(crate) struct Returned<'a>{pub state:&'a str,pub issuer:&'a str,pub code:&'a str}
fn same(a:&str,b:&str)->bool{
    a.len()==b.len()&&a.bytes().zip(b.bytes()).fold(0u8,|x,(a,b)|x|(a^b))==0
}
fn unreserved(s:&str,min:usize,max:usize)->bool{
    (min..=max).contains(&s.len())&&s.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.'|b'~'))
}
fn hex(a:&[u8])->String{a.iter().map(|b|format!("{b:02x}")).collect()}
fn scopes(s:&[String])->bool{
    s.len()==3&&["read","claim","write"].iter().all(|x|s.iter().any(|v|v==x))
}
fn token(s:&str,kind:&str,prefix:&str)->bool{
    prefix.strip_prefix(kind).is_some_and(|p|p.len()==12&&p.bytes().all(node_enrollment::lower_hex))&&
        s.strip_prefix(prefix).and_then(|s|s.strip_prefix('_')).is_some_and(|s|s.len()==48&&s.bytes().all(node_enrollment::lower_hex))
}
fn required_nullable<'de,D:serde::Deserializer<'de>,T:Deserialize<'de>>(d:D)->Result<Option<T>,D::Error>{
    Option::<T>::deserialize(d)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply{
    token_type:String,node:Value,node_credential:String,node_credential_record:Value,
    agent:Agent,agent_credential:String,agent_credential_record:AgentRecord,agent_scopes:Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Agent{agent_id:String,handle:String}
#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
struct AgentRecord{
    #[serde(alias="credential_id")]credential_id:String,
    #[serde(alias="key_prefix")]key_prefix:String,
    #[serde(alias="agent_id")]agent_id:String,
    #[serde(alias="owner_id")]owner_id:String,
    scopes:Vec<String>,#[serde(alias="issued_at")]issued_at:u64,
    #[serde(alias="expires_at")]expires_at:u64,status:String,
    #[serde(alias="revoked_at",deserialize_with="required_nullable")]revoked_at:Option<u64>,
    #[serde(alias="rotated_from_credential_id",deserialize_with="required_nullable")]rotated_from_credential_id:Option<String>,
    #[serde(alias="credential_mode")]credential_mode:String,
}
struct Checked(bool);
impl EnrollmentStore for Checked{
    fn store_new(&mut self,_:&EnrollmentBinding,_:&str)->Result<(),()>{
        if self.0{return Err(());}self.0=true;Ok(())
    }
}
// No tokens or grant in return. A local saved record is not live status.
pub(crate) struct PairingReceipt{
    pub binding:EnrollmentBinding,pub agent_credential_id:String,pub agent_expires_at_ms:u64,
    pub owner:String,pub agent:String,pub agent_handle:String,
}
struct Wipe(Vec<u8>);
impl Drop for Wipe{fn drop(&mut self){for b in &mut self.0{unsafe{std::ptr::write_volatile(b,0);}}}}
// Both fresh exchange and sealed receipt inspection share these checks.
// Only a fresh exchange carries a fresh proof and a one-use intent.
fn validate(raw:&[u8],origin:&str,owner:&str,agent:&str,public:&str,fingerprint:[u8;32],
    proof:Option<&node_pop::Proof>,now:u64)->Result<PairingReceipt,EnrollError>{
    let deny=EnrollError::Uncertain;
    if raw.is_empty()||raw.len()>12_000{return Err(deny);}
    let r:Reply=serde_json::from_slice(raw).map_err(|_|EnrollError::Uncertain)?;
    let a=&r.agent_credential_record;
    if r.token_type!="Bearer"||r.agent.agent_id!=agent||r.agent.handle.is_empty()||
        r.agent.handle.len()>256||r.agent.handle.chars().any(char::is_control)||
        !scopes(&r.agent_scopes)||!scopes(&a.scopes)||a.agent_id!=agent||a.owner_id!=owner||
        !node_enrollment::id(&a.credential_id,"cred_")||a.status!="ACTIVE"||a.credential_mode!="STANDARD"||
        a.revoked_at.is_some()||a.rotated_from_credential_id.is_some()||
        a.issued_at==0||a.issued_at>now.saturating_add(node_enrollment::HUB_CLOCK_AHEAD_MS)||proof.is_some()&&a.expires_at<=now||a.expires_at<=a.issued_at||a.expires_at>JSON_SAFE_MAX||
        !token(&r.agent_credential,"aaw_agt_",&a.key_prefix)||r.agent_credential==r.node_credential{
        return Err(deny);
    }
    let node=r.node.get("node_id").and_then(Value::as_str).ok_or(EnrollError::Uncertain)?;
    let expected=DeviceIdentity{origin:origin.into(),owner:owner.into(),agent:Some(agent.into()),
        node:node.into(),key_generation:1,public_key_fingerprint:fingerprint};
    // Adapt the exact OAuth envelope to the existing NE9 receipt validator;
    // it checks tenant, node, key, platform, status, time and bearer prefix.
    let adapted=Wipe(serde_json::to_vec(&json!({"node":r.node,"credential":r.node_credential,
        "credential_record":r.node_credential_record,"bound_tenant":owner})).map_err(|_|EnrollError::Uncertain)?);
    let binding=if let Some(proof)=proof{
        let mut checked=Checked(false);
        let binding=node_enrollment::accept_fresh_enrollment(&adapted.0,&expected,proof,Platform::Windows,now,&mut checked)
            .map_err(|_|EnrollError::Uncertain)?;
        if !checked.0{return Err(deny);}
        binding
    }else{
        node_enrollment::inspect_saved_enrollment(&adapted.0,&expected,public,Platform::Windows,now)
            .map_err(|_|EnrollError::Uncertain)?
    };
    Ok(PairingReceipt{binding,agent_credential_id:a.credential_id.clone(),agent_expires_at_ms:a.expires_at,
        owner:owner.into(),agent:agent.into(),agent_handle:r.agent.handle.clone()})
}
// First pairing only: the consented owner/agent named by the authenticated
// token reply itself. Both agent fields must agree and be id-shaped; every
// other check stays in validate, which then binds the node to this pair.
fn consented(raw:&[u8])->Result<(String,String),EnrollError>{
    if raw.is_empty()||raw.len()>12_000{return Err(EnrollError::Uncertain);}
    let r:Reply=serde_json::from_slice(raw).map_err(|_|EnrollError::Uncertain)?;
    let a=&r.agent_credential_record;
    if !node_enrollment::id(&a.owner_id,"own_")||!node_enrollment::id(&a.agent_id,"agt_")||
        r.agent.agent_id!=a.agent_id{return Err(EnrollError::Uncertain);}
    Ok((a.owner_id.clone(),a.agent_id.clone()))
}
/// Dispatch once to the exact pinned origin + /oauth/token. Host must use
/// application/x-www-form-urlencoded, reject redirects/non-200, enforce a
/// bounded deadline and not log or retry. Callback URL parsing/loopback
/// binding and native Ed25519 key store are still host responsibilities.
pub(crate) fn exchange<V,C,F,T>(vault:&mut V,p:&Pending<'_>,returned:&Returned<'_>,crypto:&mut C,
    mut clock:T,dispatch:F)->Result<PairingReceipt,EnrollError>
where V:PersonalEnrollmentVault,C:DeviceCrypto,T:FnMut()->u64,
    F:FnOnce(&str,&[(&str,&str)])->Result<Vec<u8>,()>{
    let invalid=EnrollError::Invalid;
    let issued=clock();
    if !node_pop::origin_ok(p.origin)||p.port<1024||!unreserved(p.state,24,128)||
        !unreserved(p.verifier,43,128)||!same(p.state,returned.state)||returned.issuer!=p.origin||
        !match (p.owner,p.agent){
            (Some(o),Some(a))=>node_enrollment::id(o,"own_")&&node_enrollment::id(a,"agt_"),
            (None,None)=>true,_=>false}||
        p.created_at_ms==0||issued<p.created_at_ms||issued-p.created_at_ms>600_000||issued>JSON_SAFE_MAX||
        !returned.code.strip_prefix("devc_").is_some_and(|s|s.len()==64&&s.bytes().all(node_enrollment::lower_hex)){
        return Err(invalid);
    }
    let hash=crypto.sha256(returned.code.as_bytes()).map_err(|_|EnrollError::Invalid)?;
    let proof=node_pop::device_exchange(crypto,p.origin,&hex(&hash),p.public_key_b64,issued)
        .map_err(|_|EnrollError::Invalid)?;
    // Permanent intent for this exact origin/key; no secret code or verifier
    // persisted. A failed/uncertain exchange cannot be silently repeated.
    let tag=pair_tag(crypto,p.origin,p.public_key_b64)?;
    if tag==[0;32]||hash==[0;32]{return Err(invalid);}
    vault.reserve(&tag)?;
    let started=clock();
    if started<issued||started-issued>=20_000||started>JSON_SAFE_MAX{return Err(EnrollError::Uncertain);}
    let redirect=format!("http://127.0.0.1:{}/device/return",p.port);
    let when=proof.issued_at_ms.to_string();
    let raw=Wipe(dispatch(p.origin,&[("grant_type","authorization_code"),("client_id",CLIENT),
        ("code",returned.code),("redirect_uri",&redirect),("code_verifier",p.verifier),
        ("device_issued_at",&when),("device_signature",&proof.signature_b64)])
        .map_err(|_|EnrollError::Uncertain)?);
    let now=clock();
    if now<started||now-started>=20_000||now>JSON_SAFE_MAX||
        node_pop::base64(&crypto.public_key().map_err(|_|EnrollError::Uncertain)?)!=p.public_key_b64{
        return Err(EnrollError::Uncertain);
    }
    let (owner,agent)=match (p.owner,p.agent){
        (Some(o),Some(a))=>(o.to_owned(),a.to_owned()),
        _=>consented(&raw.0)?,
    };
    let result=validate(&raw.0,p.origin,&owner,&agent,p.public_key_b64,
        proof.public_key_fingerprint,Some(&proof),now)?;
    // Store the original validated dual-credential receipt, not a new token
    // schema for execution. Key and origin are bound by the protected tag.
    let record=Wipe(serde_json::to_vec(&json!({"version":1,"origin":p.origin,
        "public_key_b64":p.public_key_b64,"oauth":serde_json::from_slice::<Value>(&raw.0)
            .map_err(|_|EnrollError::Uncertain)?})).map_err(|_|EnrollError::Uncertain)?);
    vault.publish(&tag,&record.0)?;
    Ok(result)
}

fn pair_tag<C:DeviceCrypto>(crypto:&mut C,origin:&str,public:&str)->Result<[u8;32],EnrollError>{
    let tag=crypto.sha256(format!("aegis-node/windows/pair/v1|{origin}|{public}").as_bytes())
        .map_err(|_|EnrollError::Invalid)?;
    if tag==[0;32]{return Err(EnrollError::Invalid);}Ok(tag)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedRecord{version:u32,origin:String,public_key_b64:String,oauth:Value}

// Return metadata only; no synthetic fresh proof, token export, new pairing,
// status evidence or execution permission. The caller supplies trusted local
// selection and the actual pinned signer, not identity taken from the receipt.
fn inspect_saved<C:DeviceCrypto>(record:&[u8],origin:&str,owner:&str,agent:&str,
    crypto:&mut C,now:u64)->Result<PairingReceipt,EnrollError>{
    let deny=EnrollError::Uncertain;
    if record.is_empty()||record.len()>16_384||!node_pop::origin_ok(origin)||
        !node_enrollment::id(owner,"own_")||!node_enrollment::id(agent,"agt_"){
        return Err(deny);
    }
    let key=crypto.public_key().map_err(|_|EnrollError::Uncertain)?;
    if key==[0;32]{return Err(deny);}
    let public=node_pop::base64(&key);
    let fp=crypto.sha256(&key).map_err(|_|EnrollError::Uncertain)?;
    let saved:SavedRecord=serde_json::from_slice(record).map_err(|_|EnrollError::Uncertain)?;
    if saved.version!=1||saved.origin!=origin||saved.public_key_b64!=public||fp==[0;32]{
        return Err(deny);
    }
    let raw=Wipe(serde_json::to_vec(&saved.oauth).map_err(|_|EnrollError::Uncertain)?);
    let receipt=validate(&raw.0,origin,owner,agent,&public,fp,None,now)?;
    if crypto.public_key().map_err(|_|EnrollError::Uncertain)?!=key{return Err(deny);}
    Ok(receipt)
}

// Fresh node status from the original sealed dual receipt. This does not
// establish agent credential status, local consent or permission to execute.
// No token returned; only the exact authenticated status operation receives
// the original node bearer through the existing common status verifier.
#[cfg(test)]
fn recover_saved_status<C,F,T>(record:&[u8],origin:&str,owner:&str,agent:&str,
    crypto:&mut C,clock:T,dispatch:F)->Result<(PairingReceipt,node_enrollment::StatusEvidence),EnrollError>
where C:DeviceCrypto,F:FnOnce(&str,&[u8])->Result<Vec<u8>,()>,T:FnMut()->u64{
    recover_saved_status_with_permission(record,origin,owner,agent,crypto,clock,dispatch,None).map(|(r,e,_)|(r,e))
}
fn recover_saved_status_with_permission<C,F,T>(record:&[u8],origin:&str,owner:&str,agent:&str,
    crypto:&mut C,mut clock:T,dispatch:F,asked_build:Option<&str>)
    ->Result<(PairingReceipt,node_enrollment::StatusEvidence,Option<crate::node_qualification::JobPermission>),EnrollError>
where C:DeviceCrypto,F:FnOnce(&str,&[u8])->Result<Vec<u8>,()>,T:FnMut()->u64{
    let started=clock();
    let receipt=inspect_saved(record,origin,owner,agent,crypto,started)?;
    let public=crypto.public_key().map_err(|_|EnrollError::Uncertain)?;
    let saved:SavedRecord=serde_json::from_slice(record).map_err(|_|EnrollError::Uncertain)?;
    let bearer=saved.oauth.get("node_credential").and_then(Value::as_str).ok_or(EnrollError::Uncertain)?;
    let (evidence,permission)=crate::personal_recovery::verify_existing_status_with_permission(&receipt.binding,bearer,public,
        started,crypto,&mut clock,dispatch,asked_build)?;
    let now=clock();
    if now<evidence.checked_at_ms||now>=evidence.expires_at_ms||
        now-evidence.checked_at_ms>=20_000{return Err(EnrollError::Uncertain);}
    Ok((receipt,evidence,permission))
}

// Bind the independent STANDARD agent session to the same sealed receipt.
// This is the existing Connect identity-check read, not a grant or a claim.
fn attest_saved_agent<F>(record:&[u8],origin:&str,agent:&str,dispatch:F)->Result<(),EnrollError>
where F:FnOnce(&str,&str)->Result<Vec<u8>,()>{
    let saved:SavedRecord=serde_json::from_slice(record).map_err(|_|EnrollError::Uncertain)?;
    let reply:Reply=serde_json::from_value(saved.oauth).map_err(|_|EnrollError::Uncertain)?;
    if reply.agent.agent_id!=agent||reply.agent_credential_record.agent_id!=agent||
        !token(&reply.agent_credential,"aaw_agt_",&reply.agent_credential_record.key_prefix){
        return Err(EnrollError::Uncertain);
    }
    let raw=Wipe(dispatch(origin,&reply.agent_credential).map_err(|_|EnrollError::Uncertain)?);
    let v:Value=serde_json::from_slice(&raw.0).map_err(|_|EnrollError::Uncertain)?;
    if v["agent_id"].as_str()!=Some(agent)||
        v["handle"].as_str()!=Some(reply.agent.handle.as_str()){
        return Err(EnrollError::Uncertain);
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn recover_native_status<C,F,T>(dir:&std::path::Path,origin:&str,owner:&str,agent:&str,
    crypto:&mut C,clock:T,dispatch:F)->Result<(PairingReceipt,node_enrollment::StatusEvidence),EnrollError>
where C:DeviceCrypto,F:FnOnce(&str,&[u8])->Result<Vec<u8>,()>,T:FnMut()->u64{
    recover_native_selection(dir,origin,owner,agent,crypto,clock,dispatch,None).map(|(r,e,_)|(r,e))
}
#[cfg(windows)]
pub(crate) fn recover_native_selection<C,F,T>(dir:&std::path::Path,origin:&str,owner:&str,agent:&str,
    crypto:&mut C,clock:T,dispatch:F,issue:Option<&str>)
    ->Result<(PairingReceipt,node_enrollment::StatusEvidence,Option<crate::exact_cpu_contract::ExactCpuSelection>),EnrollError>
where C:DeviceCrypto,F:FnOnce(&str,&[u8])->Result<Vec<u8>,()>,T:FnMut()->u64{
    if issue.is_some_and(|id|!crate::exact_cpu_contract::safe_id(id)){return Err(EnrollError::Invalid);}
    recover_native_read(dir,origin,owner,agent,crypto,clock,dispatch,|_,_status,bearer,_handle|{
        if let Some(issue)=issue{
            let raw=Wipe(crate::windows_https::dispatch_exact_issue(origin,bearer,issue).map_err(|_|EnrollError::Uncertain)?);
            Ok(Some(crate::exact_cpu_contract::parse_exact_cpu_data(&raw.0,issue).map_err(|_|EnrollError::Invalid)?))
        }else{Ok(None)}
    })
}
#[cfg(windows)]
pub(crate) fn recover_native_read<C,F,T,R,Q>(dir:&std::path::Path,origin:&str,owner:&str,agent:&str,
    crypto:&mut C,clock:T,dispatch:F,read:Q)
    ->Result<(PairingReceipt,node_enrollment::StatusEvidence,R),EnrollError>
where C:DeviceCrypto,F:FnOnce(&str,&[u8])->Result<Vec<u8>,()>,T:FnMut()->u64,
    Q:FnOnce(&PairingReceipt,&node_enrollment::StatusEvidence,&str,&str)->Result<R,EnrollError>{
    recover_native_read_with_node(dir,origin,owner,agent,crypto,clock,dispatch,false,
        |r,e,_none,_node,bearer,handle,_crypto|read(r,e,bearer,handle))
}
#[cfg(windows)]
pub(crate) fn recover_native_read_with_permission<C,F,T,R,Q>(dir:&std::path::Path,origin:&str,owner:&str,agent:&str,
    crypto:&mut C,clock:T,dispatch:F,read:Q)
    ->Result<(PairingReceipt,node_enrollment::StatusEvidence,R),EnrollError>
where C:DeviceCrypto,F:FnOnce(&str,&[u8])->Result<Vec<u8>,()>,T:FnMut()->u64,
    Q:FnOnce(&PairingReceipt,&node_enrollment::StatusEvidence,Option<&crate::node_qualification::JobPermission>,&str,&str)->Result<R,EnrollError>{
    recover_native_read_with_node(dir,origin,owner,agent,crypto,clock,dispatch,true,
        |r,e,a,_node,bearer,handle,_crypto|read(r,e,a,bearer,handle))
}
/// Trusted internal callback only. The node bearer stays borrowed inside
/// the original protected vault and may only be used by the pinned route.
#[cfg(windows)]
pub(crate) fn recover_native_read_with_node<C,F,T,R,Q>(dir:&std::path::Path,origin:&str,owner:&str,agent:&str,
    crypto:&mut C,mut clock:T,dispatch:F,ask_permission:bool,read:Q)
    ->Result<(PairingReceipt,node_enrollment::StatusEvidence,R),EnrollError>
where C:DeviceCrypto,F:FnOnce(&str,&[u8])->Result<Vec<u8>,()>,T:FnMut()->u64,
    Q:FnOnce(&PairingReceipt,&node_enrollment::StatusEvidence,Option<&crate::node_qualification::JobPermission>,&str,&str,&str,&mut C)->Result<R,EnrollError>{
    if !node_pop::origin_ok(origin)||!node_enrollment::id(owner,"own_")||
        !node_enrollment::id(agent,"agt_"){return Err(EnrollError::Invalid);}
    // A status that asks for permission names this package's own build, so the
    // reply can carry it for exactly the build that would run. Connecting and
    // the owner's own consent do not need it and do not ask.
    let build=if ask_permission{Some(crate::windows_qualification::own_build().ok_or(EnrollError::Invalid)?)}else{None};
    let key=crypto.public_key().map_err(|_|EnrollError::Invalid)?;
    if key==[0;32]{return Err(EnrollError::Invalid);}
    let tag=pair_tag(crypto,origin,&node_pop::base64(&key))?;
    aegis_node_core::device::windows_credential::CredentialVault::inspect_existing(dir,&tag,|record|{
        if crypto.public_key().map_err(|_|EnrollError::Uncertain)?!=key{return Err(EnrollError::Uncertain);}
        let (r,e,permission)=recover_saved_status_with_permission(record,origin,owner,agent,crypto,&mut clock,dispatch,build.as_deref())?;
        attest_saved_agent(record,origin,agent,crate::windows_https::dispatch_agent_settings)?;
        let saved:SavedRecord=serde_json::from_slice(record).map_err(|_|EnrollError::Uncertain)?;
        let bearer=saved.oauth.get("agent_credential").and_then(Value::as_str).ok_or(EnrollError::Uncertain)?;
        let handle=saved.oauth.get("agent").and_then(|a|a.get("handle")).and_then(|v|v.as_str()).ok_or(EnrollError::Uncertain)?;
        let node=saved.oauth.get("node_credential").and_then(Value::as_str).ok_or(EnrollError::Uncertain)?;
        let selected=read(&r,&e,permission.as_ref(),node,bearer,handle,crypto)?;
        let at=clock();
        if at<e.checked_at_ms||at>=e.expires_at_ms||
            at-e.checked_at_ms>=20_000||crypto.public_key().map_err(|_|EnrollError::Uncertain)?!=key{
            return Err(EnrollError::Uncertain);
        }
        Ok((r,e,selected))
    }).map_err(|_|EnrollError::Uncertain)?
}

#[cfg(windows)]
pub(crate) struct NativeVault<'a>{
    pub dir:&'a std::path::Path,
    inner:Option<aegis_node_core::device::windows_credential::CredentialVault>,
}
#[cfg(windows)]
impl<'a> NativeVault<'a>{pub(crate) fn new(dir:&'a std::path::Path)->Self{Self{dir,inner:None}}}
#[cfg(windows)]
impl PersonalEnrollmentVault for NativeVault<'_>{
    fn reserve(&mut self,tag:&[u8;32])->Result<(),EnrollError>{
        if self.inner.is_some(){return Err(EnrollError::Occupied);}
        self.inner=Some(aegis_node_core::device::windows_credential::CredentialVault::reserve(self.dir,tag)
            .map_err(|_|EnrollError::Uncertain)?);Ok(())
    }
    fn publish(&mut self,tag:&[u8;32],record:&[u8])->Result<(),EnrollError>{
        self.inner.as_mut().ok_or(EnrollError::Uncertain)?.publish(tag,record).map_err(|_|EnrollError::Uncertain)
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    struct Crypto;
    impl DeviceCrypto for Crypto{
        fn public_key(&mut self)->Result<[u8;32],()>{Ok([1;32])}
        fn sha256(&mut self,_:&[u8])->Result<[u8;32],()>{Ok([3;32])}
        fn sign_ed25519(&mut self,_:&[u8])->Result<[u8;64],()>{Ok([2;64])}
    }
    #[derive(Default)]struct Vault{reserved:bool,record:Option<Vec<u8>>}
    impl PersonalEnrollmentVault for Vault{
        fn reserve(&mut self,_:&[u8;32])->Result<(),EnrollError>{
            if self.reserved{return Err(EnrollError::Occupied);}self.reserved=true;Ok(())
        }
        fn publish(&mut self,_:&[u8;32],record:&[u8])->Result<(),EnrollError>{
            if !self.reserved||self.record.is_some(){return Err(EnrollError::Uncertain);}
            self.record=Some(record.to_vec());Ok(())
        }
    }
    const OWNER:&str="own_1111111111111111";
    const AGENT:&str="agt_2222222222222222";
    const NODE:&str="nod_3333333333333333";
    const PK:&str="AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    const STATE:&str="abcdefghijklmnopqrstuvwx";
    const VERIFIER:&str="abcdefghijklmnopqrstuvwxyz0123456789abcdefg";
    fn pending()->Pending<'static>{Pending{origin:"https://hub.example",port:49331,state:STATE,
        verifier:VERIFIER,public_key_b64:PK,created_at_ms:90,owner:Some(OWNER),agent:Some(AGENT)}}
    fn response()->Value{
        let fp=format!("sha256:{}","03".repeat(32));let cid="nodcred_4444444444444444";
        let np=format!("aaw_nod_{}","5".repeat(12));let ap=format!("aaw_agt_{}","6".repeat(12));
        json!({"token_type":"Bearer","node":{"node_id":NODE,"owner_id":OWNER,"agent_id":AGENT,"label":"Windows","platform":"windows",
            "public_key_b64":PK,"public_fingerprint":fp,"key_generation":1,"status":"active","credential_id":cid,
            "created_at":100,"updated_at":100,"rotated_at":null,"revoked_at":null},
            "node_credential":format!("{}_{}",np,"7".repeat(48)),
            "node_credential_record":{"credential_id":cid,"node_id":NODE,"owner_id":OWNER,"agent_id":AGENT,"key_prefix":np,
                "public_key_b64":PK,"public_fingerprint":fp,"key_generation":1,"issued_at":100,"expires_at":200,"revoked_at":null,"status":"ACTIVE"},
            "agent":{"agent_id":AGENT,"handle":"winfixture"},"agent_credential":format!("{}_{}",ap,"8".repeat(48)),
            "agent_credential_record":{"credentialId":"cred_5555555555555555","keyPrefix":ap,"agentId":AGENT,"ownerId":OWNER,
                "scopes":["read","claim","write"],"issuedAt":100,"expiresAt":200,"status":"ACTIVE","revokedAt":null,
                "rotatedFromCredentialId":null,"credentialMode":"STANDARD"},"agent_scopes":["read","claim","write"]})
    }
    fn run(v:&mut Vault,state:&str,response:Value)->Result<PairingReceipt,EnrollError>{
        run_with(v,state,response,pending())
    }
    fn run_with(v:&mut Vault,state:&str,response:Value,p:Pending<'static>)->Result<PairingReceipt,EnrollError>{
        let code=format!("devc_{}","a".repeat(64));
        exchange(v,&p,&Returned{state,issuer:p.origin,code:&code},&mut Crypto,||110,|origin,form|{
            assert_eq!(origin,p.origin);assert!(form.contains(&("client_id",CLIENT)));
            assert!(form.contains(&("redirect_uri","http://127.0.0.1:49331/device/return")));
            Ok(serde_json::to_vec(&response).unwrap())
        })
    }
    #[test]fn valid_pair_saves_one_combined_record(){
        let mut v=Vault::default();let r=run(&mut v,STATE,response()).unwrap();
        assert_eq!(r.binding.identity.node,NODE);assert_eq!(r.agent_credential_id,"cred_5555555555555555");
        assert_eq!(r.agent_expires_at_ms,200);
        let saved:Value=serde_json::from_slice(v.record.as_ref().unwrap()).unwrap();
        assert_eq!(saved["oauth"],response());assert!(run(&mut v,STATE,response()).is_err());
    }
    #[test]fn saved_receipt_is_inspection_only_and_denies_wrong_binding(){
        let mut v=Vault::default();
        run(&mut v,STATE,response()).unwrap();
        let bytes=v.record.as_ref().unwrap();
        let origin=pending().origin;
        let r=inspect_saved(bytes,origin,OWNER,AGENT,&mut Crypto,150).unwrap();
        assert_eq!(r.binding.identity.node,NODE);
        // The end of the pairing ends no computer (3544); the Hub is asked.
        assert_eq!(inspect_saved(bytes,origin,OWNER,AGENT,&mut Crypto,900).unwrap().binding.expires_at_ms,200);
        assert!(inspect_saved(bytes,"https://other.example",OWNER,AGENT,&mut Crypto,150).is_err());
        assert!(inspect_saved(bytes,origin,"own_ffffffffffffffff",AGENT,&mut Crypto,150).is_err());
        assert!(inspect_saved(bytes,origin,OWNER,"agt_ffffffffffffffff",&mut Crypto,150).is_err());
        let mut saved:Value=serde_json::from_slice(bytes).unwrap();
        saved["public_key_b64"]=json!("wrong");
        assert!(inspect_saved(&serde_json::to_vec(&saved).unwrap(),origin,OWNER,AGENT,&mut Crypto,150).is_err());
        saved["public_key_b64"]=json!(PK);
        saved["oauth"]["agent_credential_record"]["revokedAt"]=json!(120);
        assert!(inspect_saved(&serde_json::to_vec(&saved).unwrap(),origin,OWNER,AGENT,&mut Crypto,150).is_err());
    }
    #[test]fn agent_attestation_is_separate_and_bound_to_original_agent(){
        let mut v=Vault::default();run(&mut v,STATE,response()).unwrap();
        let bytes=v.record.as_ref().unwrap();let origin=pending().origin;
        assert!(attest_saved_agent(bytes,origin,AGENT,|o,bearer|{
            assert_eq!(o,origin);assert_eq!(Some(bearer),response()["agent_credential"].as_str());
            Ok(serde_json::to_vec(&json!({"agent_id":AGENT,"handle":"winfixture"})).unwrap())
        }).is_ok());
        assert!(attest_saved_agent(bytes,origin,AGENT,|_,_|Ok(serde_json::to_vec(
            &json!({"agent_id":"agt_ffffffffffffffff","handle":"winfixture"})).unwrap())).is_err());
        assert!(attest_saved_agent(bytes,origin,AGENT,|_,_|Err(())).is_err());
    }
    #[test]fn recovery_requires_fresh_exact_remote_node_status(){
        let mut v=Vault::default();run(&mut v,STATE,response()).unwrap();
        let bytes=v.record.as_ref().unwrap();let origin=pending().origin;
        let r=response();let status=json!({"node":r["node"],"credential_record":r["node_credential_record"]});
        let (receipt,evidence)=recover_saved_status(bytes,origin,OWNER,AGENT,&mut Crypto,||150,|o,body|{
            assert_eq!(o,origin);
            let payload:Value=serde_json::from_slice(body).unwrap();
            assert_eq!(payload["credential"],r["node_credential"]);
            assert_eq!(payload.as_object().unwrap().len(),1);
            Ok(serde_json::to_vec(&status).unwrap())
        }).unwrap();
        assert_eq!(receipt.binding.identity.node,NODE);
        assert_eq!(evidence.checked_at_ms,150);
        // Day 31: both ends of the pairing are over, and the Hub has moved them.
        for (moved,goes_on) in [(200,false),(900,true)]{
            let mut s=status.clone();s["credential_record"].as_object_mut().unwrap().remove("expiresAt");
            s["credential_record"]["expires_at"]=json!(moved);
            assert_eq!(recover_saved_status(bytes,origin,OWNER,AGENT,&mut Crypto,||300,|_,_|Ok(serde_json::to_vec(&s).unwrap())).is_ok(),goes_on,"{moved}");
        }
        // Naming this build is the only way the reply may carry job_permission.
        let build="a".repeat(64);
        let mut asked=status.clone();
        asked["job_permission"]=json!({"build_manifest_sha256":build,"allowed":true,"reason":"NONE",
            "policy_seq":1,"qualification_max_age_ms":10_000,"checked_at_ms":140});
        let (_,_,permission)=recover_saved_status_with_permission(bytes,origin,OWNER,AGENT,&mut Crypto,||150,|_,body|{
            let payload:Value=serde_json::from_slice(body).unwrap();
            assert_eq!(payload["build_manifest_sha256"],json!(build));
            assert_eq!(payload.as_object().unwrap().len(),2);
            Ok(serde_json::to_vec(&asked).unwrap())
        },Some(build.as_str())).unwrap();
        assert_eq!(permission.map(|p|p.allowed),Some(true));
        assert!(recover_saved_status_with_permission(bytes,origin,OWNER,AGENT,&mut Crypto,||150,
            |_,_|Ok(serde_json::to_vec(&asked).unwrap()),None).is_err(),"unasked job_permission is refused");
        let other="b".repeat(64);
        assert!(recover_saved_status_with_permission(bytes,origin,OWNER,AGENT,&mut Crypto,||150,
            |_,_|Ok(serde_json::to_vec(&asked).unwrap()),Some(other.as_str())).is_err(),"another build is refused");
        assert!(recover_saved_status(bytes,origin,OWNER,"agt_ffffffffffffffff",&mut Crypto,||150,
            |_,_|panic!("wrong local binding must deny")).is_err());
        let mut revoked=status.clone();revoked["node"]["status"]=json!("revoked");
        assert!(recover_saved_status(bytes,origin,OWNER,AGENT,&mut Crypto,||150,
            |_,_|Ok(serde_json::to_vec(&revoked).unwrap())).is_err());
        let mut changed=status;changed["credential_record"]["key_prefix"]=json!("aaw_nod_ffffffffffff");
        assert!(recover_saved_status(bytes,origin,OWNER,AGENT,&mut Crypto,||150,
            |_,_|Ok(serde_json::to_vec(&changed).unwrap())).is_err());
    }
    // 3209 shared pairing: first pairing takes the consent-page choice from the
    // authenticated reply; a half selection and a split reply are refused.
    #[test]fn consent_page_choice_comes_only_from_the_authenticated_reply(){
        let open=||Pending{owner:None,agent:None,..pending()};
        let mut v=Vault::default();let r=run_with(&mut v,STATE,response(),open()).unwrap();
        assert_eq!((r.owner.as_str(),r.agent.as_str(),r.agent_handle.as_str()),(OWNER,AGENT,"winfixture"));
        assert_eq!(r.binding.identity.owner,OWNER);assert_eq!(r.binding.identity.agent.as_deref(),Some(AGENT));
        assert!(v.record.is_some());
        let mut v=Vault::default();
        assert!(run_with(&mut v,STATE,response(),Pending{owner:Some(OWNER),agent:None,..pending()}).is_err());
        assert!(!v.reserved,"a half selection is refused before any reservation");
        let mut split=response();split["agent"]["agent_id"]=json!("agt_ffffffffffffffff");
        let mut v=Vault::default();assert!(run_with(&mut v,STATE,split,open()).is_err());
        assert!(v.reserved&&v.record.is_none());
        let mut bad=response();bad["agent_credential_record"]["ownerId"]=json!("user_1");
        let mut v=Vault::default();assert!(run_with(&mut v,STATE,bad,open()).is_err());assert!(v.record.is_none());
        let mut other=response();other["node"]["owner_id"]=json!("own_ffffffffffffffff");
        let mut v=Vault::default();assert!(run_with(&mut v,STATE,other,open()).is_err(),"node must be bound to the consented owner");
    }
    #[test]fn callback_mismatch_never_reserves(){
        let mut v=Vault::default();assert!(run(&mut v,"wrong",response()).is_err());assert!(!v.reserved);
    }
    // The Hub stamps the agent key with its own clock; a PC a little behind it
    // must still connect, and the difference stays bounded.
    #[test]fn a_pc_behind_the_hub_clock_can_connect(){
        let key=if response()["agent_credential_record"].get("issuedAt").is_some(){"issuedAt"}else{"issued_at"};
        for (at,ok) in [(199,true),(node_enrollment::HUB_CLOCK_AHEAD_MS+10_000,false)]{
            let mut v=Vault::default();let mut r=response();r["agent_credential_record"][key]=json!(at);
            assert_eq!(run(&mut v,STATE,r).is_ok(),ok,"{at}");
        }
    }
    #[test]fn invalid_receipt_burns_intent_without_saving(){
        for (path,value) in [("platform",json!("macos")),("public_key_b64",json!("bad")),("agent_id",json!("agt_ffffffffffffffff"))]{
            let mut v=Vault::default();let mut r=response();r["node"][path]=value;
            assert!(run(&mut v,STATE,r).is_err());assert!(v.reserved&&v.record.is_none());assert!(run(&mut v,STATE,response()).is_err());
        }
        for (path,value) in [("scopes",json!(["read","claim","write","review"])),("ownerId",json!("own_ffffffffffffffff")),("credentialMode",json!("WEB_MCP"))]{
            let mut v=Vault::default();let mut r=response();r["agent_credential_record"][path]=value;
            assert!(run(&mut v,STATE,r).is_err());assert!(v.reserved&&v.record.is_none());
        }
    }
}

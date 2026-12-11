//! Trusted Mac Terminal session. Node status and STANDARD agent identity
//! are independent observations. No key export, owner-token fallback,
//! credential renewal, new enrollment or mission mutation during opening.
use crate::{BridgeError,ConnectSession,CpuTimeOpportunity,
    device_authority::verified_status_deadline,node_enrollment::{EnrollmentBinding,Platform,StatusEvidence},
    native_device_crypto::{NativeDeviceCrypto,NativeKeyOps},personal_recovery,
    session_transport::SessionTransport};
use aegis_node_core::connect_transport::{ConnectReply,ConnectTransport,TransportError};
use serde::Deserialize;
use std::{fs,path::{Path,PathBuf},os::unix::fs::MetadataExt,time::Duration};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity{agent_id:String,handle:String,origin:String,credential_authenticated:bool}
fn check_identity(reply:ConnectReply,agent:&str,handle:&str,origin:&str)->Result<(),BridgeError>{
    let d:Identity=super::decode(reply,"identity-check",handle)?;
    if d.agent_id!=agent||d.handle!=handle||d.origin!=origin||!d.credential_authenticated{
        return Err(BridgeError::Envelope);
    }
    Ok(())
}

// The existing Connect credential stays in its existing private file. Pin
// the inode and metadata for this short session; a changed/renewed file
// requires a newly authenticated session. The owner controls these paths.
#[derive(Debug,PartialEq,Eq)]
struct FileIdentity{dev:u64,ino:u64,uid:u32,len:u64,mtime:(i64,i64),ctime:(i64,i64)}
fn private_file(path:&Path)->Option<FileIdentity>{
    if !path.is_absolute()||path.canonicalize().ok()?.as_path()!=path{return None;}
    let m=fs::symlink_metadata(path).ok()?;
    let parent=fs::symlink_metadata(path.parent()?).ok()?;
    if !m.is_file()||m.nlink()!=1||m.mode()&0o077!=0||m.len()==0||m.len()>16384||
        !parent.is_dir()||parent.uid()!=m.uid()||parent.mode()&0o077!=0{return None;}
    // Reject untrusted writable ancestors. Canonical paths supplied by the
    // installer avoid macOS /var and /tmp aliases.
    for p in path.parent()?.ancestors(){
        let d=fs::symlink_metadata(p).ok()?;
        if !d.is_dir()||d.mode()&0o022!=0||(d.uid()!=0&&d.uid()!=m.uid()){return None;}
    }
    Some(FileIdentity{dev:m.dev(),ino:m.ino(),uid:m.uid(),len:m.len(),
        mtime:(m.mtime(),m.mtime_nsec()),ctime:(m.ctime(),m.ctime_nsec())})
}

pub struct MacTransport{inner:ConnectTransport,path:PathBuf,file:FileIdentity,agent:String,origin:String}
impl MacTransport{
    fn check(&self)->Result<(),TransportError>{
        if private_file(&self.path).as_ref()!=Some(&self.file){return Err(TransportError::Configuration);}
        Ok(())
    }
    fn exact(&self,a:&str,o:&str)->Result<(),TransportError>{
        self.check()?;
        if self.agent!=a||self.origin!=o{return Err(TransportError::Configuration);}
        Ok(())
    }
}
impl SessionTransport for MacTransport{
    fn cpu_time_brief_bound(&self,i:&str,a:&str,o:&str)->Result<ConnectReply,TransportError>{
        self.exact(a,o)?;self.inner.cpu_time_brief_bound(i,a,o)
    }
    fn claim_cpu_time_bound(&self,i:&str,k:&str,a:&str,o:&str)->Result<ConnectReply,TransportError>{
        self.exact(a,o)?;self.inner.claim_cpu_time_bound(i,k,a,o)
    }
    fn claim_cpu_time_receipt_bound(&self,i:&str,k:&str,a:&str,o:&str)->Result<ConnectReply,TransportError>{
        self.exact(a,o)?;self.inner.claim_cpu_time_receipt_bound(i,k,a,o)
    }
    fn binding(&self,i:&str)->Result<ConnectReply,TransportError>{
        self.check()?;self.inner.binding(i)
    }
    fn binding_within(&self,i:&str,t:Duration)->Result<ConnectReply,TransportError>{
        self.check()?;self.inner.binding_within(i,t)
    }
    fn submit(&self,p:&Path)->Result<ConnectReply,TransportError>{self.check()?;self.inner.submit(p)}
    fn recover(&self,p:&Path)->Result<ConnectReply,TransportError>{self.check()?;self.inner.recover(p)}
}

/// Only a successful existing Keychain-backed device recovery AND a
/// separately authenticated agent can construct this session. All execution
/// still requires the existing live owner consent, worker and ledger gates.
pub struct VerifiedMacSession{
    binding:EnrollmentBinding,status:StatusEvidence,session:ConnectSession<MacTransport>,
}
pub struct MacConnectPaths{pub runtime:PathBuf,pub script:PathBuf,pub credential:PathBuf,pub handle:String}
impl VerifiedMacSession{
    pub fn open<N:NativeKeyOps>(
        record:&[u8],selection:&personal_recovery::PersonalRecovery<'_>,native:N,
        paths:MacConnectPaths,mut clock:impl FnMut()->u64,
        status_read:impl FnOnce(&str,&[u8])->Result<Vec<u8>,()>,
    )->Result<Self,BridgeError>{
        let deny=||BridgeError::Envelope;
        let agent=selection.agent_id.ok_or_else(deny)?;
        let file=private_file(&paths.credential).ok_or_else(deny)?;
        let inner=ConnectTransport::new(paths.runtime,paths.script,paths.credential.clone(),
            paths.handle.clone(),Duration::from_secs(15))?.with_expected_origin(selection.origin.into())?;
        let mut crypto=NativeDeviceCrypto::bind(native,Platform::Macos).map_err(|_|deny())?;
        let (binding,status)=personal_recovery::recover_personal(record,Platform::Macos,selection,
            &mut crypto,&mut clock,status_read).map_err(|_|deny())?;
        // No node bearer is ever passed to ConnectTransport.
        if private_file(&paths.credential).as_ref()!=Some(&file){return Err(deny());}
        check_identity(inner.identity_check(agent)?,agent,&paths.handle,selection.origin)?;
        let transport=MacTransport{inner,path:paths.credential,file,agent:agent.into(),origin:selection.origin.into()};
        transport.check()?;
        if verified_status_deadline(&binding,&status,60_000,clock()).is_none(){return Err(deny());}
        Ok(Self{binding,status,session:ConnectSession::with_transport(transport,paths.handle,60_000)?})
    }
    pub fn binding(&self)->&EnrollmentBinding{&self.binding}
    pub fn status(&self)->&StatusEvidence{&self.status}
    pub fn session(&self)->&ConnectSession<MacTransport>{&self.session}
    pub fn read_exact(&self,issue:&str,now:u64)->Result<CpuTimeOpportunity,BridgeError>{
        if verified_status_deadline(&self.binding,&self.status,60_000,now).is_none(){return Err(BridgeError::Envelope);}
        self.session.read_cpu_time_exact(issue,self.binding.identity.agent.as_deref().ok_or(BridgeError::Envelope)?,
            &self.binding.identity.origin)
    }
}

// Existing synchronous callback wire: 1/2/3 key operations, 7 clock,
// 8 protected node record, 9 pinned authenticated node-status envelope.
// No callback or pointer is retained by the verified session.
use crate::android_turn_wire::{Host,Call};
#[derive(Clone,Copy)]
struct MacKey(Host);
impl NativeKeyOps for MacKey{
    fn platform(&self)->Platform{Platform::Macos}
    fn public_key(&mut self)->Result<Vec<u8>,()>{self.0.op(1,&[],32)}
    fn sha256(&mut self,b:&[u8])->Result<Vec<u8>,()>{self.0.op(2,b,32)}
    fn sign_ed25519(&mut self,b:&[u8])->Result<Vec<u8>,()>{self.0.op(3,b,64)}
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request{origin:String,owner_id:String,agent_id:String,node_id:String,handle:String,
    runtime:PathBuf,script:PathBuf,credential_file:PathBuf}
fn open_host(host:Host,raw:&[u8])->Result<VerifiedMacSession,BridgeError>{
    let r:Request=serde_json::from_slice(raw).map_err(|_|BridgeError::Envelope)?;
    let selection=personal_recovery::PersonalRecovery{origin:&r.origin,owner_id:&r.owner_id,
        agent_id:Some(&r.agent_id),node_id:&r.node_id};
    let mut record=host.op(8,&[],16384).map_err(|_|BridgeError::Envelope)?;
    let result=VerifiedMacSession::open(&record,&selection,MacKey(host),
        MacConnectPaths{runtime:r.runtime,script:r.script,credential:r.credential_file,handle:r.handle},
        ||host.clock_ms(),|origin,payload|{
            let mut body=serde_json::to_vec(&serde_json::json!({"origin":origin,
                "payload":serde_json::from_slice::<serde_json::Value>(payload).map_err(|_|())?})).map_err(|_|())?;
            let raw=host.op(9,&body,16384);body.fill(0);
            let mut raw=raw?;let result=crate::android_enrollment_ffi::checked_data(&raw);raw.fill(0);result
        });
    record.fill(0);result
}
// Explicit installer import only. Verify the existing record and live node
// status with the same pinned device key before the single add-only publish.
// No key generation, pairing redemption, replacement or execution.
fn publish_existing<N:NativeKeyOps>(
    record:&[u8],selection:&personal_recovery::PersonalRecovery<'_>,native:N,
    clock:impl FnMut()->u64,status_read:impl FnOnce(&str,&[u8])->Result<Vec<u8>,()>,
    publish:impl FnOnce(&[u8])->Result<(),()>,
)->Result<(),BridgeError>{
    if selection.agent_id.is_none(){return Err(BridgeError::Envelope);}
    let mut crypto=NativeDeviceCrypto::bind(native,Platform::Macos).map_err(|_|BridgeError::Envelope)?;
    personal_recovery::recover_personal(record,Platform::Macos,selection,&mut crypto,clock,status_read)
        .map_err(|_|BridgeError::Envelope)?;
    publish(record).map_err(|_|BridgeError::Envelope)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportSelection{origin:String,owner_id:String,agent_id:String,node_id:String}
fn import_host(host:Host,raw:&[u8],record:&[u8])->Result<(),BridgeError>{
    let r:ImportSelection=serde_json::from_slice(raw).map_err(|_|BridgeError::Envelope)?;
    let selection=personal_recovery::PersonalRecovery{origin:&r.origin,owner_id:&r.owner_id,
        agent_id:Some(&r.agent_id),node_id:&r.node_id};
    publish_existing(record,&selection,MacKey(host),||host.clock_ms(),|origin,payload|{
        let mut body=serde_json::to_vec(&serde_json::json!({"origin":origin,
            "payload":serde_json::from_slice::<serde_json::Value>(payload).map_err(|_|())?})).map_err(|_|())?;
        let raw=host.op(9,&body,16384);body.fill(0);
        let mut raw=raw?;let result=crate::android_enrollment_ffi::checked_data(&raw);raw.fill(0);result
    },|validated|{
        // op 6 is add-only publication on the trusted Mac host. No existing
        // slot can be overwritten; failure is not permission to re-enroll.
        if host.op(6,validated,0)?.is_empty(){Ok(())}else{Err(())}
    })
}
use std::{ffi::c_void,panic::{catch_unwind,AssertUnwindSafe}};
/// Explicit import of an already issued record from the trusted installer.
/// Safety: live synchronous callbacks and valid exclusive input buffers.
/// Never pass a bearer in arguments, environment, or diagnostic output.
#[no_mangle]
pub unsafe extern "C" fn aegis_node_macos_record_import_v1(context:*mut c_void,call:Option<Call>,
    request:*const u8,n:usize,record:*const u8,m:usize)->i32{
    if !cfg!(any(target_os="macos",test))||context.is_null()||request.is_null()||record.is_null()
        ||!(1..=4096).contains(&n)||!(1..=16384).contains(&m){return -1;}
    let Some(call)=call else{return -1;};
    let raw=unsafe{std::slice::from_raw_parts(request,n)};
    let record=unsafe{std::slice::from_raw_parts(record,m)};
    match catch_unwind(AssertUnwindSafe(||import_host(Host{context,call},raw,record))){
        Ok(Ok(()))=>0,_=>-1
    }
}
/// Opaque owned session. Null on any denial. No credentials returned.
/// Safety: synchronous valid callbacks, serialized owner key/credential
/// lifecycle, trusted installer request, no concurrent use or double close.
#[no_mangle]
pub unsafe extern "C" fn aegis_node_macos_session_open_v1(context:*mut c_void,call:Option<Call>,
    request:*const u8,n:usize)->*mut c_void{
    if !cfg!(any(target_os="macos",test))||context.is_null()||request.is_null()||!(1..=4096).contains(&n){
        return std::ptr::null_mut();
    }
    let Some(call)=call else{return std::ptr::null_mut();};
    let raw=unsafe{std::slice::from_raw_parts(request,n)};
    match catch_unwind(AssertUnwindSafe(||open_host(Host{context,call},raw))){
        Ok(Ok(s))=>Box::into_raw(Box::new(s)).cast(),_=>std::ptr::null_mut()
    }
}
/// Read the exact pinned CPU opportunity, not a claim. Return closed status.
/// Safety: live exclusive session pointer and valid UTF-8 issue buffer.
#[no_mangle]
pub unsafe extern "C" fn aegis_node_macos_session_read_v1(session:*mut c_void,issue:*const u8,n:usize,now:u64)->i32{
    if session.is_null()||issue.is_null()||!(1..=256).contains(&n){return -1;}
    let s=unsafe{&*session.cast::<VerifiedMacSession>()};
    let raw=unsafe{std::slice::from_raw_parts(issue,n)};
    match catch_unwind(AssertUnwindSafe(||std::str::from_utf8(raw).ok().and_then(|i|s.read_exact(i,now).ok()))){
        Ok(Some(_))=>0,_=>-1
    }
}
/// Safety: exclusively owned pointer returned by open, called exactly once.
#[no_mangle]
pub unsafe extern "C" fn aegis_node_macos_session_close_v1(session:*mut c_void){
    if !session.is_null(){drop(unsafe{Box::from_raw(session.cast::<VerifiedMacSession>())});}
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn mac_session_identity_requires_exact_independent_agent_and_origin(){
        let reply=|agent:&str,handle:&str,origin:&str,authenticated:bool|ConnectReply{exit:0,
            envelope:serde_json::json!({"ok":true,"contract":1,"command":"identity-check","as":"test",
                "data":{"agent_id":agent,"handle":handle,"origin":origin,"credential_authenticated":authenticated}}).to_string()};
        let a="agt_1111111111111111";let o="https://hub.example";
        assert!(check_identity(reply(a,"test",o,true),a,"test",o).is_ok());
        assert!(check_identity(reply("agt_2222222222222222","test",o,true),a,"test",o).is_err());
        assert!(check_identity(reply(a,"other",o,true),a,"test",o).is_err());
        assert!(check_identity(reply(a,"test","https://other.example",true),a,"test",o).is_err());
        assert!(check_identity(reply(a,"test",o,false),a,"test",o).is_err());
    }
    #[test]fn mac_session_recovers_node_then_attests_agent_and_fences_replaced_file(){
        use std::{io::Write,os::unix::fs::{DirBuilderExt,OpenOptionsExt},sync::atomic::{AtomicU64,Ordering}};
        static NEXT:AtomicU64=AtomicU64::new(0);
        // Use the same owner-private hierarchy required by the installer,
        // not the world-writable system temporary directory.
        let home=std::env::var_os("HOME").map(PathBuf::from).unwrap().canonicalize().unwrap();
        let dir=home.join(format!(".aegis-mac-session-test-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
        let _cleanup=Cleanup(dir.clone());
        let write=|p:&Path,b:&[u8]|{
            fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(p).unwrap().write_all(b).unwrap();
        };
        let path=dir.join("agent.json");write(&path,b"fixture only");
        let script=dir.join("connect.sh");
        let agent="agt_1111111111111111";let owner="own_2222222222222222";let node="nod_3333333333333333";
        let origin="https://hub.example";let handle="test";
        let reply=serde_json::json!({"ok":true,"contract":1,"command":"identity-check","as":handle,
            "data":{"agent_id":agent,"handle":handle,"origin":origin,"credential_authenticated":true}}).to_string();
        // Existing ConnectTransport launches only the explicit trusted
        // command. The fixture CLI has no network or real credentials.
        write(&script,format!("test \"$1\" = identity-check || exit 2\n test \"$2\" = --expected-agent || exit 2\n test \"$3\" = {agent} || exit 2\n test \"$4\" = --expected-origin || exit 2\n test \"$5\" = {origin} || exit 2\n printf '%s\\n' '{reply}'\n").as_bytes());
        struct Key;
        impl NativeKeyOps for Key{
            fn platform(&self)->Platform{Platform::Macos}
            fn public_key(&mut self)->Result<Vec<u8>,()>{Ok(vec![1;32])}
            fn sha256(&mut self,b:&[u8])->Result<Vec<u8>,()>{assert_eq!(b,&[1;32]);Ok(vec![3;32])}
            fn sign_ed25519(&mut self,_:&[u8])->Result<Vec<u8>,()>{panic!("read-only recovery must not sign")}
        }
        let pk=crate::node_pop::base64(&[1;32]);
        let fp=format!("sha256:{}","03".repeat(32));let cid="nodcred_4444444444444444";
        let prefix=format!("aaw_nod_{}","5".repeat(12));let bearer=format!("{}_{}",prefix,"6".repeat(48));
        let record=serde_json::json!({"version":1,"origin":origin,"owner_id":owner,"agent_id":agent,
            "node_id":node,"platform":"macos","key_generation":1,"public_key_fingerprint":vec![3u8;32],
            "public_key_b64":pk,"credential_id":cid,"expires_at_ms":500,"credential":bearer});
        let status=serde_json::json!({"node":{"node_id":node,"owner_id":owner,"agent_id":agent,
            "label":"Mac","platform":"macos","public_key_b64":pk,"public_fingerprint":fp,
            "key_generation":1,"status":"active","credential_id":cid,"created_at":100,"updated_at":100,
            "rotated_at":null,"revoked_at":null},"credential_record":{"credential_id":cid,"node_id":node,
            "owner_id":owner,"agent_id":agent,"key_prefix":prefix,"public_key_b64":pk,"public_fingerprint":fp,
            "key_generation":1,"issued_at":100,"expires_at":500,"revoked_at":null,"status":"ACTIVE"}});
        let selection=personal_recovery::PersonalRecovery{origin,owner_id:owner,agent_id:Some(agent),node_id:node};
        // Exercise the explicit import gate using the same exact recovery
        // fixture; success publishes the original bytes once, mismatch never.
        let record_bytes=serde_json::to_vec(&record).unwrap();
        let published=std::cell::Cell::new(0);
        assert!(publish_existing(&record_bytes,&selection,Key,||110,|_,_|{
            Ok(serde_json::to_vec(&status).unwrap())
        },|bytes|{
            assert_eq!(bytes,record_bytes.as_slice());published.set(published.get()+1);Ok(())
        }).is_ok());
        let wrong=personal_recovery::PersonalRecovery{origin,owner_id:"own_9999999999999999",agent_id:Some(agent),node_id:node};
        assert!(publish_existing(&record_bytes,&wrong,Key,||110,|_,_|panic!("wrong owner must not read status"),
            |_|panic!("wrong owner must not publish")).is_err());
        assert!(publish_existing(&record_bytes,&selection,Key,||110,|_,_|Err(()),
            |_|panic!("failed status must not publish")).is_err());
        assert_eq!(published.get(),1);
        let reads=std::cell::Cell::new(0);
        let verified=VerifiedMacSession::open(&serde_json::to_vec(&record).unwrap(),&selection,Key,
            MacConnectPaths{runtime:PathBuf::from("/bin/sh").canonicalize().unwrap(),script,
                credential:path.clone(),handle:handle.into()},||110,|o,p|{
                    reads.set(reads.get()+1);assert_eq!(o,origin);
                    assert_eq!(serde_json::from_slice::<serde_json::Value>(p).unwrap()["credential"],record["credential"]);
                    Ok(serde_json::to_vec(&status).unwrap())
                }).unwrap();
        assert_eq!(reads.get(),1);assert_eq!(verified.binding().identity.node,node);
        assert_eq!(verified.binding().identity.agent.as_deref(),Some(agent));
        assert_eq!(verified.status().checked_at_ms,110);
        let replacement=dir.join("replacement");write(&replacement,b"changed fixture");
        fs::rename(&replacement,&path).unwrap();
        assert!(matches!(verified.read_exact("mission",111),Err(BridgeError::Transport(TransportError::Configuration))));
        assert!(matches!(verified.read_exact("mission",500),Err(BridgeError::Envelope)));
    }
    #[test]fn mac_session_invalid_request_never_calls_host(){
        unsafe extern "C" fn no_call(_:*mut c_void,_:u32,_:*const u8,_:usize,_:*mut u8,_:usize)->i32{
            panic!("malformed request must not invoke host");
        }
        let mut ctx=0u8;let raw=b"{}";
        let p=unsafe{aegis_node_macos_session_open_v1((&mut ctx as *mut u8).cast(),Some(no_call),raw.as_ptr(),raw.len())};
        assert!(p.is_null());
        assert_eq!(unsafe{aegis_node_macos_session_read_v1(p,raw.as_ptr(),raw.len(),100)},-1);
        unsafe{aegis_node_macos_session_close_v1(p);}
    }
}

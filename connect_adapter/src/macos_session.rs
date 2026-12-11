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

// Shared by the Swift preflight and the actual fixed-worker Terminal
// host. Same owner/canonical directory boundary; no initialization.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct ProtectedDirectoryIdentity{dev:u64,ino:u64,uid:u32}
pub fn protected_directory(path:&Path,uid:u32)->Option<ProtectedDirectoryIdentity>{
    if !path.is_absolute()||path.canonicalize().ok()?.as_path()!=path{return None;}
    let m=fs::symlink_metadata(path).ok()?;
    if !m.is_dir()||m.uid()!=uid||m.mode()&0o077!=0{return None;}
    for p in path.ancestors(){
        let d=fs::symlink_metadata(p).ok()?;
        if !d.is_dir()||d.mode()&0o022!=0||(d.uid()!=0&&d.uid()!=uid){return None;}
    }
    Some(ProtectedDirectoryIdentity{dev:m.dev(),ino:m.ino(),uid})
}
pub fn open_protected_ledger(path:&Path,node:&str,uid:u32)
    ->Result<(aegis_node_core::device::store::CpuTimeDevice,ProtectedDirectoryIdentity),BridgeError>{
    let identity=protected_directory(path,uid).ok_or(BridgeError::Envelope)?;
    let device=aegis_node_core::device::store::CpuTimeDevice::open(path)?;
    if protected_directory(path,uid)!=Some(identity)||device.node_id()!=node{return Err(BridgeError::Envelope);}
    Ok((device,identity))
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

// The already verified Connect CLI owns its original intent and positive
// receipt. A local journal is completion evidence within the trusted owner
// boundary, never a new grant or an independent attestation of acceptance.
fn check_return_records(raw:&[u8],intent:&[u8],receipt:&[u8],
    c:&aegis_node_core::Candidate,origin:&str,handle:&str,hash:impl Fn(&[u8])->[u8;32])->bool{
    let checked=(||{
        use serde_json::{Value,json};
        let envelope:Value=serde_json::from_slice(raw).ok()?;
        let candidate=envelope.get("candidate")?;
        let key=candidate.get("retry_key")?.as_str()?;
        let content=candidate.get("content")?.as_str()?;
        let revision=c.policy_revision?;
        let hex=|b:[u8;32]|b.iter().map(|v|format!("{v:02x}")).collect::<String>();
        let digest=hex(c.artifact_sha256);
        let a=&c.attempt;
        if !(8..=80).contains(&key.len())||!key.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-')||
            a.reservation.ai_tokens!=0||hash(content.as_bytes())!=c.artifact_sha256{return None;}
        // Mac fixed-workload results have no artifact-use declarations.
        // Exact profile/identity/revision/bytes are checked, not the presence
        // of a receipt filename or a terminal-looking ledger.
        if envelope!=json!({"version":1,"hub_origin":origin,"agent_handle":handle,"candidate":{
            "issue_id":a.scope.mission,"agent_id":a.scope.agent,"lease_id":a.scope.lease,
            "policy_revision":revision,"required":{"compute_units":a.reservation.compute_units,
                "ai_tokens":0,"profile":"cpu_time_us_v1"},"content":content,"artifact_sha256":digest,
                "retry_key":key,"local_allowed":true}}){return None;}
        let sha=hex(hash(raw));
        let i:Value=serde_json::from_slice(intent).ok()?;
        let r:Value=serde_json::from_slice(receipt).ok()?;
        Some(i==json!({"version":1,"candidate_sha256":sha,"retry_key":key})&&
            r==json!({"version":1,"candidate_sha256":sha,"receipt":{
                "status":"SUBMITTED_FOR_REVIEW","issue_id":a.scope.mission,"agent_id":a.scope.agent,
                "lease_id":a.scope.lease,"artifact_sha256":digest,"criteria_revision":revision}}))
    })();
    checked==Some(true)
}
fn read_return_file(path:&Path,uid:u32,linked:bool,cap:usize)->Result<Option<Vec<u8>>,BridgeError>{
    use std::io::Read;
    let m=match fs::symlink_metadata(path){
        Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),
        Err(e)=>return Err(aegis_node_core::device::store::StoreError::Io(e).into()),
    };
    if !m.is_file()||m.uid()!=uid||m.mode()&0o077!=0||(!linked&&m.nlink()!=1)||m.len()>cap as u64{
        return Err(BridgeError::Envelope);
    }
    let f=fs::File::open(path).map_err(aegis_node_core::device::store::StoreError::Io)?;
    let after=f.metadata().map_err(aegis_node_core::device::store::StoreError::Io)?;
    if (m.dev(),m.ino(),m.len())!=(after.dev(),after.ino(),after.len())||
        after.uid()!=uid||after.mode()&0o077!=0{return Err(BridgeError::Envelope);}
    let mut raw=Vec::new();
    f.take(cap as u64+1).read_to_end(&mut raw).map_err(aegis_node_core::device::store::StoreError::Io)?;
    if raw.len()>cap||raw.len()!=m.len() as usize{return Err(BridgeError::Envelope);}
    Ok(Some(raw))
}
impl VerifiedMacSession{
    /// Filter verified original receipts without deleting candidates, changing
    /// accounting or issuing network requests. Missing/invalid evidence is
    /// never silently counted as a completion.
    pub fn pending_returns(&self,device:&aegis_node_core::device::store::CpuTimeDevice,
        hash:impl Fn(&[u8])->[u8;32])->Result<Vec<aegis_node_core::Candidate>,BridgeError>{
        if device.node_id()!=self.binding.identity.node||!device.unresolved().is_empty(){return Err(BridgeError::Envelope);}
        let agent=self.binding.identity.agent.as_deref().ok_or(BridgeError::Envelope)?;
        let mut pending=Vec::new();
        for c in device.recovery_candidates()?{
            if c.attempt.scope.agent!=agent||c.attempt.scope.node!=device.node_id(){return Err(BridgeError::Envelope);}
            let Some(path)=device.recovery_path(&c)? else{pending.push(c);continue;};
            let uid=fs::symlink_metadata(path.parent().ok_or(BridgeError::Envelope)?)
                .map_err(aegis_node_core::device::store::StoreError::Io)?.uid();
            let suffix=|s:&str|{let mut p=path.as_os_str().to_os_string();p.push(s);PathBuf::from(p)};
            let raw=read_return_file(&path,uid,false,262144)?.ok_or(BridgeError::Envelope)?;
            let intent=read_return_file(&suffix(".intent"),uid,true,16384)?.ok_or(BridgeError::Envelope)?;
            match read_return_file(&suffix(".receipt"),uid,true,16384)?{
                None=>pending.push(c),
                Some(receipt)=>{
                    if !check_return_records(&raw,&intent,&receipt,&c,&self.binding.identity.origin,&self.session.handle,&hash){
                        return Err(BridgeError::Envelope);
                    }
                }
            }
        }
        Ok(pending)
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
// The installer takes ONLY private source paths, never a bearer in CLI
// arguments, environment, output or request JSON. No new file is created.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallSelection{
    origin:String,owner_id:String,agent_id:String,node_id:String,handle:String,
    runtime:PathBuf,script:PathBuf,credential_file:PathBuf,store_dir:PathBuf,
    node_record_file:PathBuf,policy_file:PathBuf,key_service:String,
}
fn read_private_input(path:&Path,uid:u32)->Option<Vec<u8>>{
    use std::io::Read;
    let before=private_file(path)?;
    if before.uid!=uid{return None;}
    let f=fs::File::open(path).ok()?;
    let m=f.metadata().ok()?;
    if (m.dev(),m.ino(),m.uid(),m.len())!=(before.dev,before.ino,before.uid,before.len){return None;}
    let mut bytes=Vec::new();
    f.take(16385).read_to_end(&mut bytes).ok()?;
    if bytes.len()!=before.len as usize||private_file(path).as_ref()!=Some(&before){
        bytes.fill(0);return None;
    }
    Some(bytes)
}
struct PrivateInput(Vec<u8>);
impl Drop for PrivateInput{fn drop(&mut self){self.0.fill(0);}}
// Shared sequencing for synthetic tests and the real Keychain callbacks.
// A failed second add is distinguishable; no deletion/rollback callback.
fn publish_two(mut slots_empty:impl FnMut()->bool,confirm:impl FnOnce()->bool,
    mut valid:impl FnMut()->bool,add_node:impl FnOnce()->bool,add_policy:impl FnOnce()->bool)
    ->Result<i32,BridgeError>{
    if !slots_empty()||!confirm()||!valid()||!slots_empty(){return Err(BridgeError::Envelope);}
    if !add_node(){return Err(BridgeError::Envelope);}
    if !valid()||!add_policy(){return Ok(2);}
    Ok(0)
}
fn install_existing(host:Host,raw:&[u8])->Result<i32,BridgeError>{
    use crate::macos_execution_wire::validate_install_policy;
    let deny=||BridgeError::Envelope;
    let r:InstallSelection=serde_json::from_slice(raw).map_err(|_|deny())?;
    if r.key_service.is_empty()||r.key_service.len()>128||r.key_service.chars().any(char::is_control)||
        r.node_record_file==r.policy_file||r.node_record_file==r.credential_file||r.policy_file==r.credential_file{
        return Err(deny());
    }
    let uid=private_file(&r.credential_file).ok_or_else(deny)?.uid;
    // The host reports the actual effective uid (not a request field).
    let observed_uid=u32::from_le_bytes(host.op(38,&[],4).map_err(|_|deny())?.try_into().map_err(|_|deny())?);
    if uid!=observed_uid{return Err(deny());}
    let node=PrivateInput(read_private_input(&r.node_record_file,uid).ok_or_else(deny)?);
    let policy=PrivateInput(read_private_input(&r.policy_file,uid).ok_or_else(deny)?);
    let selection=personal_recovery::PersonalRecovery{origin:&r.origin,owner_id:&r.owner_id,
        agent_id:Some(&r.agent_id),node_id:&r.node_id};
    let s=VerifiedMacSession::open(&node.0,&selection,MacKey(host),
        MacConnectPaths{runtime:r.runtime,script:r.script,credential:r.credential_file,handle:r.handle},
        ||host.clock_ms(),|origin,payload|{
            let mut body=serde_json::to_vec(&serde_json::json!({"origin":origin,
                "payload":serde_json::from_slice::<serde_json::Value>(payload).map_err(|_|())?})).map_err(|_|())?;
            let raw=host.op(9,&body,16384);body.fill(0);
            let mut raw=raw?;let result=crate::android_enrollment_ffi::checked_data(&raw);raw.fill(0);result
        })?;
    let (device,identity)=open_protected_ledger(&r.store_dir,&s.binding.identity.node,uid)?;
    let valid=||{
        let now=host.clock_ms();
        protected_directory(&r.store_dir,uid)==Some(identity)&&
            verified_status_deadline(&s.binding,&s.status,60_000,now).is_some()&&
            s.session.transport.check().is_ok()&&
            validate_install_policy(&policy.0,&r.key_service,&s.binding,&device,now)
    };
    // Initial import requires no outstanding candidate. A prior result is
    // not erased or implicitly reconciled during installation.
    if !device.recovery_candidates()?.is_empty()||!valid(){return Err(deny());}
    // Both slots must be absent. Trusted UI confirms the exact validated
    // nonsecret policy; device owner authentication is mandatory. Recheck
    // freshness and the original directory/credential after that prompt.
    // The original ledger remains locked. SecItemAdd handles collisions.
    // Never delete either item if the second write fails.
    publish_two(||host.op(37,&[],0).is_ok(),||host.op(35,&policy.0,0).is_ok(),valid,
        ||host.op(6,&node.0,0).is_ok(),||host.op(36,&policy.0,0).is_ok())
}
/// Explicit installer only. No grants, enrollment, worker, credential
/// renewal or rollback. 0 both added, 2 partial publication, -1 denied.
/// Safety: trusted owner-confirming synchronous host; exact selection bytes.
#[no_mangle]
pub unsafe extern "C" fn aegis_node_macos_install_v1(context:*mut c_void,call:Option<Call>,
    request:*const u8,n:usize)->i32{
    if context.is_null()||request.is_null()||!(1..=4096).contains(&n){return -1;}
    let Some(call)=call else{return -1;};
    let raw=unsafe{std::slice::from_raw_parts(request,n)};
    match catch_unwind(AssertUnwindSafe(||install_existing(Host{context,call},raw))){
        Ok(Ok(v))=>v,_=>-1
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
// Advisory only: reuse the existing locked store, exact allocated window
// and receipt verifier. Never creates a ledger, qualifies a Worker, claims
// or grants execution. The actual host independently rechecks all gates.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preflight{store_dir:PathBuf,daily_cpu_us:u64}
fn preflight(s:&VerifiedMacSession,host:Host,raw:&[u8])->Result<i32,BridgeError>{
    let r:Preflight=serde_json::from_slice(raw).map_err(|_|BridgeError::Envelope)?;
    let now=host.clock_ms();
    if verified_status_deadline(&s.binding,&s.status,60_000,now).is_none(){return Err(BridgeError::Envelope);}
    s.session.transport.check()?;
    let (device,_)=open_protected_ledger(&r.store_dir,&s.binding.identity.node,s.session.transport.file.uid)?;
    if !device.unresolved().is_empty(){return Ok(1);}
    if device.pending_claim().is_some(){return Ok(2);}
    let failed=std::cell::Cell::new(false);
    let pending=s.pending_returns(&device,|b|{
        // Existing trusted CryptoKit SHA256 callback. A missing or oversized
        // response must never turn an invalid receipt into completion.
        match host.op(2,b,32).ok().and_then(|v|v.try_into().ok()){
            Some(d)=>d,None=>{failed.set(true);[0;32]}
        }
    })?;
    if failed.get(){return Err(BridgeError::Envelope);}
    if !pending.is_empty(){return Ok(3);}
    if !device.matches_allocated_day(device.starts_at_ms(),device.expires_at_ms(),r.daily_cpu_us){
        return Err(BridgeError::Envelope);
    }
    let now=host.clock_ms();
    if verified_status_deadline(&s.binding,&s.status,60_000,now).is_none(){return Err(BridgeError::Envelope);}
    if device.remaining_cpu_us()<2_000_000||device.new_lease_slots(now)?==0{return Ok(4);}
    Ok(5) // Existing allocation eligible for further physical observation.
}
/// Safety: valid exclusive session pointer and synchronous host callbacks;
/// no callback is retained, and no mutation is initiated at the Hub.
#[no_mangle]
pub unsafe extern "C" fn aegis_node_macos_session_preflight_v1(session:*mut c_void,context:*mut c_void,
    call:Option<Call>,request:*const u8,n:usize)->i32{
    if session.is_null()||context.is_null()||request.is_null()||!(1..=4096).contains(&n){return -1;}
    let Some(call)=call else{return -1;};
    let s=unsafe{&*session.cast::<VerifiedMacSession>()};
    let raw=unsafe{std::slice::from_raw_parts(request,n)};
    match catch_unwind(AssertUnwindSafe(||preflight(s,Host{context,call},raw))){
        Ok(Ok(v))=>v,_=>-1
    }
}
// Explicit cross-process recovery needs no diagnostic reservation or
// worker proof. It can only read the original claim/return receipt; the
// existing Connect recovery path may persist an exact positive receipt.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoverySelection{store_dir:PathBuf,issue:String,key:String}
fn recovery_selection(raw:&[u8])->Option<RecoverySelection>{
    let r:RecoverySelection=serde_json::from_slice(raw).ok()?;
    if !r.store_dir.is_absolute()||r.issue.is_empty()||r.issue.len()>256||
        r.issue.chars().any(char::is_control)||!(8..=80).contains(&r.key.len())||
        !r.key.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-'){return None;}
    Some(r)
}
#[derive(Debug,PartialEq,Eq)]
enum RecoveryRoute{Blocked,Claim,Return,Nothing}
fn receipt_route(unresolved:usize,held:bool,pending:usize)->RecoveryRoute{
    if unresolved!=0||pending>1||(held&&pending!=0){RecoveryRoute::Blocked}
    else if held{RecoveryRoute::Claim}
    else if pending==1{RecoveryRoute::Return}
    else{RecoveryRoute::Nothing}
}
fn recover_original(s:&VerifiedMacSession,host:Host,raw:&[u8])->Result<i32,BridgeError>{
    use crate::{CpuTimeClaimReceipt,CpuTimeOpportunity,ReturnState,personal_receipt_recovery};
    use aegis_node_core::admission::CPU_TIME_US_V1;
    let r=recovery_selection(raw).ok_or(BridgeError::Envelope)?;
    let fresh=||verified_status_deadline(&s.binding,&s.status,60_000,host.clock_ms()).is_some();
    if !fresh(){return Err(BridgeError::Envelope);}
    s.session.transport.check()?;
    let (device,identity)=open_protected_ledger(&r.store_dir,&s.binding.identity.node,s.session.transport.file.uid)?;
    if !device.unresolved().is_empty(){return Ok(2);}
    let failed=std::cell::Cell::new(false);
    let hash=|b:&[u8]|match host.op(2,b,32).ok().and_then(|v|v.try_into().ok()){
        Some(d)=>d,None=>{failed.set(true);[0;32]}
    };
    let pending=s.pending_returns(&device,&hash)?;
    let still_exact=||fresh()&&protected_directory(&r.store_dir,s.session.transport.file.uid)==Some(identity);
    if failed.get()||!still_exact(){return Err(BridgeError::Envelope);}
    match receipt_route(0,device.pending_claim().is_some(),pending.len()){
        RecoveryRoute::Blocked=>Ok(2),
        RecoveryRoute::Nothing=>Ok(10), // no pending recovery, NOT a new success
        RecoveryRoute::Claim=>{
            let h=device.pending_claim().ok_or(BridgeError::Envelope)?;
            if h.mission!=r.issue||h.key!=r.key||h.required.ai_tokens!=0||
                s.binding.identity.agent.as_deref()!=Some(h.agent.as_str()){
                return Err(BridgeError::Envelope);
            }
            let original=CpuTimeOpportunity::restore_cpu_time_intent(h.mission.clone(),"reconcile".into(),
                h.policy_revision,h.required.compute_units,CPU_TIME_US_V1)?;
            match personal_receipt_recovery::recover_personal_claim(&s.session,&device,&original,&s.binding)?{
                CpuTimeClaimReceipt::Unknown=>Ok(3),
                CpuTimeClaimReceipt::Claimed(l)=>{
                    let now=host.clock_ms();
                    if now==0{return Err(BridgeError::Envelope);}
                    if now>=l.expires_at_ms(){Ok(4)}else{Ok(9)} // held; NOT authority to run
                }
            }
        }
        RecoveryRoute::Return=>{
            let c=&pending[0];
            if c.attempt.scope.mission!=r.issue{return Err(BridgeError::Envelope);}
            let Some(path)=device.recovery_path(c)?else{return Ok(5);};
            let uid=s.session.transport.file.uid;
            let raw=read_return_file(&path,uid,false,262144)?.ok_or(BridgeError::Envelope)?;
            let value:serde_json::Value=serde_json::from_slice(&raw).map_err(|_|BridgeError::Envelope)?;
            if value.get("candidate").and_then(|v|v.get("retry_key")).and_then(|v|v.as_str())!=Some(r.key.as_str())||
                !still_exact(){return Err(BridgeError::Envelope);}
            match personal_receipt_recovery::recover_personal_return(&s.session,&device,c,&s.binding)?{
                ReturnState::Unknown=>Ok(5),
                ReturnState::SubmittedForReview=>{
                    if !s.pending_returns(&device,&hash)?.is_empty()||failed.get()||!still_exact(){
                        return Err(BridgeError::Envelope);
                    }
                    Ok(1)
                }
            }
        }
    }
}
/// No new claim, execution, diagnostic, grant or deletion. Safety: live
/// exclusive verified session and synchronous trusted host callbacks.
#[no_mangle]
pub unsafe extern "C" fn aegis_node_macos_session_recover_v1(session:*mut c_void,context:*mut c_void,
    call:Option<Call>,request:*const u8,n:usize)->i32{
    if session.is_null()||context.is_null()||request.is_null()||!(1..=4096).contains(&n){return -1;}
    let Some(call)=call else{return -1;};
    let s=unsafe{&*session.cast::<VerifiedMacSession>()};
    let raw=unsafe{std::slice::from_raw_parts(request,n)};
    match catch_unwind(AssertUnwindSafe(||recover_original(s,Host{context,call},raw))){
        Ok(Ok(v))=>v,_=>-1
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
    #[test]fn mac_installer_publication_orders_approval_and_preserves_partial_result(){
        use std::cell::Cell;
        let writes=Cell::new(0);
        let add=||{writes.set(writes.get()+1);true};
        assert!(publish_two(||false,||panic!("occupied"),||true,add,add).is_err());
        assert!(publish_two(||true,||false,||true,add,add).is_err());
        assert!(publish_two(||true,||true,||false,add,add).is_err());
        assert_eq!(writes.get(),0);
        assert_eq!(publish_two(||true,||true,||true,add,||false).unwrap(),2);
        assert_eq!(writes.get(),1);
        let checks=Cell::new(0);
        assert_eq!(publish_two(||true,||true,||{checks.set(checks.get()+1);checks.get()==1},
            add,||panic!("expired after first add")).unwrap(),2);
        assert_eq!(writes.get(),2);
        assert_eq!(publish_two(||true,||true,||true,add,add).unwrap(),0);
        assert_eq!(writes.get(),4);
    }
    #[test]fn mac_installer_null_and_invalid_selection_never_publish(){
        unsafe{
            assert_eq!(aegis_node_macos_install_v1(std::ptr::null_mut(),None,std::ptr::null(),0),-1);
        }
        assert!(serde_json::from_str::<InstallSelection>("{}").is_err());
    }
    #[test]fn mac_recovery_entry_never_chooses_new_claim_or_worker(){
        assert_eq!(receipt_route(1,false,0),RecoveryRoute::Blocked);
        assert_eq!(receipt_route(0,true,1),RecoveryRoute::Blocked);
        assert_eq!(receipt_route(0,false,2),RecoveryRoute::Blocked);
        assert_eq!(receipt_route(0,true,0),RecoveryRoute::Claim);
        assert_eq!(receipt_route(0,false,1),RecoveryRoute::Return);
        assert_eq!(receipt_route(0,false,0),RecoveryRoute::Nothing);
        assert!(recovery_selection(br#"{"store_dir":"/private/store","issue":"m","key":"original-key"}"#).is_some());
        assert!(recovery_selection(br#"{"store_dir":"/private/store","issue":"m","key":"original-key","retry":true}"#).is_none());
        assert_eq!(unsafe{aegis_node_macos_session_recover_v1(std::ptr::null_mut(),std::ptr::null_mut(),
            None,std::ptr::null(),0)},-1);
    }
    #[test]fn mac_return_receipt_matches_exact_original_spool_and_never_accepts_unknown(){
        use aegis_node_core::{Attempt,Scope,Budget,Candidate};
        use serde_json::json;
        let c=Candidate{attempt:Attempt{scope:Scope{mission:"m".into(),agent:"a".into(),node:"n".into(),
            lease:"l".into(),epoch:1,expires_at_ms:500},id:1,reservation:Budget{compute_units:20,ai_tokens:0}},
            artifact_sha256:[1;32],policy_revision:Some(1)};
        // Inject deterministic fixture hash only. Real Mac calls use SHA256
        // from the existing fixed-worker provider.
        let h=|b:&[u8]|if b==b"fixture"{[1;32]}else{[2;32]};
        let digest="01".repeat(32);let sha="02".repeat(32);let origin="https://hub.example";
        let raw=serde_json::to_vec(&json!({"version":1,"hub_origin":origin,"agent_handle":"test","candidate":{
            "issue_id":"m","agent_id":"a","lease_id":"l","policy_revision":1,"required":{"compute_units":20,
                "ai_tokens":0,"profile":"cpu_time_us_v1"},"content":"fixture","artifact_sha256":digest,
            "retry_key":"original-key","local_allowed":true}})).unwrap();
        let intent=serde_json::to_vec(&json!({"version":1,"candidate_sha256":sha,"retry_key":"original-key"})).unwrap();
        let mut receipt=json!({"version":1,"candidate_sha256":sha,"receipt":{"status":"SUBMITTED_FOR_REVIEW",
            "issue_id":"m","agent_id":"a","lease_id":"l","artifact_sha256":digest,"criteria_revision":1}});
        let check=|r:&serde_json::Value|check_return_records(&raw,&intent,&serde_json::to_vec(r).unwrap(),&c,origin,"test",h);
        assert!(check(&receipt));
        receipt["receipt"]["lease_id"]=json!("other");assert!(!check(&receipt));
        receipt["receipt"]["lease_id"]=json!("l");receipt["candidate_sha256"]=json!("00".repeat(32));assert!(!check(&receipt));
        receipt["candidate_sha256"]=json!(sha);receipt["receipt"]["status"]=json!("UNKNOWN");assert!(!check(&receipt));
        receipt["receipt"]["status"]=json!("SUBMITTED_FOR_REVIEW");
        assert!(!check_return_records(&raw,b"{}", &serde_json::to_vec(&receipt).unwrap(),&c,origin,"test",h));
        assert!(!check_return_records(&raw,&intent,&serde_json::to_vec(&receipt).unwrap(),&c,"https://wrong.example","test",h));
    }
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
        assert_eq!(unsafe{aegis_node_macos_session_preflight_v1(p,(&mut ctx as *mut u8).cast(),
            Some(no_call),raw.as_ptr(),raw.len())},-1);
        unsafe{aegis_node_macos_session_close_v1(p);}
    }
}

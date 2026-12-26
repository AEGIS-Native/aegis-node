//! Explicit loopback integration fixture only; no production credentials,
//! no arbitrary worker command and no real owner/AI workload.
#![cfg(unix)]
use aegis_node_connect_adapter::{ConnectSession,LocalAuthority,BridgeError,ReturnState};
use aegis_node_core::{Attempt,Budget,Scope};
use aegis_node_core::admission::{AdmissionGrant,Availability,Observation,Resources};
use aegis_node_core::device::{DeviceWindow,store::{DurableDevice,StoreError}};
use aegis_node_core::supervisor::{Supervisor,WorkerProvider,Started,Polled,Progress};
use aegis_node_core::connect_transport::ConnectTransport;
use std::{fs,path::PathBuf,process::{Child,Command,Stdio},time::{SystemTime,UNIX_EPOCH,Instant,Duration}};
use std::os::unix::fs::{MetadataExt,PermissionsExt};

const DIGEST:[u8;32]=[0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad];
/// Optional model-written artifact for a staged real-agent run: the owner
/// supplies the exact file and its SHA-256; the fixed worker only carries it.
fn artifact()->Option<(PathBuf,[u8;32],Vec<u8>)>{
    let p=PathBuf::from(std::env::var_os("NI11_TEST_ARTIFACT_FILE")?);
    let hex=std::env::var("NI11_TEST_ARTIFACT_SHA").expect("artifact file needs its sha256");
    assert!(hex.len()==64,"sha256 hex");
    let mut d=[0u8;32];for i in 0..32{d[i]=u8::from_str_radix(&hex[2*i..2*i+2],16).expect("hex");}
    let bytes=fs::read(&p).expect("artifact file");
    Some((p,d,bytes))
}
fn expected()->(Vec<u8>,[u8;32]){artifact().map(|(_,d,b)|(b,d)).unwrap_or((b"abc".to_vec(),DIGEST))}
fn e(s:&str)->String{std::env::var(s).expect("explicit isolated fixture input")}
fn now()->u64{SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis().try_into().unwrap()}
fn b(c:u64,a:u64)->Budget{Budget{compute_units:c,ai_tokens:a}}
struct Local{grant:AdmissionGrant,allow_reads:Option<u32>,reads:u32}
impl LocalAuthority for Local{
    fn now_ms(&mut self)->u64{now()}
    fn current(&mut self,_:&Attempt)->Option<AdmissionGrant>{
        self.reads+=1;
        let mut g=self.grant.clone();
        if let Some(n)=self.allow_reads.as_mut(){g.allowed=*n>0;*n=n.saturating_sub(1);}
        Some(g)
    }
}
#[test]fn fixed_worker(){
    if let Some(p)=std::env::var_os("NI11_ADAPTER_WORKER_OUT"){
        match std::env::var_os("NI11_TEST_ARTIFACT_FILE"){Some(a)=>{fs::write(p,fs::read(a).unwrap()).unwrap();}None=>{fs::write(p,b"abc").unwrap();}}
    }
}
struct Handle(Child);
impl Drop for Handle{fn drop(&mut self){let _=self.0.kill();let _=self.0.wait();}}
struct Worker{path:PathBuf,starts:u32}
impl WorkerProvider for Worker{
    type Handle=Handle;
    fn start(&mut self,_:&Attempt)->Started<Handle>{
        self.starts+=1;
        let mut cmd=Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact","fixed_worker"]).env_clear().env("NI11_ADAPTER_WORKER_OUT",&self.path);
        if let Some((p,_,_))=artifact(){cmd.env("NI11_TEST_ARTIFACT_FILE",p);}
        match cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn(){
            Ok(child)=>Started::Running(Handle(child)),Err(_)=>Started::NotStarted
        }
    }
    fn poll(&mut self,h:&mut Handle)->Polled{
        match h.0.try_wait(){
            Ok(None)=>Polled::Running,
            Ok(Some(s))=>{let (want,digest)=expected();Polled::Stopped((s.success()&&fs::read(&self.path).ok().as_deref()==Some(want.as_slice())).then_some(digest))},
            Err(_)=>Polled::Uncertain,
        }
    }
    fn stop(&mut self,h:&mut Handle)->bool{
        if h.0.try_wait().ok().flatten().is_some(){true}else{h.0.kill().is_ok()&&h.0.wait().is_ok()}
    }
}
fn session(dir:&PathBuf)->ConnectSession{
    let installed=fs::canonicalize(e("NI11_TEST_NODE_BIN")).unwrap();
    let m=fs::symlink_metadata(&installed).unwrap();
    let runtime=if m.mode()&0o022!=0||m.nlink()!=1{
        let p=dir.join("adapter-fixture-node-runtime");
        if !p.exists(){fs::copy(&installed,&p).unwrap();fs::set_permissions(&p,fs::Permissions::from_mode(0o700)).unwrap();}
        p
    }else{installed};
    let handle=e("NI11_TEST_HANDLE");
    let transport=ConnectTransport::new(runtime,PathBuf::from(e("NI11_TEST_CONNECT_FILE")),
        PathBuf::from(e("NI11_TEST_CREDENTIAL_FILE")),handle.clone(),Duration::from_secs(30)).unwrap();
    let transport=if std::env::var_os("NI11_TEST_PIN_ORIGIN").is_some(){
        transport.with_expected_origin(e("NI11_TEST_ORIGIN")).unwrap()
    }else{transport};
    ConnectSession::new(transport,handle,30_000).unwrap()
}

// Local process fixture: no network, no real credentials and no mission-selected command.
#[test]
fn completed_invalid_binding_stops_active_worker(){
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::atomic::{AtomicU64,Ordering};
    static SEQ:AtomicU64=AtomicU64::new(0);
    struct Temp(PathBuf);
    impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    for bad in ["exit 0","printf '\\377'","printf '{}'","printf '{}'; exit 9"]{
        let dir=std::env::temp_dir().join(format!("aegis-invalid-binding-{}-{}",std::process::id(),SEQ.fetch_add(1,Ordering::Relaxed)));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();let _guard=Temp(dir.clone());
        let spool=dir.join("spool");fs::DirBuilder::new().mode(0o700).create(&spool).unwrap();
        let script=dir.join("connect.sh");let credential=dir.join("fixture.json");
        fs::write(&credential,b"fixture-only").unwrap();fs::set_permissions(&credential,fs::Permissions::from_mode(0o600)).unwrap();
        let t=now();let expires=t+60_000;let required=b(30,10);
        let scope=Scope{mission:"issue-1".into(),agent:"agt_a".into(),node:"fixture-node".into(),lease:"lease_a".into(),epoch:1,expires_at_ms:expires};
        let a=Attempt{scope:scope.clone(),id:1,reservation:required};
        let good=serde_json::json!({"ok":true,"contract":1,"command":"execution-binding","as":"fixture-agent","data":{
            "issue_id":"issue-1","agent_id":"agt_a","lease_id":"lease_a","policy_revision":1,
            "required":{"compute_units":30,"ai_tokens":10},"checked_at":t,"expires_at":expires}});
        fs::write(&script,format!("printf '%s\\n' '{}'",good)).unwrap();
        let transport=ConnectTransport::new(fs::canonicalize("/bin/sh").unwrap(),script.clone(),credential,"fixture-agent".into(),Duration::from_secs(2)).unwrap();
        let connect=ConnectSession::new(transport,"fixture-agent".into(),30_000).unwrap();
        let mut local=Local{grant:AdmissionGrant{scope:scope.clone(),policy_revision:1,required,owner_limit:b(100,100),allowed:true,expires_at_ms:expires},allow_reads:None,reads:0};
        let sample=Some(Observation{availability:Availability::Available(100),observed_at_ms:t,expires_at_ms:expires});
        let resources=Resources{compute:sample,ai:sample};
        let w=DeviceWindow::new(scope.node.clone(),b(100,100),t,expires,10).unwrap();
        let mut store=DurableDevice::create(&spool,w).unwrap();store.register(scope,b(100,100),t).unwrap();
        let mut s=Supervisor::new(store,Worker{path:dir.join("result"),starts:0});
        assert_eq!(connect.step(&mut s,&a,1,resources,&mut local).unwrap(),Progress::Running);
        fs::write(&script,bad).unwrap();
        assert_eq!(connect.step(&mut s,&a,1,resources,&mut local).unwrap(),Progress::Interrupted);
        assert!(s.store().candidate(&a.scope.lease).unwrap().is_none());
        assert!(s.store().unresolved().is_empty());assert_eq!(s.store().remaining(),b(70,90));
    }
}

// Exercise the real bounded Connect child and durable spool, with a local
// shell peer only. A lost reply is not permission to send again. Reopening
// the store must recover the original ordered uses, not a new declaration.
#[test]
fn mc9_lost_return_recovers_exact_ordered_uses_after_reopen(){
    use aegis_node_core::device::store::ArtifactUse;
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::atomic::{AtomicU64,Ordering};
    static SEQ:AtomicU64=AtomicU64::new(0);
    struct Temp(PathBuf);
    impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    let dir=std::env::temp_dir().join(format!("aegis-mc9-return-{}-{}",std::process::id(),SEQ.fetch_add(1,Ordering::Relaxed)));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();let _guard=Temp(dir.clone());
    let spool=dir.join("spool");fs::DirBuilder::new().mode(0o700).create(&spool).unwrap();
    let script=dir.join("connect.sh");let credential=dir.join("fixture.json");
    fs::write(&credential,b"fixture-only").unwrap();fs::set_permissions(&credential,fs::Permissions::from_mode(0o600)).unwrap();
    let t=now();let expires=t+60_000;let required=b(30,10);
    let scope=Scope{mission:"issue-1".into(),agent:"agt_a".into(),node:"fixture-node".into(),lease:"lease_a".into(),epoch:1,expires_at_ms:expires};
    let a=Attempt{scope:scope.clone(),id:1,reservation:required};
    let binding=serde_json::json!({"ok":true,"contract":1,"command":"execution-binding","as":"fixture-agent","data":{
        "issue_id":"issue-1","agent_id":"agt_a","lease_id":"lease_a","policy_revision":1,
        "required":{"compute_units":30,"ai_tokens":10},"checked_at":t,"expires_at":expires}});
    // The send peer exits without a receipt, recording exactly one local
    // invocation. No network, provider login or actual submission occurs.
    let sent=dir.join("sent");
    // The real Connect journal publishes .intent before the mutation.
    // Emulate only its presence/permissions in this synthetic peer; the
    // journal's exact digest format is tested in Connect itself.
    fs::write(&script,format!("case \"$1\" in execution-binding) printf '%s\\n' '{}' ;; execution-return) shift; while [ \"$#\" -gt 0 ]; do if [ \"$1\" = --candidate-file ]; then shift; candidate=\"$1\"; break; fi; shift; done; test -n \"$candidate\" || exit 8; umask 077; (set -C; printf 'fixture intent\\n' > \"$candidate.intent\") || exit 8; printf 'sent\\n' >> '{}' ; exit 9 ;; *) exit 8 ;; esac",binding,sent.display())).unwrap();
    let transport=ConnectTransport::new(fs::canonicalize("/bin/sh").unwrap(),script.clone(),credential,"fixture-agent".into(),Duration::from_secs(2)).unwrap();
    let connect=ConnectSession::new(transport,"fixture-agent".into(),30_000).unwrap();
    let mut local=Local{grant:AdmissionGrant{scope:scope.clone(),policy_revision:1,required,owner_limit:b(100,100),allowed:true,expires_at_ms:expires},allow_reads:None,reads:0};
    let sample=Some(Observation{availability:Availability::Available(100),observed_at_ms:t,expires_at_ms:expires});
    let resources=Resources{compute:sample,ai:sample};
    let w=DeviceWindow::new(scope.node.clone(),b(100,100),t,expires,10).unwrap();
    let store=DurableDevice::create(&spool,w).unwrap();
    let output=dir.join("result");
    let mut supervisor=Supervisor::new(store,Worker{path:output.clone(),starts:0});
    assert_eq!(connect.step(&mut supervisor,&a,1,resources,&mut local).unwrap(),Progress::Running);
    let until=Instant::now()+Duration::from_secs(10);
    let c=loop{match connect.step(&mut supervisor,&a,1,resources,&mut local).unwrap(){
        Progress::Running=>{assert!(Instant::now()<until);std::thread::sleep(Duration::from_millis(10));}
        Progress::Candidate(c)=>break c,
        p=>panic!("unexpected fixture progress {:?}",p)
    }};
    drop(supervisor);
    let store=DurableDevice::open(&spool).unwrap();
    let content=fs::read_to_string(output).unwrap();
    let uses=vec![ArtifactUse{artifact_id:"part-a".into(),sha256:"ab".repeat(32)},
        ArtifactUse{artifact_id:"part-b".into(),sha256:"cd".repeat(32)}];
    assert!(connect.dispatch_with_uses(&store,&c,"https://example.invalid","mc9-fixture-key",&content,&uses,&mut local).is_err());
    assert_eq!(fs::read_to_string(&sent).unwrap(),"sent\n");
    let path=store.recovery_path(&c).unwrap().expect("durable send intent");
    let original=fs::read(&path).unwrap();
    let parsed:serde_json::Value=serde_json::from_slice(&original).unwrap();
    let refs=serde_json::json!([{"artifact_id":"part-a","sha256":"ab".repeat(32)},{"artifact_id":"part-b","sha256":"cd".repeat(32)}]);
    assert_eq!(parsed["candidate"]["uses"],refs);
    drop(store);
    let store=DurableDevice::open(&spool).unwrap();
    let c=store.candidate(&a.scope.lease).unwrap().unwrap();
    // Only the recovery verb is accepted by this peer.
    let set_recovery=|data:serde_json::Value|{
        let wire=serde_json::json!({"ok":true,"contract":1,"command":"execution-return","as":"fixture-agent","data":data});
        fs::write(&script,format!("test \"$1\" = execution-return && test \"$2\" = --recover || exit 8; printf '%s\\n' '{}'",wire)).unwrap();
    };
    set_recovery(serde_json::json!({"status":"UNKNOWN"}));
    assert_eq!(connect.recover_persisted(&store,&c).unwrap(),ReturnState::Unknown);
    let digest=c.artifact_sha256.iter().map(|x|format!("{x:02x}")).collect::<String>();
    let mut result=serde_json::json!({"status":"SUBMITTED_FOR_REVIEW","issue_id":"issue-1","agent_id":"agt_a","lease_id":"lease_a","artifact_sha256":digest,"criteria_revision":1,"uses":refs});
    result["uses"].as_array_mut().unwrap().swap(0,1);
    set_recovery(result.clone());
    assert!(connect.recover_persisted(&store,&c).is_err());
    result["uses"].as_array_mut().unwrap().swap(0,1);
    set_recovery(result);
    assert_eq!(connect.recover_persisted(&store,&c).unwrap(),ReturnState::SubmittedForReview);
    assert_eq!(fs::read(&path).unwrap(),original);
    assert_eq!(fs::read_to_string(&sent).unwrap(),"sent\n");
    assert_eq!(store.remaining(),b(70,90));
}

#[test]
#[ignore="explicit isolated loopback discovery/claim"]
fn discover_claim(){
    let dir=PathBuf::from(e("NI11_TEST_SPOOL"));
    let connect=session(&dir);
    let issue=e("NI11_TEST_ISSUE");let agent=e("NI11_TEST_AGENT");
    if std::env::var_os("NI11_TEST_PIN_ORIGIN").is_some(){
        let file=PathBuf::from(e("NI11_TEST_CREDENTIAL_FILE"));let old=fs::read_to_string(&file).unwrap();
        let mut changed:serde_json::Value=serde_json::from_str(&old).unwrap();
        changed["origin"]=serde_json::Value::String("http://127.0.0.1:1".into());
        fs::write(&file,serde_json::to_vec(&changed).unwrap()).unwrap();
        let denied=connect.discover(20,None);fs::write(&file,old).unwrap();
        assert!(matches!(denied,Err(BridgeError::Envelope)));println!("NI11_PINNED_ORIGIN_PASS");
    }
    let page=connect.discover(20,None).unwrap();
    let selected=page.opportunities.iter().find(|r|r.issue_id==issue).unwrap();
    assert_eq!(selected.required,b(30,10));assert_eq!(selected.policy_revision,1);
    let key_owned=std::env::var("NI11_TEST_CLAIM_KEY").unwrap_or_else(|_|"ni11-claim-fixture-001".into());let key=key_owned.as_str();
    assert!(connect.claim_selected(selected,&agent,key,|_|false).is_err());
    let receipt=if std::env::var_os("NI11_TEST_LOST_CLAIM").is_some(){
        use aegis_node_connect_adapter::ClaimReceipt;
        let origin=e("NI11_TEST_ORIGIN");
        assert!(connect.claim_selected_bound(selected,&agent,"http://127.0.0.1:1",key,|_|true).is_err());
        assert!(connect.claim_selected_bound(selected,"agt_wrong",&origin,key,|_|true).is_err());
        assert!(connect.recover_claim_bound(selected,"agt_wrong",&origin,key).is_err());
        assert_eq!(connect.recover_claim_bound(selected,&agent,&origin,key).unwrap(),ClaimReceipt::Unknown);
        assert!(connect.claim_selected_bound(selected,&agent,&origin,key,|o|o==selected).is_err());
        let recovered=match connect.recover_claim_bound(selected,&agent,&origin,key).unwrap(){ClaimReceipt::Claimed(r)=>r,ClaimReceipt::Unknown=>panic!("committed receipt missing")};
        assert_eq!(connect.recover_claim_bound(selected,&agent,&origin,key).unwrap(),ClaimReceipt::Claimed(recovered.clone()));
        println!("NI11_CLAIM_PRINCIPAL_PASS");
        println!("NI11_CLAIM_RECOVERY_PASS");recovered
    }else{connect.claim_selected(selected,&agent,key,|o|o==selected).unwrap()};
    assert_eq!(receipt.agent_id,agent);assert_eq!(receipt.issue_id,issue);
    assert!(receipt.expires_at_ms>now());
    println!("NI11_CLAIM_LEASE={}",receipt.lease_id);
}

#[test]
#[ignore="explicit isolated loopback test; no real agent or workload"]
fn adapter_cycle(){
    let dir=PathBuf::from(e("NI11_TEST_SPOOL"));
    let connect=session(&dir);
    let lease=e("NI11_TEST_LEASE");
    if let Some(p)=std::env::var_os("NI11_TEST_RECOVER_PATH"){
        let store=DurableDevice::open(&dir).unwrap();
        let c=store.candidate(&lease).unwrap().unwrap();
        assert_eq!(store.recovery_path(&c).unwrap(),Some(PathBuf::from(p)));
        assert_eq!(connect.recover_persisted(&store,&c).unwrap(),ReturnState::SubmittedForReview);
        println!("NI11_PERSISTED_RECOVERY_PASS");
        println!("NI11_TYPED_RECOVERY_PASS");
        return
    }
    let expires=e("NI11_TEST_EXPIRES").parse().unwrap();
    let revision=e("NI11_TEST_REVISION").parse().unwrap();
    let scope=Scope{mission:e("NI11_TEST_ISSUE"),agent:e("NI11_TEST_AGENT"),node:"fixture-node".into(),lease,epoch:1,expires_at_ms:expires};
    let required=b(30,10);
    let a=Attempt{scope:scope.clone(),id:1,reservation:required};
    let mut local=Local{grant:AdmissionGrant{scope:scope.clone(),policy_revision:revision,required,owner_limit:b(100,100),
        allowed:true,expires_at_ms:expires},allow_reads:None,reads:0};
    let t=now();
    let sample=Some(Observation{availability:Availability::Available(100),observed_at_ms:t,expires_at_ms:expires});
    let resources=Resources{compute:sample,ai:sample};
    let w=DeviceWindow::new(scope.node.clone(),b(100,100),t,expires,10).unwrap();
    let store=DurableDevice::create(&dir,w).unwrap();
    // Resident registration is inside the existing supervisor, after a
    // fresh authenticated Hub binding and independent local grant.
    assert!(store.phase(&a.scope.lease).is_none());
    let artifact=dir.join("adapter-worker.out");
    let mut s=Supervisor::new(store,Worker{path:artifact.clone(),starts:0});
    assert_eq!(connect.step(&mut s,&a,revision,resources,&mut local).unwrap(),Progress::Running);
    if std::env::var_os("NI11_TEST_TRANSIENT_POLL").is_some(){
        assert_eq!(connect.step(&mut s,&a,revision,resources,&mut local).unwrap(),Progress::Running);
        assert!(s.store().candidate(&a.scope.lease).unwrap().is_none());
        assert_eq!(s.store().remaining(),b(70,90));
        println!("NI11_TRANSIENT_POLL_PASS");
    }
    let until=Instant::now()+Duration::from_secs(10);
    let c=loop{
        match connect.step(&mut s,&a,revision,resources,&mut local).unwrap(){
            Progress::Running=>{assert!(Instant::now()<until);std::thread::sleep(Duration::from_millis(10));}
            Progress::Candidate(c)=>break c,
            p=>panic!("unexpected fixture progress {:?}",p)
        }
    };
    assert_eq!(s.store().remaining(),b(70,90));assert_eq!(c.artifact_sha256,expected().1);drop(s);
    let store=DurableDevice::open(&dir).unwrap();
    let content=fs::read_to_string(artifact).unwrap();assert_eq!(content.as_bytes(),expected().0.as_slice());
    let origin=e("NI11_TEST_ORIGIN");
    let retry_owned=std::env::var("NI11_TEST_RETRY_KEY").unwrap_or_else(|_|"ni11-cross-language-001".into());let retry=retry_owned.as_str();
    local.allow_reads=Some(1);
    assert!(matches!(connect.dispatch(&store,&c,&origin,retry,&content,&mut local),Err(BridgeError::Store(StoreError::ReturnDenied))));
    local.allow_reads=None;
    let path=dir.join(format!("return-{}-{}-{}.json",a.scope.lease,a.scope.epoch,a.id));
    let mut intent=path.as_os_str().to_os_string();intent.push(".intent");
    let intent=PathBuf::from(intent);
    assert!(path.is_file()&&!intent.exists());
    assert_eq!(connect.recover_persisted(&store,&c).unwrap(),ReturnState::Unknown);
    // Peer intentionally drops the HTTP response after the one mutation.
    let failed=connect.dispatch(&store,&c,&origin,retry,&content,&mut local);
    assert!(failed.is_err());assert!(intent.is_file());
    assert!(local.reads>=6);
    println!("NI11_GUARDED_DISPATCH_PASS");
    println!("NI11_TYPED_BINDING_PASS");
    println!("NI11_NATIVE_CANDIDATE={}",path.display());
}

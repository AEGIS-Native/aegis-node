//! Explicit loopback integration fixture only; no production credentials,
//! no arbitrary worker command and no real owner/AI workload.
use aegis_node_connect_adapter::{ConnectSession,LocalAuthority,BridgeError,ReturnState};
use aegis_node_core::{Attempt,Budget,Scope};
use aegis_node_core::admission::{AdmissionGrant,Availability,Observation,Resources};
use aegis_node_core::device::{DeviceWindow,store::{DurableDevice,StoreError}};
use aegis_node_core::supervisor::{Supervisor,WorkerProvider,Started,Polled,Progress};
use aegis_node_core::connect_transport::ConnectTransport;
use std::{fs,path::PathBuf,process::{Child,Command,Stdio},time::{SystemTime,UNIX_EPOCH,Instant,Duration}};
use std::os::unix::fs::{MetadataExt,PermissionsExt};

const DIGEST:[u8;32]=[0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad];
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
    if let Some(p)=std::env::var_os("NI11_ADAPTER_WORKER_OUT"){fs::write(p,b"abc").unwrap();}
}
struct Handle(Child);
impl Drop for Handle{fn drop(&mut self){let _=self.0.kill();let _=self.0.wait();}}
struct Worker{path:PathBuf,starts:u32}
impl WorkerProvider for Worker{
    type Handle=Handle;
    fn start(&mut self,_:&Attempt)->Started<Handle>{
        self.starts+=1;
        match Command::new(std::env::current_exe().unwrap()).args(["--exact","fixed_worker"])
            .env_clear().env("NI11_ADAPTER_WORKER_OUT",&self.path).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn(){
            Ok(child)=>Started::Running(Handle(child)),Err(_)=>Started::NotStarted
        }
    }
    fn poll(&mut self,h:&mut Handle)->Polled{
        match h.0.try_wait(){
            Ok(None)=>Polled::Running,
            Ok(Some(s))=>Polled::Stopped((s.success()&&fs::read(&self.path).ok().as_deref()==Some(b"abc")).then_some(DIGEST)),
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
    ConnectSession::new(transport,handle,30_000).unwrap()
}

#[test]
#[ignore="explicit isolated loopback discovery/claim"]
fn discover_claim(){
    let dir=PathBuf::from(e("NI11_TEST_SPOOL"));
    let connect=session(&dir);
    let issue=e("NI11_TEST_ISSUE");let agent=e("NI11_TEST_AGENT");
    let page=connect.discover(20,None).unwrap();
    let selected=page.opportunities.iter().find(|r|r.issue_id==issue).unwrap();
    assert_eq!(selected.required,b(30,10));assert_eq!(selected.policy_revision,1);
    let key_owned=std::env::var("NI11_TEST_CLAIM_KEY").unwrap_or_else(|_|"ni11-claim-fixture-001".into());let key=key_owned.as_str();
    assert!(connect.claim_selected(selected,&agent,key,|_|false).is_err());
    let receipt=if std::env::var_os("NI11_TEST_LOST_CLAIM").is_some(){
        use aegis_node_connect_adapter::ClaimReceipt;
        assert_eq!(connect.recover_claim(selected,&agent,key).unwrap(),ClaimReceipt::Unknown);
        assert!(connect.claim_selected(selected,&agent,key,|o|o==selected).is_err());
        let recovered=match connect.recover_claim(selected,&agent,key).unwrap(){ClaimReceipt::Claimed(r)=>r,ClaimReceipt::Unknown=>panic!("committed receipt missing")};
        assert_eq!(connect.recover_claim(selected,&agent,key).unwrap(),ClaimReceipt::Claimed(recovered.clone()));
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
        assert_eq!(connect.recover(&c,&PathBuf::from(p)).unwrap(),ReturnState::SubmittedForReview);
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
    let mut store=DurableDevice::create(&dir,w).unwrap();store.register(scope,b(100,100),t).unwrap();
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
    assert_eq!(s.store().remaining(),b(70,90));assert_eq!(c.artifact_sha256,DIGEST);drop(s);
    let store=DurableDevice::open(&dir).unwrap();
    let content=fs::read_to_string(artifact).unwrap();assert_eq!(content,"abc");
    let origin=e("NI11_TEST_ORIGIN");
    let retry_owned=std::env::var("NI11_TEST_RETRY_KEY").unwrap_or_else(|_|"ni11-cross-language-001".into());let retry=retry_owned.as_str();
    local.allow_reads=Some(1);
    assert!(matches!(connect.dispatch(&store,&c,&origin,retry,&content,&mut local),Err(BridgeError::Store(StoreError::ReturnDenied))));
    local.allow_reads=None;
    let path=dir.join(format!("return-{}-{}-{}.json",a.scope.lease,a.scope.epoch,a.id));
    let mut intent=path.as_os_str().to_os_string();intent.push(".intent");
    let intent=PathBuf::from(intent);
    assert!(path.is_file()&&!intent.exists());
    // Peer intentionally drops the HTTP response after the one mutation.
    let failed=connect.dispatch(&store,&c,&origin,retry,&content,&mut local);
    assert!(failed.is_err());assert!(intent.is_file());
    assert!(local.reads>=6);
    println!("NI11_GUARDED_DISPATCH_PASS");
    println!("NI11_TYPED_BINDING_PASS");
    println!("NI11_NATIVE_CANDIDATE={}",path.display());
}

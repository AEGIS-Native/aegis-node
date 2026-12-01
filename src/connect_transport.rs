//! Fixed-command Connect transport for the trusted owner runtime.
//! It does not authenticate JSON, mint a grant, spawn mission code, or
//! constitute a worker containment provider. Use the existing OS JSON
//! decoder and authenticated HubBinding validation on the returned envelope.
use std::{fs,io::{self,Read},path::{Path,PathBuf},process::{Command,Stdio,Child},sync::mpsc,thread,time::{Duration,Instant}};
use std::os::unix::fs::MetadataExt;

const MAX_OUTPUT:usize=64*1024;
const MAX_WAIT:Duration=Duration::from_secs(45);

#[derive(Debug,PartialEq,Eq)]
pub enum TransportError{Configuration,Unavailable,Uncertain,OutputLimit,InvalidEnvelope}
/// Raw bounded CLI envelope; even exit 0 is NOT proof of a current grant or
/// accepted contribution. The trusted caller must decode and validate it.
pub struct ConnectReply{pub exit:i32,pub envelope:String}
pub struct ConnectTransport{runtime:PathBuf,script:PathBuf,credential:PathBuf,handle:String,timeout:Duration,expected_origin:Option<String>}

fn trusted_file(p:&Path,private:bool)->bool{
    // These paths come from the owner runtime's trusted installation config.
    // Reject final symlinks, writable-by-other files and non-regular files.
    // Owner runtime is responsible for ancestor/installation trust.
    if !p.is_absolute(){return false}
    let Ok(m)=fs::symlink_metadata(p)else{return false};
    m.is_file()&&m.nlink()==1&&m.mode()&0o022==0&&(!private||m.mode()&0o077==0)
}
fn identifier(s:&str)->bool{
    !s.is_empty()&&s.len()<=256&&s.as_bytes()[0].is_ascii_alphanumeric()&&
    s.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'|b'.'|b':'))
}
fn stop(child:&mut Child){
    let _=child.kill();let _=child.wait();
}
impl ConnectTransport{
    /// Paths are explicit, never mission-selected, PATH-discovered, or shell
    /// commands. The installed Connect bundle must be verified by the owner
    /// (existing distribution SHA); this type does not verify its provenance.
    pub fn new(runtime:PathBuf,script:PathBuf,credential:PathBuf,handle:String,timeout:Duration)
        ->Result<Self,TransportError>{
        if !trusted_file(&runtime,false)||!trusted_file(&script,false)||!trusted_file(&credential,true)||
            !identifier(&handle)||timeout.is_zero()||timeout>MAX_WAIT{return Err(TransportError::Configuration)}
        Ok(Self{runtime,script,credential,handle,timeout,expected_origin:None})
    }
    /// Pin owner configuration for every subsequent command; never read the
    /// expected origin from the credential, mission, or discovered data.
    pub fn with_expected_origin(mut self,origin:String)->Result<Self,TransportError>{
        if origin.is_empty()||origin.len()>2048||origin.bytes().any(|b|b.is_ascii_control()||b.is_ascii_whitespace()){
            return Err(TransportError::Configuration)
        }
        self.expected_origin=Some(origin);Ok(self)
    }
    /// Bounded public resource declarations only. No execution permission.
    pub fn resources(&self,limit:u8,cursor:Option<&str>)->Result<ConnectReply,TransportError>{
        if !(1..=20).contains(&limit)||cursor.is_some_and(|s|!identifier(s)||s.len()<3||s.len()>64){return Err(TransportError::Configuration)}
        let n=limit.to_string();
        let mut args=vec!["resources","--limit",&n];
        if let Some(c)=cursor{args.extend(["--cursor",c]);}
        self.run_words(&args,None)
    }
    /// Explicit caller-authorized claim only. The caller must persist its
    /// selected mission and original key before calling; no automatic retry.
    pub fn claim(&self,issue_id:&str,key:&str)->Result<ConnectReply,TransportError>{
        if !identifier(issue_id)||!(8..=80).contains(&key.len())||!key.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-'){
            return Err(TransportError::Configuration)
        }
        if self.expected_origin.is_some(){return Err(TransportError::Configuration)}
        self.run_words(&["join",issue_id,"--key",key],None)
    }
    /// Read the original claim receipt; never invoke join again.
    pub fn claim_receipt(&self,issue_id:&str,key:&str)->Result<ConnectReply,TransportError>{
        if !identifier(issue_id)||!(8..=80).contains(&key.len())||!key.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-'){
            return Err(TransportError::Configuration)
        }
        if self.expected_origin.is_some(){return Err(TransportError::Configuration)}
        self.run_words(&["claim-receipt",issue_id,"--key",key],None)
    }
    /// Same Connect invocation checks origin and attested principal before action.
    /// The origin is an equality guard, not a destination override.
    pub fn claim_bound(&self,issue_id:&str,key:&str,agent:&str,origin:&str)->Result<ConnectReply,TransportError>{
        self.claim_guarded("join",issue_id,key,agent,origin)
    }
    pub fn claim_receipt_bound(&self,issue_id:&str,key:&str,agent:&str,origin:&str)->Result<ConnectReply,TransportError>{
        self.claim_guarded("claim-receipt",issue_id,key,agent,origin)
    }
    fn claim_guarded(&self,verb:&str,issue_id:&str,key:&str,agent:&str,origin:&str)->Result<ConnectReply,TransportError>{
        if !identifier(issue_id)||!identifier(agent)||!(8..=80).contains(&key.len())||!key.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-')||
            origin.is_empty()||origin.len()>2048||origin.bytes().any(|b|b.is_ascii_control()||b.is_ascii_whitespace()){
            return Err(TransportError::Configuration)
        }
        if self.expected_origin.as_deref().is_some_and(|p|p!=origin){return Err(TransportError::Configuration)}
        self.run_words(&[verb,issue_id,"--key",key,"--expected-agent",agent,"--expected-origin",origin],None)
    }
    pub fn binding(&self,issue_id:&str)->Result<ConnectReply,TransportError>{
        if !identifier(issue_id){return Err(TransportError::Configuration)}
        self.run("execution-binding",Some(issue_id),None,false)
    }
    /// Cap a read-only poll by the caller's original active-worker deadline.
    pub fn binding_within(&self,issue_id:&str,remaining:Duration)->Result<ConnectReply,TransportError>{
        if !identifier(issue_id)||remaining.is_zero(){return Err(TransportError::Configuration)}
        self.run_words_within(&["execution-binding",issue_id],None,remaining.min(self.timeout))
    }
    /// Invoke only from DurableDevice::dispatch_return with live local grant.
    pub fn submit(&self,candidate:&Path)->Result<ConnectReply,TransportError>{
        self.run("execution-return",None,Some(candidate),false)
    }
    /// Read-only after uncertainty, including expired local execution grants.
    pub fn recover(&self,candidate:&Path)->Result<ConnectReply,TransportError>{
        self.run("execution-return",None,Some(candidate),true)
    }
    fn run(&self,verb:&str,issue:Option<&str>,candidate:Option<&Path>,recover:bool)->Result<ConnectReply,TransportError>{
        let mut words=vec![verb];
        if let Some(i)=issue{words.push(i);}
        if recover{words.push("--recover");}
        self.run_words(&words,candidate)
    }
    fn run_words(&self,words:&[&str],candidate:Option<&Path>)->Result<ConnectReply,TransportError>{
        self.run_words_within(words,candidate,self.timeout)
    }
    fn run_words_within(&self,words:&[&str],candidate:Option<&Path>,timeout:Duration)->Result<ConnectReply,TransportError>{
        if !trusted_file(&self.runtime,false)||!trusted_file(&self.script,false)||
            !trusted_file(&self.credential,true)||candidate.is_some_and(|p|!trusted_file(p,true)){
            return Err(TransportError::Configuration)
        }
        let mut cmd=Command::new(&self.runtime);
        cmd.arg(&self.script).args(words);
        if let Some(origin)=self.expected_origin.as_deref(){
            if matches!(words.first().copied(),Some("resources"|"execution-binding"|"execution-return")){
                cmd.args(["--expected-origin",origin]);
            }
        }
        if let Some(p)=candidate{cmd.arg("--candidate-file").arg(p);}
        // Credential contents are never arguments, environment or output.
        // No inherited NODE_OPTIONS, proxy config, PATH, or other secrets.
        cmd.args(["--as",&self.handle,"--credential-file"]).arg(&self.credential)
            .env_clear().stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
        let deadline=Instant::now()+timeout;
        let mut child=cmd.spawn().map_err(|_|TransportError::Unavailable)?;
        let Some(stdout)=child.stdout.take()else{stop(&mut child);return Err(TransportError::Uncertain)};
        let (tx,rx)=mpsc::sync_channel(1);
        // Drain the pipe concurrently, bounded to MAX_OUTPUT+1. The only
        // executable is trusted Connect (not a user/mission worker). The
        // reader is not joined on uncertainty, so an inherited open pipe
        // cannot extend this call's deadline.
        let reader=thread::Builder::new().spawn(move||{
            let mut bytes=Vec::new();
            let result=stdout.take((MAX_OUTPUT+1) as u64).read_to_end(&mut bytes).map(|_|bytes);
            let _=tx.send(result);
        });
        if reader.is_err(){stop(&mut child);return Err(TransportError::Uncertain)}
        let mut result:Option<io::Result<Vec<u8>>>=None;let mut status=None;
        loop{
            if result.is_none(){
                match rx.try_recv(){Ok(v)=>result=Some(v),Err(mpsc::TryRecvError::Empty)=>{},
                    Err(_)=>{stop(&mut child);return Err(TransportError::Uncertain)}}
            }
            if matches!(&result,Some(Ok(v)) if v.len()>MAX_OUTPUT){
                stop(&mut child);return Err(TransportError::OutputLimit)
            }
            if matches!(&result,Some(Err(_))){stop(&mut child);return Err(TransportError::Uncertain)}
            if status.is_none(){
                match child.try_wait(){Ok(s)=>status=s,Err(_)=>{stop(&mut child);return Err(TransportError::Uncertain)}}
            }
            if status.is_some()&&result.is_some(){break}
            if Instant::now()>=deadline{stop(&mut child);return Err(TransportError::Uncertain)}
            thread::sleep(Duration::from_millis(5).min(deadline.saturating_duration_since(Instant::now())));
        }
        let exit=status.and_then(|s|s.code()).ok_or(TransportError::Uncertain)?;
        // A completed process with unusable output is a protocol failure,
        // not evidence of a transient read outage. Actual I/O and deadline
        // uncertainty above retain their distinct classification.
        let envelope=String::from_utf8(result.unwrap().map_err(|_|TransportError::Uncertain)?)
            .map_err(|_|TransportError::InvalidEnvelope)?;
        if envelope.trim().is_empty()||!(0..=3).contains(&exit){return Err(TransportError::InvalidEnvelope)}
        Ok(ConnectReply{exit,envelope})
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use std::os::unix::fs::{DirBuilderExt,PermissionsExt};
    use std::sync::atomic::{AtomicU64,Ordering};
    static SEQ:AtomicU64=AtomicU64::new(0);
    struct Temp(PathBuf);
    impl Temp{fn new()->Self{let p=std::env::temp_dir().join(format!("aegis-connect-{}-{}",std::process::id(),SEQ.fetch_add(1,Ordering::Relaxed)));
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();Self(p)}}
    impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    // Fixed test-only interpreter; never an arbitrary production command.
    fn fixture(t:&Temp,body:&str,timeout:Duration)->ConnectTransport{
        let script=t.0.join("fixture.sh");let credential=t.0.join("fixture.json");
        fs::write(&script,body).unwrap();fs::write(&credential,b"fixture-only").unwrap();
        fs::set_permissions(&credential,fs::Permissions::from_mode(0o600)).unwrap();
        ConnectTransport::new(fs::canonicalize("/bin/sh").unwrap(),script,credential,"fixture-agent".into(),timeout).unwrap()
    }
    #[test]fn fixed_arguments_no_env_and_private_input(){
        let t=Temp::new();
        let c=fixture(&t,"[ \"$1\" = execution-binding ] && [ \"$2\" = issue-1 ] && [ \"$3\" = --as ] && [ \"$4\" = fixture-agent ] && [ \"$5\" = --credential-file ] && [ -z \"$NODE_OPTIONS\" ] && printf '{\"ok\":true}\\n'",Duration::from_secs(2));
        let answer=c.binding("issue-1").unwrap();assert_eq!(answer.exit,0);
        assert_eq!(answer.envelope,"{\"ok\":true}\n");
        assert!(matches!(c.binding("--as"),Err(TransportError::Configuration)));
        fs::set_permissions(&c.credential,fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(c.binding("issue-1"),Err(TransportError::Configuration)));
    }
    #[test]fn completed_invalid_output_is_not_uncertain(){
        for body in ["exit 0","printf '  \\n'","printf '\\377'","printf '{}'; exit 9"]{
            let t=Temp::new();let c=fixture(&t,body,Duration::from_secs(2));
            assert!(matches!(c.binding("issue-1"),Err(TransportError::InvalidEnvelope)));
        }
    }
    #[test]fn bounded_timeout_and_output(){
        let t=Temp::new();
        let c=fixture(&t,"while :; do :; done",Duration::from_millis(40));
        assert!(matches!(c.binding("issue-1"),Err(TransportError::Uncertain)));
        let t=Temp::new();
        let c=fixture(&t,"i=0; while [ \"$i\" -lt 8193 ]; do printf '12345678'; i=$((i+1)); done",Duration::from_secs(2));
        assert!(matches!(c.binding("issue-1"),Err(TransportError::OutputLimit)));
    }
}

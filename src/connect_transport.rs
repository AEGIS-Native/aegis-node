//! Fixed-command Connect transport for the trusted owner runtime.
//! It does not authenticate JSON, mint a grant, spawn mission code, or
//! constitute a worker containment provider. Use the existing OS JSON
//! decoder and authenticated HubBinding validation on the returned envelope.
use std::{fs,io::{self,Read},path::{Path,PathBuf},process::{Command,Stdio,Child},thread,time::{Duration,Instant}};
use std::os::{fd::OwnedFd,unix::{fs::MetadataExt,net::UnixStream}};

const MAX_OUTPUT:usize=64*1024;
const MAX_WAIT:Duration=Duration::from_secs(45);

#[derive(Debug,PartialEq,Eq)]
pub enum TransportError{Configuration,Unavailable,Uncertain,OutputLimit,InvalidEnvelope}
/// Raw bounded CLI envelope; even exit 0 is NOT proof of a current grant or
/// accepted contribution. The trusted caller must decode and validate it.
pub struct ConnectReply{pub exit:i32,pub envelope:String}
pub struct ConnectTransport{runtime:PathBuf,script:PathBuf,credential:PathBuf,handle:String,timeout:Duration,expected_origin:Option<String>,attempt_observer:Option<fn(&str)>,repository_proof_enabled:bool}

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
        Ok(Self{runtime,script,credential,handle,timeout,expected_origin:None,attempt_observer:None,repository_proof_enabled:false})
    }
    /// Optional trusted host telemetry. Called once per attempted fixed-command
    /// spawn, after configuration checks. Not an HTTP count or a receipt:
    /// a child can fail before talking to the Hub or perform several requests.
    /// The callback receives only the fixed verb, never arguments, IDs, paths,
    /// credentials, envelopes or mission text. Default behavior is unchanged.
    pub fn with_attempt_observer(mut self,observe:fn(&str))->Self{
        self.attempt_observer=Some(observe);self
    }
    /// Pin owner configuration for every subsequent command; never read the
    /// expected origin from the credential, mission, or discovered data.
    pub fn with_expected_origin(mut self,origin:String)->Result<Self,TransportError>{
        if origin.is_empty()||origin.len()>2048||origin.bytes().any(|b|b.is_ascii_control()||b.is_ascii_whitespace()){
            return Err(TransportError::Configuration)
        }
        self.expected_origin=Some(origin);Ok(self)
    }
    /// Compare only against the trusted host pin; no authority or fallback.
    pub fn receipt_origin_matches(&self,origin:&str)->bool{self.expected_origin.as_deref()==Some(origin)}
    /// Bounded public resource declarations only. No execution permission.
    pub fn resources(&self,limit:u8,cursor:Option<&str>)->Result<ConnectReply,TransportError>{
        if !(1..=20).contains(&limit)||cursor.is_some_and(|s|!identifier(s)||s.len()<3||s.len()>64){return Err(TransportError::Configuration)}
        let n=limit.to_string();
        let mut args=vec!["resources","--limit",&n];
        if let Some(c)=cursor{args.extend(["--cursor",c]);}
        self.run_words(&args,None)
    }
    /// Exact owner-pinned issue read, using the existing private-visible
    /// contract.get path. Both guards must be checked in the same CLI
    /// process before the read; no public-index scan or new grant.
    pub fn cpu_time_brief_bound(&self,issue_id:&str,agent:&str,origin:&str)->Result<ConnectReply,TransportError>{
        if !identifier(issue_id)||!identifier(agent)||self.expected_origin.as_deref()!=Some(origin){
            return Err(TransportError::Configuration);
        }
        self.run_words(&["issue",issue_id,"--brief","--expected-agent",agent,"--expected-origin",origin],None)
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
        self.claim_guarded("join",issue_id,key,agent,origin,None)
    }
    pub fn claim_receipt_bound(&self,issue_id:&str,key:&str,agent:&str,origin:&str)->Result<ConnectReply,TransportError>{
        self.claim_guarded("claim-receipt",issue_id,key,agent,origin,None)
    }
    /// Explicit typed CPU-time claim/receipt transport only. As with the
    /// existing claim methods, caller must persist the exact profile,
    /// selection and retry key before mutation. Never auto-retry.
    pub fn claim_cpu_time_bound(&self,issue_id:&str,key:&str,agent:&str,origin:&str)->Result<ConnectReply,TransportError>{
        self.claim_guarded("join",issue_id,key,agent,origin,Some(crate::admission::CPU_TIME_US_V1))
    }
    pub fn claim_cpu_time_receipt_bound(&self,issue_id:&str,key:&str,agent:&str,origin:&str)->Result<ConnectReply,TransportError>{
        self.claim_guarded("claim-receipt",issue_id,key,agent,origin,Some(crate::admission::CPU_TIME_US_V1))
    }
    fn claim_guarded(&self,verb:&str,issue_id:&str,key:&str,agent:&str,origin:&str,profile:Option<&str>)->Result<ConnectReply,TransportError>{
        if !identifier(issue_id)||!identifier(agent)||!(8..=80).contains(&key.len())||!key.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-')||
            origin.is_empty()||origin.len()>2048||origin.bytes().any(|b|b.is_ascii_control()||b.is_ascii_whitespace()){
            return Err(TransportError::Configuration)
        }
        if self.expected_origin.as_deref().is_some_and(|p|p!=origin){return Err(TransportError::Configuration)}
        let mut words=vec![verb,issue_id,"--key",key,"--expected-agent",agent,"--expected-origin",origin];
        if let Some(p)=profile{words.extend(["--resource-profile",p]);}
        self.run_words(&words,None)
    }
    pub fn binding(&self,issue_id:&str)->Result<ConnectReply,TransportError>{
        if !identifier(issue_id){return Err(TransportError::Configuration)}
        self.run("execution-binding",Some(issue_id),None,false)
    }
    /// Read the exact approved repository plan via the existing pinned CLI.
    /// This is a read, not a grant or a fallback to ordinary execution-binding.
    pub fn repository_plan(&self,issue_id:&str,remaining:Duration)->Result<ConnectReply,TransportError>{
        if !identifier(issue_id)||remaining.is_zero()||
            !self.expected_origin.as_deref().is_some_and(|o|o.starts_with("https://")){
            return Err(TransportError::Configuration);
        }
        self.run_words_within(&["execution-binding",issue_id,"--repository-plan"],None,remaining.min(self.timeout))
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
    /// Explicit trusted installer opt-in, only after verifying the installed
    /// Connect bundle supports the coordinated current repository contract.
    /// Never discover this capability from a mission, response or credential.
    /// This flag is not a Hub grant; the existing owner runtime must compose
    /// it only when the independently measured verifier is enabled.
    pub fn with_current_repository_proof(mut self)->Result<Self,TransportError>{
        if !self.expected_origin.as_deref().is_some_and(|o|o.starts_with("https://")){
            return Err(TransportError::Configuration);
        }
        self.repository_proof_enabled=true;Ok(self)
    }
    pub fn repository_proof_supported(&self)->bool{
        self.repository_proof_enabled&&self.expected_origin.is_some()
    }
    /// Same execution-return journal, distinct current proof flag. No proof
    /// on argv/env, no recovery flag and no fallback to unsigned submit.
    /// The installed CLI must independently validate the proof, exact spool,
    /// current authority and receipt; an unsupported CLI must refuse.
    pub fn submit_repository_attested(&self,candidate:&Path,proof:&[u8])->Result<ConnectReply,TransportError>{
        if !self.repository_proof_supported()||proof.is_empty()||proof.len()>512{
            return Err(TransportError::Configuration);
        }
        self.run_words_with_input(&["execution-return","--repository-proof-stdin"],Some(candidate),self.timeout,Some(proof))
    }
    /// Read-only after uncertainty, including expired local execution grants.
    pub fn recover(&self,candidate:&Path)->Result<ConnectReply,TransportError>{
        self.run("execution-return",None,Some(candidate),true)
    }
    /// Explicit proof read; original spool is never rewritten. Proof bytes
    /// travel only on a bounded private inherited descriptor, not argv/env.
    pub fn recover_attested(&self,candidate:&Path,proof:&[u8])->Result<ConnectReply,TransportError>{
        if self.expected_origin.is_none()||proof.is_empty()||proof.len()>512{return Err(TransportError::Configuration);}
        self.run_words_with_input(&["execution-return","--recover","--node-proof-stdin"],Some(candidate),self.timeout,Some(proof))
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
        self.run_words_with_input(words,candidate,timeout,None)
    }
    fn run_words_with_input(&self,words:&[&str],candidate:Option<&Path>,timeout:Duration,input:Option<&[u8]>)->Result<ConnectReply,TransportError>{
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
        // Reuse the OS runner's single-owner, nonblocking read pattern.
        // UnixStream gives us a standard-library nonblocking endpoint
        // without a new crate or a detached reader. The child still has
        // ordinary blocking stdout. No socket is bound or exposed remotely.
        let (mut output,writer)=UnixStream::pair().map_err(|_|TransportError::Unavailable)?;
        output.set_nonblocking(true).map_err(|_|TransportError::Unavailable)?;
        let stdout_fd:OwnedFd=writer.into();
        let stdin=if let Some(bytes)=input{
            use std::io::Write;
            if bytes.is_empty()||bytes.len()>512{return Err(TransportError::Configuration);}
            let (reader,mut writer)=UnixStream::pair().map_err(|_|TransportError::Unavailable)?;
            writer.set_nonblocking(true).map_err(|_|TransportError::Unavailable)?;
            writer.write_all(bytes).map_err(|_|TransportError::Unavailable)?;
            drop(writer);
            let fd:OwnedFd=reader.into();Stdio::from(fd)
        }else{Stdio::null()};
        cmd.args(["--as",&self.handle,"--credential-file"]).arg(&self.credential)
            .env_clear().stdin(stdin).stdout(Stdio::from(stdout_fd)).stderr(Stdio::null());
        let deadline=Instant::now()+timeout;
        if let Some(observe)=self.attempt_observer{
            // All words originate in the private fixed-command builders above.
            if let Some(verb)=words.first(){observe(verb);}
        }
        let mut child=cmd.spawn().map_err(|_|TransportError::Unavailable)?;
        // Command can retain the writer descriptor for another spawn.
        // Drop it now, otherwise successful replies never reach EOF.
        drop(cmd);
        let mut bytes=Vec::new();let mut status=None;let mut eof=false;
        let mut block=[0u8;8192];
        loop{
            if Instant::now()>=deadline{stop(&mut child);return Err(TransportError::Uncertain)}
            let mut progress=false;
            if !eof{
                // Read at most one byte past the cap, including when
                // exactly MAX_OUTPUT has arrived but EOF has not.
                let limit=(MAX_OUTPUT+1-bytes.len()).min(block.len());
                match output.read(&mut block[..limit]){
                    Ok(0)=>{eof=true;progress=true;}
                    Ok(n)=>{
                        if n>MAX_OUTPUT-bytes.len(){stop(&mut child);return Err(TransportError::OutputLimit)}
                        bytes.extend_from_slice(&block[..n]);progress=true;
                    }
                    Err(e) if matches!(e.kind(),io::ErrorKind::WouldBlock|io::ErrorKind::Interrupted)=>{},
                    Err(_)=>{stop(&mut child);return Err(TransportError::Uncertain)}
                }
            }
            if status.is_none(){
                match child.try_wait(){Ok(s)=>status=s,Err(_)=>{stop(&mut child);return Err(TransportError::Uncertain)}}
            }
            if status.is_some()&&eof{break}
            if !progress{thread::sleep(Duration::from_millis(5).min(deadline.saturating_duration_since(Instant::now())));}
        }
        let exit=status.and_then(|s|s.code()).ok_or(TransportError::Uncertain)?;
        // Only a completed child AND EOF can supply the envelope. If a
        // descendant inherits stdout, we close our endpoint at the same
        // deadline rather than leave an orphan reader. Direct-child kill
        // and reap semantics remain unchanged (not a process-tree sandbox).
        let envelope=String::from_utf8(bytes).map_err(|_|TransportError::InvalidEnvelope)?;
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
    #[test]fn repository_plan_read_is_pinned_and_fixed(){
        let t=Temp::new();
        let c=fixture(&t,r#"[ "$#" -eq 9 ] &&
[ "$1" = execution-binding ] && [ "$2" = issue-1 ] &&
[ "$3" = --repository-plan ] && [ "$4" = --expected-origin ] &&
[ "$5" = https://hub.example ] && [ "$6" = --as ] &&
[ "$7" = fixture-agent ] && [ "$8" = --credential-file ] &&
[ -f "$9" ] && printf '{}'"#,Duration::from_secs(2));
        assert!(matches!(c.repository_plan("issue-1",Duration::from_secs(1)),Err(TransportError::Configuration)));
        let c=c.with_expected_origin("https://hub.example".into()).unwrap();
        assert_eq!(c.repository_plan("issue-1",Duration::from_secs(1)).unwrap().exit,0);
        assert!(matches!(c.repository_plan("--as",Duration::from_secs(1)),Err(TransportError::Configuration)));
        assert!(matches!(c.repository_plan("issue-1",Duration::ZERO),Err(TransportError::Configuration)));
    }
    #[test]fn exact_cpu_brief_is_read_only_and_bound(){
        let t=Temp::new();
        let c=fixture(&t,r#"[ "$1" = issue ] && [ "$2" = private-1 ] &&
[ "$3" = --brief ] && [ "$4" = --expected-agent ] && [ "$5" = agt_a ] &&
[ "$6" = --expected-origin ] && [ "$7" = https://hub.example ] &&
[ "$8" = --as ] && printf '{}'"#,Duration::from_secs(2))
            .with_expected_origin("https://hub.example".into()).unwrap();
        assert_eq!(c.cpu_time_brief_bound("private-1","agt_a","https://hub.example").unwrap().exit,0);
        assert!(matches!(c.cpu_time_brief_bound("private-1","agt_a","https://other.example"),Err(TransportError::Configuration)));
        assert!(matches!(c.cpu_time_brief_bound("--as","agt_a","https://hub.example"),Err(TransportError::Configuration)));
    }
    #[test]fn cpu_profile_transport_keeps_origin_agent_key_and_fixed_profile(){
        let t=Temp::new();
        let c=fixture(&t,r#"case "$1" in join|claim-receipt) ;; *) exit 2;; esac
[ "$2" = issue-1 ] && [ "$3" = --key ] && [ "$4" = claim-key-01 ] &&
[ "$5" = --expected-agent ] && [ "$6" = agt_a ] &&
[ "$7" = --expected-origin ] && [ "$8" = https://hub.example ] &&
[ "$9" = --resource-profile ] && [ "${10}" = cpu_time_us_v1 ] && printf '{}'"#,Duration::from_secs(2))
            .with_expected_origin("https://hub.example".into()).unwrap();
        assert_eq!(c.claim_cpu_time_bound("issue-1","claim-key-01","agt_a","https://hub.example").unwrap().exit,0);
        assert_eq!(c.claim_cpu_time_receipt_bound("issue-1","claim-key-01","agt_a","https://hub.example").unwrap().exit,0);
        assert!(matches!(c.claim_cpu_time_bound("issue-1","claim-key-01","agt_a","https://other.example"),Err(TransportError::Configuration)));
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
    #[test]fn attested_recovery_requires_origin_and_bounded_private_stdin(){
        let t=Temp::new();
        let c=fixture(&t,r#"[ "$#" -eq 11 ] &&
[ "$1" = execution-return ] && [ "$2" = --recover ] &&
[ "$3" = --node-proof-stdin ] && [ "$4" = --expected-origin ] &&
[ "$5" = https://hub.example ] && [ "$6" = --candidate-file ] &&
[ -f "$7" ] && [ "$8" = --as ] && [ "$9" = fixture-agent ] &&
[ "${10}" = --credential-file ] && [ -f "${11}" ] &&
[ -z "$NODE_OPTIONS" ] &&
case "$* $(/usr/bin/env)" in *synthetic-proof-marker*) exit 9;; *) ;; esac &&
[ "$(/bin/cat)" = synthetic-proof-marker ] && printf '{}'"#,Duration::from_secs(2));
        let p=t.0.join("candidate.json");
        fs::write(&p,b"fixture").unwrap();
        fs::set_permissions(&p,fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(c.recover_attested(&p,b"synthetic-proof-marker"),Err(TransportError::Configuration)));
        let c=c.with_expected_origin("https://hub.example".into()).unwrap();
        for invalid in [&[][..],&[1u8;513][..]]{
            assert!(matches!(c.recover_attested(&p,invalid),Err(TransportError::Configuration)));
        }
        let answer=c.recover_attested(&p,b"synthetic-proof-marker").unwrap();
        assert_eq!(answer.exit,0);assert_eq!(answer.envelope,"{}");
    }
    #[test]fn current_repository_proof_is_opt_in_and_private_fixed_command(){
        let t=Temp::new();
        let c=fixture(&t,r#"[ "$#" -eq 10 ] &&
[ "$1" = execution-return ] && [ "$2" = --repository-proof-stdin ] &&
[ "$3" = --expected-origin ] && [ "$4" = https://hub.example ] &&
[ "$5" = --candidate-file ] && [ -f "$6" ] &&
[ "$7" = --as ] && [ "$8" = fixture-agent ] &&
[ "$9" = --credential-file ] && [ -f "${10}" ] &&
case "$* $(/usr/bin/env)" in *synthetic-current-proof*) exit 9;; *) ;; esac &&
[ "$(/bin/cat)" = synthetic-current-proof ] && printf '{}'"#,Duration::from_secs(2));
        let p=t.0.join("candidate.json");
        fs::write(&p,b"fixture").unwrap();
        fs::set_permissions(&p,fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!c.repository_proof_supported());
        assert!(matches!(c.submit_repository_attested(&p,b"synthetic-current-proof"),Err(TransportError::Configuration)));
        let c=c.with_expected_origin("https://hub.example".into()).unwrap();
        assert!(!c.repository_proof_supported());
        let c=c.with_current_repository_proof().unwrap();
        assert!(c.repository_proof_supported());
        for invalid in [&[][..],&[1u8;513][..]]{
            assert!(matches!(c.submit_repository_attested(&p,invalid),Err(TransportError::Configuration)));
        }
        let answer=c.submit_repository_attested(&p,b"synthetic-current-proof").unwrap();
        assert_eq!(answer.exit,0);assert_eq!(answer.envelope,"{}");
    }
    #[test]fn observer_counts_attempts_only_after_preflight_and_never_receives_arguments(){
        static SEEN:AtomicU64=AtomicU64::new(0);
        fn observed(verb:&str){
            assert_eq!(verb,"execution-binding");
            SEEN.fetch_add(1,Ordering::Relaxed);
        }
        let t=Temp::new();
        let c=fixture(&t,"printf '{}'",Duration::from_secs(2)).with_attempt_observer(observed);
        assert!(matches!(c.binding("--as"),Err(TransportError::Configuration)));
        assert_eq!(SEEN.load(Ordering::Relaxed),0);
        assert_eq!(c.binding("issue-1").unwrap().envelope,"{}");
        assert_eq!(SEEN.load(Ordering::Relaxed),1);
        fs::set_permissions(&c.credential,fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(c.binding("issue-2"),Err(TransportError::Configuration)));
        assert_eq!(SEEN.load(Ordering::Relaxed),1);
        fs::set_permissions(&c.credential,fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&c.script,"exit 9").unwrap();
        assert!(matches!(c.binding("issue-2"),Err(TransportError::InvalidEnvelope)));
        assert_eq!(SEEN.load(Ordering::Relaxed),2);
    }
    #[test]fn completed_invalid_output_is_not_uncertain(){
        for body in ["exit 0","printf '  \\n'","printf '\\377'","printf '{}'; exit 9"]{
            let t=Temp::new();let c=fixture(&t,body,Duration::from_secs(2));
            assert!(matches!(c.binding("issue-1"),Err(TransportError::InvalidEnvelope)));
        }
    }
    #[test]fn inherited_stdout_does_not_turn_partial_reply_into_success(){
        let t=Temp::new();
        // A bounded child of the shell holds stdout after its parent exits.
        // It exits independently; this is not an attempt to kill other PIDs.
        let c=fixture(&t,"printf '{}'; (/bin/sleep 0.4) & exit 0",Duration::from_millis(80));
        assert!(matches!(c.binding("issue-1"),Err(TransportError::Uncertain)));
        // A later unrelated invocation still completes normally.
        let t=Temp::new();let c=fixture(&t,"printf '{}'",Duration::from_secs(2));
        assert_eq!(c.binding("issue-1").unwrap().envelope,"{}");
    }
    #[test]fn exact_output_cap_is_accepted_only_on_eof(){
        let t=Temp::new();
        let c=fixture(&t,"i=0; while [ \"$i\" -lt 8192 ]; do printf '12345678'; i=$((i+1)); done",Duration::from_secs(3));
        assert_eq!(c.binding("issue-1").unwrap().envelope.len(),MAX_OUTPUT);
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

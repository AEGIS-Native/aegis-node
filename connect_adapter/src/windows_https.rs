//! Internal Windows OAuth and node-status HTTPS transport. No generic URL
//! or credential export API; one application-level POST to the configured Hub origin
//! (windows_origin). Default Windows certificate/hostname verification is retained.
//! No actual network call in fixtures, no production activation.
use crate::windows_loopback::encode;
use crate::windows_pairing::CLIENT;
use crate::windows_origin::{pinned,origin_pin};
const FIELDS:[&str;7]=["grant_type","client_id","code","redirect_uri","code_verifier","device_issued_at","device_signature"];
struct Body(Vec<u8>);
impl Drop for Body{fn drop(&mut self){for b in &mut self.0{unsafe{std::ptr::write_volatile(b,0);}}}}
fn form(origin:&str,fields:&[(&str,&str)])->Result<Body,()>{
    if !pinned(origin)||fields.len()!=FIELDS.len()||
        !fields.iter().zip(FIELDS).all(|((k,v),expected)|*k==expected&&!v.is_empty()&&v.len()<=512&&!v.chars().any(char::is_control))||
        fields[0].1!="authorization_code"||fields[1].1!=CLIENT{return Err(());}
    let mut out=Body(Vec::new());
    for (i,(k,v)) in fields.iter().enumerate(){
        if i!=0{out.0.push(b'&');}
        out.0.extend(k.as_bytes());out.0.push(b'=');
        // The same percent encoding used by the browser authorize URL.
        let mut encoded=encode(v);
        out.0.extend(encoded.as_bytes());
        unsafe{for b in encoded.as_bytes_mut(){std::ptr::write_volatile(b,0);}}
    }
    if out.0.len()>8192{return Err(());}Ok(out)
}
// Match the existing Android native identity.node.status contract:
 // the node bearer is only an Authorization header, the envelope payload
 // is empty, and the request is read-only.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusInput<'a>{#[serde(borrow)]credential:&'a str,#[serde(default)]build_manifest_sha256:Option<String>}
fn status_input<'a>(origin:&str,payload:&'a [u8])->Result<(&'a str,Option<String>),()>{
    if !pinned(origin)||payload.is_empty()||payload.len()>1024{return Err(());}
    let r:StatusInput<'_>=serde_json::from_slice(payload).map_err(|_|())?;
    if !valid_bearer(r.credential,"aaw_nod_"){return Err(());}
    if r.build_manifest_sha256.as_deref().is_some_and(|b|!hex64(b)){return Err(());}
    Ok((r.credential,r.build_manifest_sha256))
}
fn hex64(h:&str)->bool{h.len()==64&&h.bytes().all(crate::node_enrollment::lower_hex)&&h.bytes().any(|b|b!=b'0')}
fn valid_bearer(credential:&str,kind:&str)->bool{
    credential.strip_prefix(kind).and_then(|s|s.split_once('_')).is_some_and(|(a,b)|
        a.len()==12&&b.len()==48&&a.bytes().chain(b.bytes()).all(crate::node_enrollment::lower_hex))
}
// Without a build this is the exact existing read. A Windows node names its
// own build, and only then does the reply carry job_permission.
fn status_body(request_id:&str,build:Option<&str>)->Result<Body,()>{
    match build{
        None=>read_body(request_id,None),
        Some(b) if hex64(b)=>envelope_body(request_id,serde_json::json!({"build_manifest_sha256":b})),
        Some(_)=>Err(()),
    }
}
fn read_body(request_id:&str,issue:Option<&str>)->Result<Body,()>{
    if issue.is_some_and(|id|!crate::exact_cpu_contract::safe_id(id)){return Err(());}
    envelope_body(request_id,issue.map_or_else(||serde_json::json!({}),|id|serde_json::json!({"issue_id":id})))
}
fn envelope_body(request_id:&str,payload:serde_json::Value)->Result<Body,()>{
    if request_id.len()!=68||!request_id.strip_prefix("req_").is_some_and(|s|s.bytes().all(crate::node_enrollment::lower_hex)){return Err(());}
    Ok(Body(serde_json::to_vec(&serde_json::json!({
        "schema_version":"aegis.hearthwork.v0","request_id":request_id,
        "idempotency_key":null,"expected_revision":null,
        "capability_requirements":[],"payload":payload
    })).map_err(|_|())?))
}
fn mutation_body(request_id:&str,key:&str,payload:serde_json::Value)->Result<Body,()>{
    if !(8..=80).contains(&key.len())||!key.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-')){return Err(());}
    let read=envelope_body(request_id,payload)?;
    let mut v:serde_json::Value=serde_json::from_slice(&read.0).map_err(|_|())?;
    v["idempotency_key"]=serde_json::Value::String(key.to_owned());
    let mut out=String::new();hub_order(&v,&mut out)?;
    Ok(Body(out.into_bytes()))
}
/// The Hub keeps the hash of a request as it was written, and later compares it
/// with one it puts together in this order (lease.claim's and review.submit's
/// receipts). In another order the same request has no receipt: "UNKNOWN".
const HUB_ORDER:[&str;10]=["issue_id","criteria_revision","content","execution_return","lease_id","artifact_sha256",
    "resource_profile","execution_mode","node_proof","cpu_usage"];
fn hub_order(v:&serde_json::Value,out:&mut String)->Result<(),()>{
    let text=|s:&str|serde_json::to_string(s).map_err(|_|());
    match v{
        serde_json::Value::Object(o)=>{
            let mut keys:Vec<&String>=o.keys().collect();
            keys.sort_by_key(|k|(HUB_ORDER.iter().position(|h|h==k).unwrap_or(HUB_ORDER.len()),k.as_str()));
            out.push('{');
            for (n,k) in keys.into_iter().enumerate(){
                if n>0{out.push(',');}
                out.push_str(&text(k)?);out.push(':');hub_order(&o[k],out)?;
            }
            out.push('}');
        }
        serde_json::Value::Array(a)=>{
            out.push('[');
            for (n,x) in a.iter().enumerate(){if n>0{out.push(',');}hub_order(x,out)?;}
            out.push(']');
        }
        other=>out.push_str(&serde_json::to_string(other).map_err(|_|())?),
    }
    Ok(())
}
/// The Hub moves a report from a clock that runs ahead back to its own time
/// (its NODE_CLOCK_AHEAD_TOLERANCE_MS); it never moves one forward.
fn observed_ok(stored:u64,sent:u64)->bool{stored<=sent&&sent-stored<=aegis_node_core::hub_binding::HUB_CLOCK_AHEAD_MS}
/// A clear no to this mission. Not a key problem (401), a timeout (408), a rate limit (429) or a server's bad moment.
fn is_refusal(status:u32)->bool{(400..500).contains(&status)&&!matches!(status,401|408|425|429)}
/// The most of a refusal that is read. A longer one, or one that does not end, has no code word.
const REFUSAL_MAX:usize=4096;
/// "hub 403 CAPABILITY_DENIED": the status and the Hub's own code word, read from the whole answer or not at all. What the
/// person is told hangs on it, so a word that is only alike, or half an answer, is none.
fn refusal(status:u32,body:&[u8])->String{
    let code=serde_json::from_slice::<serde_json::Value>(body).ok()
        .and_then(|v|v["error"]["code"].as_str().filter(|c|(1..=40).contains(&c.len())&&c.bytes().all(|b|b.is_ascii_uppercase()||b==b'_')).map(str::to_owned))
        .unwrap_or_default();
    format!("hub {status} {code}").trim_end().to_owned()
}
/// The Hub's one stream route (aegis-hub src/worker.mjs STREAM_PATH). It keeps
/// two sockets per agent and closes the oldest for a third.
const STREAM_PATH:&str="/api/v2/hub/stream";
fn status_data(raw:&[u8])->Result<Vec<u8>,()>{
    if raw.is_empty()||raw.len()>12_000{return Err(());}
    let v:serde_json::Value=serde_json::from_slice(raw).map_err(|_|())?;
    if v["schema_version"]!="aegis.hearthwork.v0"||v["status"]!="OK"||
        v.get("error")!=Some(&serde_json::Value::Null)||
        v["provenance"]["source_of_truth"]!="c05_do"||
        !v["provenance"]["authoritative_ref"].as_str().is_some_and(|s|!s.is_empty())||
        !v["data"].is_object(){return Err(());}
    serde_json::to_vec(&v["data"]).map_err(|_|())
}
/// "https://host[:port]" of the configured origin -> (host, port); None when
/// no valid origin is configured.
fn host_port(origin:&str)->Option<(&str,u16)>{
    if !crate::node_pop::origin_ok(origin){return None;}
    let authority=origin.strip_prefix("https://")?;
    match authority.split_once(':'){
        Some((h,p))=>Some((h,p.parse().ok()?)),None=>Some((authority,443)),
    }
}
#[cfg(windows)]
mod native{
    use super::*;
    use std::{ffi::c_void,ptr,time::{Instant,Duration}};
    type H=*mut c_void;
    // Host and port come from the one configured origin (windows_origin).
    #[link(name="winhttp")]
    extern "system"{
        fn WinHttpOpen(agent:*const u16,access:u32,proxy:*const u16,bypass:*const u16,flags:u32)->H;
        fn WinHttpConnect(session:H,server:*const u16,port:u16,reserved:u32)->H;
        fn WinHttpOpenRequest(connect:H,verb:*const u16,path:*const u16,version:*const u16,
            referer:*const u16,accept:*const *const u16,flags:u32)->H;
        fn WinHttpSetTimeouts(h:H,resolve:i32,connect:i32,send:i32,receive:i32)->i32;
        fn WinHttpSetOption(h:H,option:u32,buffer:*const c_void,len:u32)->i32;
        fn WinHttpSendRequest(h:H,headers:*const u16,header_len:u32,data:*mut c_void,
            data_len:u32,total:u32,context:usize)->i32;
        fn WinHttpReceiveResponse(h:H,reserved:*mut c_void)->i32;
        fn WinHttpQueryHeaders(h:H,level:u32,name:*const u16,buffer:*mut c_void,len:*mut u32,index:*mut u32)->i32;
        fn WinHttpReadData(h:H,buffer:*mut c_void,len:u32,read:*mut u32)->i32;
        fn WinHttpCloseHandle(h:H)->i32;
        fn WinHttpWebSocketCompleteUpgrade(request:H,context:usize)->H;
        fn WinHttpWebSocketReceive(socket:H,buffer:*mut c_void,length:u32,read:*mut u32,kind:*mut u32)->u32;
        fn WinHttpWebSocketQueryCloseStatus(socket:H,status:*mut u16,reason:*mut c_void,len:u32,used:*mut u32)->u32;
        fn WinHttpSetStatusCallback(h:H,callback:Option<unsafe extern "system" fn(H,usize,u32,*mut c_void,u32)>,flags:u32,reserved:usize)->usize;
    }
    struct Handle(H);
    impl Handle{fn new(h:H)->Result<Self,()>{if h.is_null(){Err(())}else{Ok(Self(h))}}}
    impl Drop for Handle{fn drop(&mut self){unsafe{WinHttpCloseHandle(self.0);}}}
    fn wide(s:&str)->Vec<u16>{s.encode_utf16().chain(Some(0)).collect()}
    fn ok(rc:i32)->Result<(),()>{if rc==0{Err(())}else{Ok(())}}
    fn option(h:&Handle,n:u32,v:u32)->Result<(),()>{
        ok(unsafe{WinHttpSetOption(h.0,n,(&v as *const u32).cast(),4)})
    }
    // Synchronous API: phase timeouts plus a monotonic acceptance deadline;
    // not a guarantee of total wall-clock cancellation during a system call.
    // The single-use exchange treats any timeout as uncertain, never retries.
    fn deadline(start:Instant)->Result<(),()>{if start.elapsed()>=Duration::from_secs(20){Err(())}else{Ok(())}}
    struct Header(Vec<u16>);
    impl Drop for Header{fn drop(&mut self){for n in &mut self.0{unsafe{std::ptr::write_volatile(n,0);}}}}
    #[derive(Clone,Copy)]
    enum Endpoint{Token,NodeStatus,AgentSettings,ExactIssue,ExecutionReceipt,FirstClaim,FirstReturn,EventsNext,CapacityReport,StateReport,GiveBack}
    impl Endpoint{
        fn path(&self)->&'static str{match self{Self::Token=>"/oauth/token",Self::NodeStatus=>"/api/v2/hw/identity.node.status",Self::AgentSettings=>"/api/v2/hw/agent.settings.get",Self::ExactIssue=>"/api/v2/hw/contract.get",Self::ExecutionReceipt=>"/api/v2/hw/review.get",Self::FirstClaim=>"/api/v2/hw/lease.claim",Self::FirstReturn=>"/api/v2/hw/review.submit",Self::EventsNext=>"/api/v2/hw/events.next",Self::CapacityReport=>"/api/v2/hw/identity.node.capacity.report",Self::StateReport=>"/api/v2/hw/identity.node.state.report",Self::GiveBack=>"/api/v2/hw/lease.release"}}
        fn content_type(&self)->&'static str{match self{Self::Token=>"application/x-www-form-urlencoded",Self::NodeStatus|Self::AgentSettings|Self::ExactIssue|Self::ExecutionReceipt|Self::FirstClaim|Self::FirstReturn|Self::EventsNext|Self::CapacityReport|Self::StateReport|Self::GiveBack=>"application/json"}}
    }
    pub(crate) fn dispatch(origin:&str,fields:&[(&str,&str)])->Result<Vec<u8>,()>{
        post(Endpoint::Token,form(origin,fields)?,None)
    }
    pub(crate) fn dispatch_status(origin:&str,payload:&[u8])->Result<Vec<u8>,()>{
        let (bearer,build)=status_input(origin,payload)?;
        let id=request_id()?;
        let raw=Body(post(Endpoint::NodeStatus,status_body(&id,build.as_deref())?,Some(bearer))?);
        status_data(&raw.0)
    }
    // Existing Connect identity-check uses this exact read with the
    // STANDARD agent's bearer. No caller-supplied route or agent payload.
    pub(crate) fn dispatch_agent_settings(origin:&str,credential:&str)->Result<Vec<u8>,()>{
        if !pinned(origin)||!valid_bearer(credential,"aaw_agt_"){return Err(());}
        read_contract(Endpoint::AgentSettings,credential,None)
    }
    // Only the existing addressed agent feed, one row per explicit wake.
    // No socket creation, timer, generic route, credentials export or retry.
    /// One explicit capacity report carrying this computer's qualification
    /// health when a record exists (no host id, no raw report). Unknown
    /// capacity is reported as null: qualification measures safety bounds,
    /// not available capacity.
    pub(crate) fn dispatch_qualification(origin:&str,credential:&str,node:&str,
        qualification:Option<&crate::node_qualification::Health>,now:u64,expiry:u64)->Result<(),()>{
        use aegis_node_core::admission::JSON_SAFE_MAX;
        if !pinned(origin)||!valid_bearer(credential,"aaw_nod_")||!crate::node_enrollment::id(node,"nod_")||
            now==0||expiry<=now||expiry>JSON_SAFE_MAX||
            expiry-now>60_000{return Err(());}
        let id=request_id()?;
        let mut payload=serde_json::json!({"observed_at_ms":now,"expires_at_ms":expiry,
            "compute_units":null,"ai_tokens":null,"profile":"cpu_time_us_v1"});
        if let Some(qualification)=qualification{
            payload["qualification"]=serde_json::to_value(qualification).map_err(|_|())?;
        }
        let body=mutation_body(&id,&id,payload)?;
        let raw=Body(post(Endpoint::CapacityReport,body,Some(credential))?);
        let data:serde_json::Value=serde_json::from_slice(&status_data(&raw.0)?).map_err(|_|())?;
        if data["node_id"].as_str()!=Some(node)||!data["observed_at_ms"].as_u64().is_some_and(|n|observed_ok(n,now))||
            data["expires_at_ms"].as_u64().is_none_or(|n|n<=data["observed_at_ms"].as_u64().unwrap_or(u64::MAX)||n>expiry)||
            data["admission_authority"]!=false||data["capacity_source"]!="NODE_REPORTED"{return Err(());}
        Ok(())
    }
    pub(crate) fn dispatch_exact_issue(origin:&str,credential:&str,issue:&str)->Result<Vec<u8>,()>{
        if !pinned(origin)||!valid_bearer(credential,"aaw_agt_")||!crate::exact_cpu_contract::safe_id(issue){return Err(());}
        read_contract(Endpoint::ExactIssue,credential,Some(issue))
    }
    pub(crate) fn dispatch_return_receipt(origin:&str,credential:&str,payload:serde_json::Value)->Result<Vec<u8>,()>{
        dispatch_return_receipt_controlled(origin,credential,payload,None)
    }
    pub(crate) fn dispatch_return_receipt_controlled(origin:&str,credential:&str,payload:serde_json::Value,
        fence:Option<&RequestFence<'_>>)->Result<Vec<u8>,()>{
        if !pinned(origin)||!valid_bearer(credential,"aaw_agt_")||
            !payload.get("execution_receipt").is_some_and(|v|v.is_object())||
            !payload.get("issue_id").and_then(|v|v.as_str()).is_some_and(crate::exact_cpu_contract::safe_id){
            return Err(());
        }
        let id=request_id()?;
        let body=envelope_body(&id,payload)?;
        if body.0.len()>262144{return Err(());}
        let raw=Body(post_controlled(Endpoint::ExecutionReceipt,body,credential,fence)?);
        status_data(&raw.0)
    }
    // Private first-mutation transport. Caller must own the original locked
    // hold or reserved send intent. No CLI route, fallback or auto retry.
    pub(crate) fn dispatch_first_claim_controlled(origin:&str,credential:&str,hold:&aegis_node_core::device::ClaimHold,
        fence:&RequestFence<'_>)->Result<crate::claim_receipt::ClaimedLease,aegis_node_core::device::windows_runtime::ClaimFailure>{
        use aegis_node_core::device::windows_runtime::ClaimFailure::{Refused,Unknown};
        if !pinned(origin)||!valid_bearer(credential,"aaw_agt_")||
            !crate::exact_cpu_contract::safe_id(&hold.mission)||!crate::exact_cpu_contract::safe_id(&hold.agent)||
            hold.required.ai_tokens!=0||hold.required.compute_units==0||
            hold.required.compute_units>aegis_node_core::admission::JSON_SAFE_MAX||
            hold.policy_revision==0||hold.policy_revision>aegis_node_core::admission::JSON_SAFE_MAX{return Err(Unknown);}
        let body=mutation_body(&request_id().map_err(|_|Unknown)?,&hold.key,serde_json::json!({"issue_id":hold.mission,
            "resource_profile":aegis_node_core::admission::CPU_TIME_US_V1,"execution_mode":crate::exact_cpu_contract::R4_MODE})).map_err(|_|Unknown)?;
        let raw=Body(post_answered(Endpoint::FirstClaim,body,credential,fence).map_err(|e|match e{
            Fail::Answered(status) if super::is_refusal(status)=>Refused,_=>Unknown})?);
        crate::claim_receipt::parse_first_cpu_claim(&status_data(&raw.0).map_err(|_|Unknown)?,hold).map_err(|_|Unknown)
    }
    /// The Hub binds the lease to this device and key here, once. Its answer
    /// must name this node, this lease and this key generation.
    pub(crate) fn dispatch_running_controlled(origin:&str,credential:&str,node:&str,key_generation:u64,
        a:&aegis_node_core::Attempt,build:&str,fence:&RequestFence<'_>)->Result<(),()>{
        if !pinned(origin)||!valid_bearer(credential,"aaw_nod_")||!crate::node_enrollment::id(node,"nod_")||a.scope.node!=node||!hex64(build){return Err(());}
        let id=request_id()?;
        let body=mutation_body(&id,&id,serde_json::json!({"state":"RUNNING","reason":"NONE",
            "issue_id":a.scope.mission,"lease_id":a.scope.lease,"build_manifest_sha256":build}))?;
        let raw=Body(post_fenced(Endpoint::StateReport,body,credential,fence)?);
        let v:serde_json::Value=serde_json::from_slice(&status_data(&raw.0)?).map_err(|_|())?;
        let f=&v["execution_fence"];
        if v["node_id"].as_str()!=Some(node)||v["agent_id"].as_str()!=Some(a.scope.agent.as_str())||v["recorded"]!=true||
            f["node_id"].as_str()!=Some(node)||f["key_generation"].as_u64()!=Some(key_generation)||
            f["lease_id"].as_str()!=Some(a.scope.lease.as_str()){return Err(());}
        // The start it grants lies in the Hub's past: nothing of this job is signed or written before it.
        if let Some(at)=f["granted_at_ms"].as_u64(){aegis_node_core::hub_clock::passed(at);}
        Ok(())
    }
    /// The job of this lease ended without a result and its program is gone:
    /// the mission goes back to the Hub, so that somebody can take it and this
    /// computer is free. Not under the Stop signal: Stop is a reason for it.
    /// `stopped`: by the owner; else the program ended by itself or gave way.
    pub(crate) fn dispatch_give_back(origin:&str,credential:&str,issue:&str,lease:&str,stopped:bool)->Result<(),()>{
        if !pinned(origin)||!valid_bearer(credential,"aaw_agt_")||!crate::exact_cpu_contract::safe_id(issue){return Err(());}
        let id=request_id()?;
        let body=mutation_body(&id,&id,serde_json::json!({"issue_id":issue,"reason":if stopped{"OWNER_STOP"}else{"NODE_ERROR"}}))?;
        let raw=Body(post(Endpoint::GiveBack,body,Some(credential))?);
        let v:serde_json::Value=serde_json::from_slice(&status_data(&raw.0)?).map_err(|_|())?;
        (v["released"]==true&&v["issue_id"].as_str()==Some(issue)&&v["lease_id"].as_str()==Some(lease)).then_some(()).ok_or(())
    }
    pub(crate) fn dispatch_execution_binding_controlled(origin:&str,credential:&str,issue:&str,
        fence:&RequestFence<'_>)->Result<Vec<u8>,()>{
        if !pinned(origin)||!valid_bearer(credential,"aaw_agt_")||!crate::exact_cpu_contract::safe_id(issue){return Err(());}
        let body=envelope_body(&request_id()?,serde_json::json!({"issue_id":issue,"execution_binding":true}))?;
        let raw=Body(post_fenced(Endpoint::ExactIssue,body,credential,fence)?);
        status_data(&raw.0)
    }
    pub(crate) fn dispatch_first_return_controlled(origin:&str,credential:&str,handle:&str,
        c:&aegis_node_core::Candidate,spool:&[u8],intent:&[u8],fence:&RequestFence<'_>)->Result<crate::return_receipt::ReturnState,()>{
        if !pinned(origin)||!valid_bearer(credential,"aaw_agt_"){return Err(());}
        let (key,payload)=crate::return_receipt::first_fixed_return_payload(spool,intent,c,origin,handle,
            aegis_node_core::device::windows_key::DeviceKeyVault::sha256)?;
        let body=mutation_body(&request_id()?,&key,payload)?;
        let raw=Body(post_fenced(Endpoint::FirstReturn,body,credential,fence)?);
        crate::return_receipt::parse_first_fixed_return(&status_data(&raw.0)?,c)
    }
    // Shared async request/socket state. Cancellation closes only the child
    // handle. The raw Arc held by WinHTTP survives through HANDLE_CLOSING,
    // including optional POST data, headers and the in-flight read buffer.
    use std::{cell::UnsafeCell,sync::{Arc,Mutex}};
    use crate::windows_stream_signal::{Signals,Event};
    const CB_CLOSING:u32=0x00000800;
    const CB_HEADERS:u32=0x00020000;
    const CB_READ:u32=0x00080000;
    const CB_ERROR:u32=0x00200000;
    const CB_SENT:u32=0x00400000;
    const CB_FLAGS:u32=CB_CLOSING|CB_HEADERS|CB_READ|CB_ERROR|CB_SENT;
    #[repr(C)]
    struct AsyncResult{result:usize,error:u32}
    #[repr(C)]
    struct SocketStatus{bytes:u32,kind:u32}
    enum Completion{Sent,Headers,Read(u32,u32),Error(u32)}
    struct AsyncState{
        event:Event,completion:Mutex<Option<Completion>>,
        // No Rust reference to this buffer while a receive is pending.
        // The callback publishes completion before the owning thread reads.
        buffer:UnsafeCell<[u8;2048]>,
        // Header and optional POST memory outlive request cancellation.
        headers:Header,body:Option<Body>,
    }
    unsafe impl Sync for AsyncState{}
    impl Drop for AsyncState{
        fn drop(&mut self){
            // Final Arc only: WinHTTP no longer owns the response buffer.
            for b in self.buffer.get_mut(){unsafe{std::ptr::write_volatile(b,0);}}
        }
    }
    impl AsyncState{
        fn new(headers:Header)->Result<Arc<Self>,()>{
            Self::with_body(headers,None)
        }
        fn with_body(headers:Header,body:Option<Body>)->Result<Arc<Self>,()>{
            Ok(Arc::new(Self{event:Event::new()?,completion:Mutex::new(None),
                buffer:UnsafeCell::new([0;2048]),headers,body}))
        }
        fn wait(&self,signals:&Signals,remaining:u64)->Result<Option<Completion>,()>{
            if !signals.wait_completion(&self.event,remaining)?{return Ok(None);}
            self.completion.lock().map_err(|_|())?.take().map(Some).ok_or(())
        }
    }
    unsafe extern "system" fn stream_callback(_h:H,context:usize,status:u32,info:*mut c_void,n:u32){
        if context==0{return;}
        let p=context as *const AsyncState;
        if status==CB_CLOSING{drop(Arc::from_raw(p));return;}
        let state=&*p;
        let completed=match status{
            CB_SENT=>Completion::Sent,CB_HEADERS=>Completion::Headers,
            CB_READ if state.body.is_some()&&n<=2048&&
                (n==0||info==state.buffer.get().cast())=>Completion::Read(n,0),
            CB_READ if state.body.is_none()&&!info.is_null()&&n as usize==std::mem::size_of::<SocketStatus>()=>{
                let s=std::ptr::read_unaligned(info.cast::<SocketStatus>());
                Completion::Read(s.bytes,s.kind)
            }
            CB_ERROR if !info.is_null()&&n as usize>=std::mem::size_of::<AsyncResult>()=>{
                Completion::Error(std::ptr::read_unaligned(info.cast::<AsyncResult>()).error)
            }
            CB_READ|CB_ERROR=>Completion::Error(0),
            _=>return,
        };
        if let Ok(mut slot)=state.completion.lock(){
            // Exactly one in-flight operation per handle. A second callback
            // for an unconsumed completion is a protocol failure.
            *slot=Some(if slot.is_some(){Completion::Error(0)}else{completed});
            state.event.set();
        }
    }
    fn callback(h:&Handle)->Result<(),()>{
        if unsafe{WinHttpSetStatusCallback(h.0,Some(stream_callback),CB_FLAGS,0)}==usize::MAX{Err(())}else{Ok(())}
    }
    fn request_context(h:&Handle,state:&Arc<AsyncState>)->Result<usize,()>{
        callback(h)?;
        let raw=Arc::into_raw(state.clone()) as usize;
        if unsafe{WinHttpSetOption(h.0,45,(&raw as *const usize).cast(),std::mem::size_of::<usize>() as u32)}==0{
            // The context was not installed; no callbacks can own this Arc.
            unsafe{drop(Arc::from_raw(raw as *const AsyncState));}
            return Err(());
        }
        Ok(raw)
    }
    fn retryable(error:u32)->bool{matches!(error,12002|12007|12029|12030|12031)}
    pub(crate) enum StreamRead{Hint(Option<u64>),Retry,End}
    pub(crate) enum StreamOpen{Ready(HintStream),Retry,End}
    pub(crate) struct HintStream{socket:Handle,state:Arc<AsyncState>,_connection:Handle,_session:Handle}
    impl HintStream{
        /// `stop` is the host's own Stop (stdin closed): the wait for one
        /// receive is cut into 1 s slices so it is seen within a second even
        /// when the socket stays silent for hours. One receive is outstanding
        /// at a time; a slice timeout never issues another.
        /// `stop_clear` says true while the owner lets it go on, as everywhere in this host. It was read the other way round
        /// until 12-23: every idle stream ended at once and the host asked again and again instead of being called.
        pub(crate) fn receive(&self,signals:&Signals,remaining_ms:u64,mut stop_clear:impl FnMut()->bool)->Result<StreamRead,()>{
            let start=Instant::now();
            let mut data=[0u8;128];let mut used=0usize;
            loop{
                let left=remaining_ms.saturating_sub(start.elapsed().as_millis().min(u64::MAX as u128) as u64);
                if left==0||!signals.clear()||!stop_clear(){aegis_node_core::stage::at(if left==0{"stream.time"}else if !signals.clear(){"stream.consent_changed"}else{"stream.stopped"});return Ok(StreamRead::End);}
                if used==data.len(){return Err(());}
                let rc=unsafe{WinHttpWebSocketReceive(self.socket.0,self.state.buffer.get().cast(),
                    (data.len()-used) as u32,ptr::null_mut(),ptr::null_mut())};
                if rc!=0&&rc!=997{return if retryable(rc){Ok(StreamRead::Retry)}else{Err(())};}
                let completion=loop{
                    let left=remaining_ms.saturating_sub(start.elapsed().as_millis().min(u64::MAX as u128) as u64);
                    if left==0||!signals.clear()||!stop_clear(){aegis_node_core::stage::at(if left==0{"stream.time"}else if !signals.clear(){"stream.consent_changed"}else{"stream.stopped"});return Ok(StreamRead::End);}
                    if let Some(completion)=self.state.wait(signals,left.min(1_000))?{break completion;}
                };
                match completion{
                    Completion::Error(e) if retryable(e)=>return Ok(StreamRead::Retry),
                    Completion::Read(_,4)=>{
                        let mut code=0u16;let mut n=0u32;let mut reason=[0u8;123];
                        if unsafe{WinHttpWebSocketQueryCloseStatus(self.socket.0,&mut code,reason.as_mut_ptr().cast(),123,&mut n)}!=0{
                            return Err(());
                        }
                        // Revoked/expired/normal/policy closes are terminal.
                        aegis_node_core::stage::at(&format!("stream.closed {code}"));
                        return Ok(if matches!(code,1001|1012|1013){StreamRead::Retry}else{StreamRead::End});
                    }
                    Completion::Read(n,kind) if matches!(kind,2|3)&&n as usize<=data.len()-used=>{
                        let n=n as usize;
                        // Completion synchronized with WinHTTP's buffer write.
                        data[used..used+n].copy_from_slice(unsafe{&(&*self.state.buffer.get())[..n]});
                        used+=n;
                        if kind==2{return crate::windows_event_turn::parse_hint(&data[..used]).map(StreamRead::Hint);}
                        if n==0{return Err(());}
                    }
                    _=>return Err(()),
                }
            }
        }
    }
    pub(crate) fn connect_hint_stream(origin:&str,bearer:&str,signals:&Signals,remaining_ms:u64)->Result<StreamOpen,()>{
        if !pinned(origin)||!valid_bearer(bearer,"aaw_agt_"){return Err(());}
        if !signals.clear()||remaining_ms==0{return Ok(StreamOpen::End);}
        let start=Instant::now();
        let left=||remaining_ms.min(20_000).saturating_sub(start.elapsed().as_millis().min(u64::MAX as u128) as u64);
        let agent=wide("AegisNode-Windows/0.1");
        let session=Handle::new(unsafe{WinHttpOpen(agent.as_ptr(),1,ptr::null(),ptr::null(),0x10000000)})?;
        ok(unsafe{WinHttpSetTimeouts(session.0,4000,4000,4000,4000)})?;
        option(&session,84,0x00000800|0x00002000)?;
        let (host,port)=super::host_port(origin_pin()).ok_or(())?;
        let host=wide(host);
        let connection=Handle::new(unsafe{WinHttpConnect(session.0,host.as_ptr(),port,0)})?;
        let method=wide("GET");let path=wide(super::STREAM_PATH);
        let request=Handle::new(unsafe{WinHttpOpenRequest(connection.0,method.as_ptr(),path.as_ptr(),
            ptr::null(),ptr::null(),ptr::null(),0x00800000)})?;
        option(&request,63,1|2|4)?;
        ok(unsafe{WinHttpSetOption(request.0,114,ptr::null(),0)})?;
        let mut headers=Header("Authorization: Bearer ".encode_utf16().collect());
        headers.0.extend(bearer.encode_utf16());headers.0.extend("\r\nCache-Control: no-store\r\n".encode_utf16());headers.0.push(0);
        let req_state=AsyncState::new(headers)?;
        let context=request_context(&request,&req_state)?;
        if !signals.clear()||left()==0{return Ok(StreamOpen::End);}
        ok(unsafe{WinHttpSendRequest(request.0,req_state.headers.0.as_ptr(),(req_state.headers.0.len()-1) as u32,
            ptr::null_mut(),0,0,context)})?;
        match req_state.wait(signals,left())?{
            Some(Completion::Sent)=>{},Some(Completion::Error(e)) if retryable(e)=>return Ok(StreamOpen::Retry),
            None=>return Ok(StreamOpen::End),_=>return Err(())
        }
        if !signals.clear()||left()==0{return Ok(StreamOpen::End);}
        ok(unsafe{WinHttpReceiveResponse(request.0,ptr::null_mut())})?;
        match req_state.wait(signals,left())?{
            Some(Completion::Headers)=>{},Some(Completion::Error(e)) if retryable(e)=>return Ok(StreamOpen::Retry),
            None=>return Ok(StreamOpen::End),_=>return Err(())
        }
        let mut status=0u32;let mut n=4u32;
        ok(unsafe{WinHttpQueryHeaders(request.0,19|0x20000000,ptr::null(),
            (&mut status as *mut u32).cast(),&mut n,ptr::null_mut())})?;
        if n!=4{return Err(());}
        if matches!(status,429|502|503|504){return Ok(StreamOpen::Retry);}
        if status!=101{return Err(());}
        if !signals.clear()||left()==0{return Ok(StreamOpen::End);}
        // A distinct context for the new handle; callback inherited from
        // request. Reinstall explicitly before the first receive.
        let state=AsyncState::new(Header(Vec::new()))?;
        let raw=Arc::into_raw(state.clone()) as usize;
        let h=unsafe{WinHttpWebSocketCompleteUpgrade(request.0,raw)};
        if h.is_null(){unsafe{drop(Arc::from_raw(raw as *const AsyncState));}return Err(());}
        let socket=Handle(h);
        callback(&socket)?;
        drop(request);
        if !signals.clear()||left()==0{return Ok(StreamOpen::End);}
        Ok(StreamOpen::Ready(HintStream{socket,state,_connection:connection,_session:session}))
    }
    fn request_id()->Result<String,()>{
        #[link(name="bcrypt")]
        extern "system"{fn BCryptGenRandom(algorithm:*mut c_void,buffer:*mut u8,length:u32,flags:u32)->i32;}
        let mut nonce=[0u8;32];
        if unsafe{BCryptGenRandom(ptr::null_mut(),nonce.as_mut_ptr(),32,2)}!=0||nonce==[0;32]{return Err(());}
        Ok(format!("req_{}",nonce.iter().map(|b|format!("{b:02x}")).collect::<String>()))
    }
    /// A single monotonic scope for the original owner session, further
    /// bounded per request. No polling, retry, background task or new route.
    pub(crate) struct RequestFence<'a>{signals:&'a Signals,end:Instant}
    impl<'a> RequestFence<'a>{
        pub(crate) fn new(signals:&'a Signals,remaining_ms:u64)->Result<Self,()>{
            if remaining_ms==0||!signals.clear(){return Err(());}
            Ok(Self{signals,end:Instant::now().checked_add(Duration::from_millis(remaining_ms)).ok_or(())?})
        }
        pub(crate) fn bounded(&self,remaining_ms:u64)->Result<Self,()>{
            if remaining_ms==0||!self.signals.clear(){return Err(());}
            let end=Instant::now().checked_add(Duration::from_millis(remaining_ms)).ok_or(())?.min(self.end);
            if end<=Instant::now(){return Err(());}
            Ok(Self{signals:self.signals,end})
        }
        pub(crate) fn clear(&self)->bool{
            Instant::now()<self.end&&self.signals.clear()
        }
        fn left(&self,start:Instant)->u64{
            if !self.clear(){return 0;}
            self.end.saturating_duration_since(Instant::now()).as_millis().min(
                Duration::from_secs(20).saturating_sub(start.elapsed()).as_millis()) as u64
        }
        fn wait(&self,state:&AsyncState,start:Instant)->Result<Completion,()>{
            let left=self.left(start);
            if left==0{return Err(());}
            let result=state.wait(self.signals,left)?.ok_or(())?;
            if self.left(start)==0{return Err(());}
            Ok(result)
        }
    }
    pub(crate) fn dispatch_status_fenced(origin:&str,payload:&[u8],fence:&RequestFence<'_>)->Result<Vec<u8>,()>{
        let (bearer,build)=status_input(origin,payload)?;
        let raw=Body(post_fenced(Endpoint::NodeStatus,status_body(&request_id()?,build.as_deref())?,bearer,fence)?);
        status_data(&raw.0)
    }
    pub(crate) fn dispatch_next_event_fenced(origin:&str,credential:&str,after:u64,fence:&RequestFence<'_>)->Result<Vec<u8>,()>{
        dispatch_events_fenced(origin,credential,after,1,fence)
    }
    pub(crate) fn dispatch_events_fenced(origin:&str,credential:&str,after:u64,limit:u8,fence:&RequestFence<'_>)->Result<Vec<u8>,()>{
        if !pinned(origin)||!valid_bearer(credential,"aaw_agt_")||after>aegis_node_core::admission::JSON_SAFE_MAX{return Err(());}
        let body=envelope_body(&request_id()?,serde_json::json!({"after":after,"limit":limit}))?;
        let raw=Body(post_fenced(Endpoint::EventsNext,body,credential,fence)?);
        status_data(&raw.0)
    }
    pub(crate) fn dispatch_exact_issue_fenced(origin:&str,credential:&str,issue:&str,fence:&RequestFence<'_>)->Result<Vec<u8>,()>{
        if !pinned(origin)||!valid_bearer(credential,"aaw_agt_")||!crate::exact_cpu_contract::safe_id(issue){return Err(());}
        let raw=Body(post_fenced(Endpoint::ExactIssue,read_body(&request_id()?,Some(issue))?,credential,fence)?);
        if raw.0==NO_SUCH_MISSION{return Ok(NO_SUCH_MISSION.to_vec());}
        status_data(&raw.0)
    }
    const NO_SUCH_MISSION:&[u8]=b"{}";
    fn post_controlled(endpoint:Endpoint,body:Body,bearer:&str,fence:Option<&RequestFence<'_>>)->Result<Vec<u8>,()>{
        match fence{Some(f)=>post_fenced(endpoint,body,bearer,f),None=>post(endpoint,body,Some(bearer))}
    }
    // Exact approved-turn endpoints only, with the existing original
    // idempotency key and durable intent. Closing a request never proves
    // it was not committed: every failure returns uncertainty to the core.
    fn post_fenced(endpoint:Endpoint,body:Body,bearer:&str,fence:&RequestFence<'_>)->Result<Vec<u8>,()>{
        post_answered(endpoint,body,bearer,fence).map_err(|_|())
    }
    /// Answered = the Hub's own status arrived; Lost = anything else.
    enum Fail{Answered(u32),Lost}
    impl From<()> for Fail{fn from(_:())->Self{Self::Lost}}
    fn post_answered(endpoint:Endpoint,body:Body,bearer:&str,fence:&RequestFence<'_>)->Result<Vec<u8>,Fail>{
        // Every endpoint a turn uses; no wildcard, so a new one is decided here.
        match endpoint{
            Endpoint::NodeStatus|Endpoint::EventsNext|Endpoint::ExactIssue|Endpoint::ExecutionReceipt|
            Endpoint::FirstClaim|Endpoint::FirstReturn|Endpoint::StateReport=>{},
            Endpoint::Token|Endpoint::AgentSettings|Endpoint::CapacityReport|Endpoint::GiveBack=>return Err(Fail::Lost),
        }
        let start=Instant::now();
        if fence.left(start)==0{return Err(Fail::Lost);}
        let agent=wide("AegisNode-Windows/0.1");
        let session=Handle::new(unsafe{WinHttpOpen(agent.as_ptr(),1,ptr::null(),ptr::null(),0x10000000)})?;
        ok(unsafe{WinHttpSetTimeouts(session.0,4000,4000,4000,4000)})?;
        option(&session,84,0x00000800|0x00002000)?;
        let (host,port)=super::host_port(origin_pin()).ok_or(())?;
        let host=wide(host);
        let connection=Handle::new(unsafe{WinHttpConnect(session.0,host.as_ptr(),port,0)})?;
        let method=wide("POST");let path=wide(endpoint.path());
        let request=Handle::new(unsafe{WinHttpOpenRequest(connection.0,method.as_ptr(),path.as_ptr(),
            ptr::null(),ptr::null(),ptr::null(),0x00800000)})?;
        option(&request,63,1|2|4|8)?;
        let mut headers=Header(format!("Content-Type: {}\r\nAccept: application/json\r\nCache-Control: no-store\r\nAuthorization: Bearer ",
            endpoint.content_type()).encode_utf16().collect());
        headers.0.extend(bearer.encode_utf16());headers.0.extend("\r\n".encode_utf16());headers.0.push(0);
        let state=AsyncState::with_body(headers,Some(body))?;
        let context=request_context(&request,&state)?;
        if fence.left(start)==0{return Err(Fail::Lost);}
        let body=state.body.as_ref().ok_or(())?;
        let len=u32::try_from(body.0.len()).map_err(|_|())?;
        ok(unsafe{WinHttpSendRequest(request.0,state.headers.0.as_ptr(),(state.headers.0.len()-1) as u32,
            body.0.as_ptr() as *mut c_void,len,len,context)})?;
        if !matches!(fence.wait(&state,start)?,Completion::Sent){return Err(Fail::Lost);}
        if fence.left(start)==0{return Err(Fail::Lost);}
        ok(unsafe{WinHttpReceiveResponse(request.0,ptr::null_mut())})?;
        if !matches!(fence.wait(&state,start)?,Completion::Headers){return Err(Fail::Lost);}
        let mut status=0u32;let mut n=4u32;
        ok(unsafe{WinHttpQueryHeaders(request.0,19|0x20000000,ptr::null(),
            (&mut status as *mut u32).cast(),&mut n,ptr::null_mut())})?;
        // A mission the Hub no longer has is an answer, not a lost connection.
        if n==4&&matches!(status,404|410)&&matches!(endpoint,Endpoint::ExactIssue){return Ok(NO_SUCH_MISSION.to_vec());}
        if n!=4{return Err(Fail::Lost);}
        if status!=200{
            // Keep the Hub's short code word for support, never its text.
            let mut text=Vec::new();
            loop{
                let read=if fence.left(start)>0&&unsafe{WinHttpReadData(request.0,state.buffer.get().cast(),2048,ptr::null_mut())}!=0{
                    fence.wait(&state,start).ok()}else{None};
                match read{
                    Some(Completion::Read(0,0))=>break,
                    Some(Completion::Read(n,0)) if n as usize<=2048&&text.len()+n as usize<=super::REFUSAL_MAX=>
                        text.extend_from_slice(unsafe{&(&*state.buffer.get())[..n as usize]}),
                    _=>{text.clear();break;}
                }
            }
            aegis_node_core::stage::at(&format!("{} {}",endpoint.path().rsplit('/').next().unwrap_or(""),super::refusal(status,&text)));
            return Err(Fail::Answered(status));
        }
        let mut response=Body(Vec::new());
        loop{
            if fence.left(start)==0{return Err(Fail::Lost);}
            // Async WinHTTP requires NULL byte-count output. READ_COMPLETE
            // supplies the byte count; the callback never starts another read.
            ok(unsafe{WinHttpReadData(request.0,state.buffer.get().cast(),2048,ptr::null_mut())})?;
            let Completion::Read(n,0)=fence.wait(&state,start)? else{return Err(Fail::Lost);};
            if n>2048||response.0.len()+n as usize>12_000{return Err(Fail::Lost);}
            if n==0{break;}
            response.0.extend_from_slice(unsafe{&(&*state.buffer.get())[..n as usize]});
        }
        if fence.left(start)==0||response.0.is_empty(){return Err(Fail::Lost);}
        Ok(std::mem::take(&mut response.0))
    }
    fn read_contract(endpoint:Endpoint,credential:&str,issue:Option<&str>)->Result<Vec<u8>,()>{
        if matches!(endpoint,Endpoint::ExactIssue)!=issue.is_some(){return Err(());}
        let id=request_id()?;
        let raw=Body(post(endpoint,read_body(&id,issue)?,Some(credential))?);
        status_data(&raw.0)
    }
    #[cfg(test)]
    mod async_read_tests{
        use super::*;
        use std::sync::atomic::{AtomicU64,Ordering};
        static NEXT:AtomicU64=AtomicU64::new(0);
        struct Temp(std::path::PathBuf);
        impl Temp{
            fn new()->Self{
                let path=std::env::temp_dir().join(format!("aegis-http-fence-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));
                std::fs::create_dir(&path).unwrap();Self(path)
            }
        }
        impl Drop for Temp{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
        #[test]
        fn http_read_completion_is_distinct_from_websocket_status(){
            let dir=Temp::new();let signals=Signals::stop_only(&dir.0).unwrap();
            let fence=RequestFence::new(&signals,3000).unwrap();
            let state=AsyncState::with_body(Header(Vec::new()),Some(Body(vec![1,2,3]))).unwrap();
            let context=Arc::into_raw(state.clone()) as usize;
            let start=Instant::now();
            unsafe{
                (*state.buffer.get())[0]=42;
                stream_callback(ptr::null_mut(),context,CB_READ,state.buffer.get().cast(),1);
            }
            assert!(matches!(fence.wait(&state,start),Ok(Completion::Read(1,0))));
            assert_eq!(unsafe{(*state.buffer.get())[0]},42);
            // An unrelated pointer is not a valid HTTP read buffer.
            let mut other=0u8;
            unsafe{stream_callback(ptr::null_mut(),context,CB_READ,(&mut other as *mut u8).cast(),1);}
            assert!(matches!(fence.wait(&state,start),Ok(Completion::Error(0))));
            unsafe{stream_callback(ptr::null_mut(),context,CB_READ,ptr::null_mut(),0);}
            assert!(matches!(fence.wait(&state,start),Ok(Completion::Read(0,0))));
            unsafe{stream_callback(ptr::null_mut(),context,CB_CLOSING,ptr::null_mut(),0);}
            assert_eq!(Arc::strong_count(&state),1);
        }
        #[test]
        fn pending_http_completion_stops_on_original_directory_change(){
            let dir=Temp::new();let signals=Signals::stop_only(&dir.0).unwrap();
            let fence=RequestFence::new(&signals,3000).unwrap();
            let state=AsyncState::with_body(Header(Vec::new()),Some(Body(vec![]))).unwrap();
            let path=dir.0.join("owner.stop");
            let writer=std::thread::spawn(move||std::fs::write(path,b"stop").unwrap());
            assert!(fence.wait(&state,Instant::now()).is_err());
            writer.join().unwrap();
            assert!(!signals.clear());
        }
        #[test]
        fn nested_turn_fence_cannot_extend_original_authority(){
            let dir=Temp::new();let signals=Signals::stop_only(&dir.0).unwrap();
            let original=RequestFence::new(&signals,3000).unwrap();
            let shorter=original.bounded(50).unwrap();
            let cannot_extend=shorter.bounded(60_000).unwrap();
            assert_eq!(cannot_extend.end,shorter.end);
            assert!(cannot_extend.end<=original.end);
            assert!(original.clear());
            std::fs::write(dir.0.join("owner.stop"),b"stop").unwrap();
            let state=AsyncState::with_body(Header(Vec::new()),Some(Body(vec![]))).unwrap();
            assert!(cannot_extend.wait(&state,Instant::now()).is_err());
            assert!(!original.clear());
            assert!(!cannot_extend.clear());
        }
        #[test]
        fn pending_http_completion_expires_without_retry(){
            let dir=Temp::new();let signals=Signals::stop_only(&dir.0).unwrap();
            let fence=RequestFence::new(&signals,30).unwrap();
            let state=AsyncState::with_body(Header(Vec::new()),Some(Body(vec![]))).unwrap();
            assert!(fence.wait(&state,Instant::now()).is_err());
            assert!(signals.clear());
            assert_eq!(fence.left(Instant::now()),0);
        }
    }
    #[repr(C)]
    #[derive(Default)]
    struct SystemTime{year:u16,month:u16,_weekday:u16,day:u16,hour:u16,minute:u16,second:u16,_ms:u16}
    /// The `Date` of the Hub's front page, to the second. Nothing is sent, no answer is read, and any status will do.
    pub(crate) fn hub_date_ms()->Option<u64>{
        let agent=wide("AegisNode-Windows/0.1");
        let session=Handle::new(unsafe{WinHttpOpen(agent.as_ptr(),1,ptr::null(),ptr::null(),0)}).ok()?;
        ok(unsafe{WinHttpSetTimeouts(session.0,4000,4000,4000,4000)}).ok()?;
        option(&session,84,0x00000800|0x00002000).ok()?;
        let (host,port)=super::host_port(origin_pin())?;let host=wide(host);
        let connection=Handle::new(unsafe{WinHttpConnect(session.0,host.as_ptr(),port,0)}).ok()?;
        let (method,path)=(wide("HEAD"),wide("/"));
        let request=Handle::new(unsafe{WinHttpOpenRequest(connection.0,method.as_ptr(),path.as_ptr(),ptr::null(),ptr::null(),ptr::null(),0x00800000)}).ok()?;
        option(&request,63,1|2|4|8).ok()?;
        ok(unsafe{WinHttpSendRequest(request.0,ptr::null(),0,ptr::null_mut(),0,0,0)}).ok()?;
        ok(unsafe{WinHttpReceiveResponse(request.0,ptr::null_mut())}).ok()?;
        // WINHTTP_QUERY_DATE as a SYSTEMTIME in UTC.
        let mut t=SystemTime::default();let mut n=std::mem::size_of::<SystemTime>() as u32;
        ok(unsafe{WinHttpQueryHeaders(request.0,9|0x40000000,ptr::null(),(&mut t as *mut SystemTime).cast(),&mut n,ptr::null_mut())}).ok()?;
        if n as usize!=std::mem::size_of::<SystemTime>(){return None;}
        aegis_node_core::hub_clock::utc_ms(t.year,t.month,t.day,t.hour,t.minute,t.second)
    }
    /// A public file of the Hub: no key, no cookie, nothing about this computer. The Hub may send an archive with a redirect
    /// to its store (https only, Windows refuses a step down). `take` gets each piece; false ends it.
    pub(crate) fn get_public(path:&str,max:u64,whole:Duration,mut take:impl FnMut(&[u8])->bool)->Result<u64,()>{
        if !path.starts_with('/')||path.contains("..")||!path.bytes().all(|b|b.is_ascii_alphanumeric()||b"/._-".contains(&b)){return Err(());}
        let start=Instant::now();let agent=wide("AegisNode-Windows/0.1");
        let session=Handle::new(unsafe{WinHttpOpen(agent.as_ptr(),1,ptr::null(),ptr::null(),0)})?;
        ok(unsafe{WinHttpSetTimeouts(session.0,8000,8000,8000,20000)})?;
        option(&session,84,0x00000800|0x00002000)?;
        let (host,port)=super::host_port(origin_pin()).ok_or(())?;let host=wide(host);
        let connection=Handle::new(unsafe{WinHttpConnect(session.0,host.as_ptr(),port,0)})?;
        let (method,path)=(wide("GET"),wide(path));
        let request=Handle::new(unsafe{WinHttpOpenRequest(connection.0,method.as_ptr(),path.as_ptr(),ptr::null(),ptr::null(),ptr::null(),0x00800000)})?;
        // Cookies, automatic authentication and keepalive off; redirects stay on.
        option(&request,63,1|4|8)?;
        ok(unsafe{WinHttpSendRequest(request.0,ptr::null(),0,ptr::null_mut(),0,0,0)})?;
        ok(unsafe{WinHttpReceiveResponse(request.0,ptr::null_mut())})?;
        let mut status=0u32;let mut n=4u32;
        ok(unsafe{WinHttpQueryHeaders(request.0,19|0x20000000,ptr::null(),(&mut status as *mut u32).cast(),&mut n,ptr::null_mut())})?;
        if n!=4||status!=200{return Err(());}
        let (mut total,mut chunk)=(0u64,vec![0u8;65_536]);
        loop{
            if start.elapsed()>=whole{return Err(());}
            let mut got=0u32;
            ok(unsafe{WinHttpReadData(request.0,chunk.as_mut_ptr().cast(),chunk.len() as u32,&mut got)})?;
            if got==0{return Ok(total);}
            total+=u64::from(got);
            if total>max||got as usize>chunk.len()||!take(&chunk[..got as usize]){return Err(());}
        }
    }
    fn post(endpoint:Endpoint,mut body:Body,bearer:Option<&str>)->Result<Vec<u8>,()>{
        if (!matches!(endpoint,Endpoint::Token))!=bearer.is_some(){return Err(());}
        let start=Instant::now();
        let agent=wide("AegisNode-Windows/0.1");
        // Explicit direct HTTPS only. Enterprise proxy support is a separate
        // host policy; never silently use browser cookies or credentials.
        let session=Handle::new(unsafe{WinHttpOpen(agent.as_ptr(),1,ptr::null(),ptr::null(),0)})?;
        ok(unsafe{WinHttpSetTimeouts(session.0,4000,4000,4000,4000)})?;
        // WINHTTP_OPTION_SECURE_PROTOCOLS: TLS 1.2 + TLS 1.3.
        // No legacy protocols, ignore-cert flags or fallback on error.
        const TLS12:u32=0x00000800;
        const TLS13:u32=0x00002000;
        option(&session,84,TLS12|TLS13)?;
        let (host,port)=super::host_port(origin_pin()).ok_or(())?;
        let host=wide(host);
        let connection=Handle::new(unsafe{WinHttpConnect(session.0,host.as_ptr(),port,0)})?;
        let method=wide("POST");let path=wide(endpoint.path());
        let request=Handle::new(unsafe{WinHttpOpenRequest(connection.0,method.as_ptr(),path.as_ptr(),
            ptr::null(),ptr::null(),ptr::null(),0x00800000)})?;
        // WINHTTP_OPTION_DISABLE_FEATURE: cookies, redirects, automatic
        // authentication and keepalive. Reject 3xx rather than resending.
        option(&request,63,1|2|4|8)?;
        let mut headers=Header(format!("Content-Type: {}\r\nAccept: application/json\r\nCache-Control: no-store\r\n",
            endpoint.content_type()).encode_utf16().collect());
        if let Some(b)=bearer{
            headers.0.extend("Authorization: Bearer ".encode_utf16());
            headers.0.extend(b.encode_utf16());headers.0.extend("\r\n".encode_utf16());
        }
        headers.0.push(0);
        let len=body.0.len() as u32;
        deadline(start)?;
        ok(unsafe{WinHttpSendRequest(request.0,headers.0.as_ptr(),(headers.0.len()-1) as u32,
            body.0.as_mut_ptr().cast(),len,len,0)})?;
        deadline(start)?;
        ok(unsafe{WinHttpReceiveResponse(request.0,ptr::null_mut())})?;
        deadline(start)?;
        let mut status=0u32;let mut n=4u32;
        ok(unsafe{WinHttpQueryHeaders(request.0,19|0x20000000,ptr::null(),
            (&mut status as *mut u32).cast(),&mut n,ptr::null_mut())})?;
        if n!=4{return Err(());}
        if status!=200{
            // The Hub answered no: keep its short code for support, never its text.
            let mut text=Vec::new();let mut b=[0u8;1024];
            loop{
                let mut got=0u32;
                if deadline(start).is_err()||unsafe{WinHttpReadData(request.0,b.as_mut_ptr().cast(),1024,&mut got)}==0||
                    text.len()+(got as usize).min(1024)>super::REFUSAL_MAX{text.clear();break;}
                if got==0{break;}
                text.extend_from_slice(&b[..(got as usize).min(1024)]);
            }
            let code=super::refusal(status,&text);
            aegis_node_core::stage::at(&format!("{} {code}",endpoint.path().rsplit('/').next().unwrap_or("")));
            return Err(());
        }
        let mut response=Body(Vec::new());
        let mut chunk=Body(vec![0u8;2048]);
        loop{
            deadline(start)?;
            let mut n=0u32;
            ok(unsafe{WinHttpReadData(request.0,chunk.0.as_mut_ptr().cast(),2048,&mut n)})?;
            if n>2048||response.0.len()+n as usize>12_000{return Err(());}
            if n==0{break;}
            response.0.extend(&chunk.0[..n as usize]);
        }
        deadline(start)?;
        if response.0.is_empty(){return Err(());}
        Ok(std::mem::take(&mut response.0))
    }
}
#[cfg(windows)]
pub(crate) use native::{get_public,hub_date_ms,dispatch,dispatch_give_back,dispatch_status,dispatch_agent_settings,dispatch_exact_issue,dispatch_return_receipt,dispatch_first_claim_controlled,dispatch_execution_binding_controlled,dispatch_first_return_controlled,dispatch_return_receipt_controlled,dispatch_qualification,connect_hint_stream,HintStream,StreamRead,StreamOpen,RequestFence,dispatch_status_fenced,dispatch_next_event_fenced,dispatch_events_fenced,dispatch_exact_issue_fenced,dispatch_running_controlled};
#[cfg(test)]
mod tests{
    #[test]fn a_refusal_keeps_the_code_word_only(){
        assert_eq!(refusal(403,br#"{"status":"ERROR","error":{"code":"CAPABILITY_DENIED","message":"secret text"}}"#),"hub 403 CAPABILITY_DENIED");
        assert_eq!(refusal(503,b"<html>"),"hub 503");
        for (s,no) in [(409,true),(403,true),(404,true),(401,false),(200,false),(408,false),(429,false),(500,false),(503,false)]{assert_eq!(is_refusal(s),no,"{s}");}
        assert_eq!(refusal(400,br#"{"code":"lower case"}"#),"hub 400");
        assert_eq!(refusal(401,br#"{"error": {"code": "UNAUTHENTICATED_CLAIM"}}"#),"hub 401 UNAUTHENTICATED_CLAIM","a space changes nothing");
        for (body,why) in [(&br#"{"error":{"code":"UNAUTHENTICATED_CLAIM2"}}"#[..],"alike"),(br#"{"error":{"code":"UNAUTHENTICATED_CLAIM""#,"half an answer"),
            (br#"{"code":"UNAUTHENTICATED_CLAIM"}"#,"another place"),(br#"{"message":"\"code\":\"UNAUTHENTICATED_CLAIM\""}"#,"in a text"),(br#"{"error":"UNAUTHENTICATED_CLAIM"}"#,"another form"),
            (br#"{"error":{"code":""}}"#,"empty"),(b"","nothing")]{assert_eq!(refusal(401,body),"hub 401","{why}");}
    }
    #[test]fn origin_host_port_from_config_only(){
        assert_eq!(host_port("https://hub.aegishome.org"),Some(("hub.aegishome.org",443)));
        assert_eq!(host_port("https://hub.example:8443"),Some(("hub.example",8443)));
        assert_eq!(host_port(""),None);assert_eq!(host_port("http://hub.example"),None);
    }
    use super::*;
    fn fields()->[(&'static str,&'static str);7]{[
        ("grant_type","authorization_code"),("client_id",CLIENT),("code","synthetic"),
        ("redirect_uri","http://127.0.0.1:49331/device/return"),("code_verifier","synthetic"),
        ("device_issued_at","100"),("device_signature","a+b/=")]}
    #[test]fn node_status_uses_only_exact_node_bearer_and_read_envelope(){
        let key=format!("aaw_nod_{}_{}","1".repeat(12),"2".repeat(48));
        let raw=serde_json::to_vec(&serde_json::json!({"credential":key})).unwrap();
        assert_eq!(status_input(origin_pin(),&raw).unwrap(),(key.as_str(),None));
        let build="d".repeat(64);
        let named=serde_json::to_vec(&serde_json::json!({"credential":key,"build_manifest_sha256":build})).unwrap();
        assert_eq!(status_input(origin_pin(),&named).unwrap(),(key.as_str(),Some(build.clone())));
        assert!(status_input(origin_pin(),&serde_json::to_vec(&serde_json::json!({"credential":key,"build_manifest_sha256":"X"})).unwrap()).is_err());
        assert!(status_input("https://other.example",&raw).is_err());
        assert!(status_input(origin_pin(),br#"{"credential":"aaw_agt_invalid"}"#).is_err());
        assert!(status_input(origin_pin(),&serde_json::to_vec(&serde_json::json!({"credential":key,"extra":1})).unwrap()).is_err());
        let body=status_body(&format!("req_{}","3".repeat(64)),None).unwrap();
        let unchanged=read_body(&format!("req_{}","3".repeat(64)),None).unwrap();
        assert_eq!(body.0,unchanged.0,"without a build the request bytes are exactly the old read");
        let v:serde_json::Value=serde_json::from_slice(&body.0).unwrap();
        assert_eq!(v["payload"],serde_json::json!({}));
        let named=status_body(&format!("req_{}","3".repeat(64)),Some(&"d".repeat(64))).unwrap();
        let v:serde_json::Value=serde_json::from_slice(&named.0).unwrap();
        assert_eq!(v["payload"],serde_json::json!({"build_manifest_sha256":"d".repeat(64)}));
        assert!(v["idempotency_key"].is_null());
        assert!(!String::from_utf8_lossy(&body.0).contains(&key));
    }
    #[test]fn status_requires_authoritative_success_envelope(){
        let v=serde_json::json!({"schema_version":"aegis.hearthwork.v0","status":"OK",
            "error":null,"provenance":{"source_of_truth":"c05_do","authoritative_ref":"fixture"},
            "data":{"node":{}}});
        assert_eq!(status_data(&serde_json::to_vec(&v).unwrap()).unwrap(),br#"{"node":{}}"#);
        for (field,value) in [("status",serde_json::json!("DEGRADED")),("error",serde_json::json!({})),
            ("provenance",serde_json::json!({"source_of_truth":"cache"}))]{
            let mut bad=v.clone();bad[field]=value;
            assert!(status_data(&serde_json::to_vec(&bad).unwrap()).is_err());
        }
    }
    #[test]fn mutation_envelope_uses_only_original_key(){
        let id=format!("req_{}","1".repeat(64));
        let body=mutation_body(&id,"original_key",serde_json::json!({"issue_id":"m1","resource_profile":"cpu_time_us_v1"})).unwrap();
        let v:serde_json::Value=serde_json::from_slice(&body.0).unwrap();
        assert_eq!(v["request_id"],id);assert_eq!(v["idempotency_key"],"original_key");
        let sent=|p|String::from_utf8(mutation_body(&id,"original_key",p).unwrap().0.clone()).unwrap();
        assert!(sent(serde_json::json!({"execution_mode":"NODE","resource_profile":"p","issue_id":"m1"}))
            .contains(r#""payload":{"issue_id":"m1","resource_profile":"p","execution_mode":"NODE"}"#));
        assert!(sent(serde_json::json!({"content":"a \"b\"\n","issue_id":"m1","criteria_revision":1,"execution_return":{
            "cpu_usage":{"used_cpu_us":7,"attempt_id":1,"reserved_cpu_us":20},"node_proof":{"signature_b64":"s","node_id":"n","key_generation":1,"issued_at_ms":5},
            "resource_profile":"p","artifact_sha256":"d","lease_id":"l"}})).contains(concat!(r#""payload":{"issue_id":"m1","criteria_revision":1,"content":"a \"b\"\n","execution_return":{"lease_id":"l","artifact_sha256":"d","resource_profile":"p","#,
            r#""node_proof":{"issued_at_ms":5,"key_generation":1,"node_id":"n","signature_b64":"s"},"cpu_usage":{"attempt_id":1,"reserved_cpu_us":20,"used_cpu_us":7}}}"#)));
        for bad in ["","short","invalid key","invalid/key"]{assert!(mutation_body(&id,bad,serde_json::json!({})).is_err());}
    }
    #[test]fn exact_form_and_encoding(){
        let body=form(origin_pin(),&fields()).unwrap();
        let s=std::str::from_utf8(&body.0).unwrap();
        assert!(s.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A49331%2Fdevice%2Freturn"));
        assert!(s.ends_with("device_signature=a%2Bb%2F%3D"));
        assert_eq!(s.split('&').count(),7);
    }
    #[test]fn unexpected_origin_or_field_denied(){
        assert!(form("https://other.example",&fields()).is_err());
        let mut f=fields();f[1].1="aegisnode_mac";assert!(form(origin_pin(),&f).is_err());
        let mut f=fields();f[6].0="code";assert!(form(origin_pin(),&f).is_err());
    }
}

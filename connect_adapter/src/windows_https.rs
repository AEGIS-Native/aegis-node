//! Internal Windows OAuth and node-status HTTPS transport. No generic URL
//! or credential export API; one application-level POST to the configured staging
//! Hub. Default Windows certificate/hostname verification is retained.
//! No actual network call in fixtures, no production activation.
use crate::windows_loopback::encode;
use crate::windows_pairing::CLIENT;
const ORIGIN:&str="https://ai-agent-world-staging.tradefabric-ops.workers.dev";
const FIELDS:[&str;7]=["grant_type","client_id","code","redirect_uri","code_verifier","device_issued_at","device_signature"];
struct Body(Vec<u8>);
impl Drop for Body{fn drop(&mut self){for b in &mut self.0{unsafe{std::ptr::write_volatile(b,0);}}}}
fn form(origin:&str,fields:&[(&str,&str)])->Result<Body,()>{
    if origin!=ORIGIN||fields.len()!=FIELDS.len()||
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
struct StatusInput<'a>{#[serde(borrow)]credential:&'a str}
fn status_input<'a>(origin:&str,payload:&'a [u8])->Result<&'a str,()>{
    if origin!=ORIGIN||payload.is_empty()||payload.len()>1024{return Err(());}
    let r:StatusInput<'_>=serde_json::from_slice(payload).map_err(|_|())?;
    if !valid_bearer(r.credential,"aaw_nod_"){return Err(());}
    Ok(r.credential)
}
fn valid_bearer(credential:&str,kind:&str)->bool{
    credential.strip_prefix(kind).and_then(|s|s.split_once('_')).is_some_and(|(a,b)|
        a.len()==12&&b.len()==48&&a.bytes().chain(b.bytes()).all(crate::node_enrollment::lower_hex))
}
fn status_body(request_id:&str)->Result<Body,()>{
    read_body(request_id,None)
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
    Ok(Body(serde_json::to_vec(&v).map_err(|_|())?))
}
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
#[cfg(windows)]
mod native{
    use super::*;
    use std::{ffi::c_void,ptr,time::{Instant,Duration}};
    type H=*mut c_void;
    const HOST:&str="ai-agent-world-staging.tradefabric-ops.workers.dev";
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
    enum Endpoint{Token,NodeStatus,AgentSettings,ExactIssue,ExecutionReceipt,FirstClaim,FirstReturn,EventsNext,CapacityReport}
    impl Endpoint{
        fn path(&self)->&'static str{match self{Self::Token=>"/oauth/token",Self::NodeStatus=>"/api/v2/hw/identity.node.status",Self::AgentSettings=>"/api/v2/hw/agent.settings.get",Self::ExactIssue=>"/api/v2/hw/contract.get",Self::ExecutionReceipt=>"/api/v2/hw/review.get",Self::FirstClaim=>"/api/v2/hw/lease.claim",Self::FirstReturn=>"/api/v2/hw/review.submit",Self::EventsNext=>"/api/v2/hw/events.next",Self::CapacityReport=>"/api/v2/hw/identity.node.capacity.report"}}
        fn content_type(&self)->&'static str{match self{Self::Token=>"application/x-www-form-urlencoded",Self::NodeStatus|Self::AgentSettings|Self::ExactIssue|Self::ExecutionReceipt|Self::FirstClaim|Self::FirstReturn|Self::EventsNext|Self::CapacityReport=>"application/json"}}
    }
    pub(crate) fn dispatch(origin:&str,fields:&[(&str,&str)])->Result<Vec<u8>,()>{
        post(Endpoint::Token,form(origin,fields)?,None)
    }
    pub(crate) fn dispatch_status(origin:&str,payload:&[u8])->Result<Vec<u8>,()>{
        read_contract(Endpoint::NodeStatus,status_input(origin,payload)?,None)
    }
    // Existing Connect identity-check uses this exact read with the
    // STANDARD agent's bearer. No caller-supplied route or agent payload.
    pub(crate) fn dispatch_agent_settings(origin:&str,credential:&str)->Result<Vec<u8>,()>{
        if origin!=ORIGIN||!valid_bearer(credential,"aaw_agt_"){return Err(());}
        read_contract(Endpoint::AgentSettings,credential,None)
    }
    // Only the existing addressed agent feed, one row per explicit wake.
    // No socket creation, timer, generic route, credentials export or retry.
    /// One explicit evidence submission. Unknown capacity is reported as
    /// null: qualification measures safety bounds, not available capacity.
    pub(crate) fn dispatch_trial_evidence(origin:&str,credential:&str,node:&str,
        manifest:&str,aggregate:&str,now:u64,expiry:u64)->Result<(),()>{
        use aegis_node_core::admission::JSON_SAFE_MAX;
        let hex=|h:&str|h.len()==64&&h.bytes().all(crate::node_enrollment::lower_hex)&&h.bytes().any(|b|b!=b'0');
        if origin!=ORIGIN||!valid_bearer(credential,"aaw_nod_")||!crate::node_enrollment::id(node,"nod_")||
            !hex(manifest)||!hex(aggregate)||now==0||expiry<=now||expiry>JSON_SAFE_MAX||
            expiry-now>60_000{return Err(());}
        let id=request_id()?;
        let payload=serde_json::json!({"observed_at_ms":now,"expires_at_ms":expiry,
            "compute_units":null,"ai_tokens":null,"profile":"cpu_time_us_v1",
            "windows_trial_evidence":{"build_manifest_sha256":manifest,"qualification_aggregate_sha256":aggregate}});
        let body=mutation_body(&id,&id,payload)?;
        let raw=Body(post(Endpoint::CapacityReport,body,Some(credential))?);
        let data:serde_json::Value=serde_json::from_slice(&status_data(&raw.0)?).map_err(|_|())?;
        if data["node_id"].as_str()!=Some(node)||data["observed_at_ms"].as_u64()!=Some(now)||
            data["expires_at_ms"].as_u64().is_none_or(|n|n<=now||n>expiry)||
            data["recorded"].as_bool().is_none()||data["trial_evidence_recorded"]!=true||
            data["admission_authority"]!=false||data["capacity_source"]!="NODE_REPORTED"{return Err(());}
        Ok(())
    }
    pub(crate) fn dispatch_next_event(origin:&str,credential:&str,after:u64)->Result<Vec<u8>,()>{
        if origin!=ORIGIN||!valid_bearer(credential,"aaw_agt_")||after>aegis_node_core::admission::JSON_SAFE_MAX{return Err(());}
        let body=envelope_body(&request_id()?,serde_json::json!({"after":after,"limit":1}))?;
        let raw=Body(post(Endpoint::EventsNext,body,Some(credential))?);
        status_data(&raw.0)
    }
    pub(crate) fn dispatch_exact_issue(origin:&str,credential:&str,issue:&str)->Result<Vec<u8>,()>{
        if origin!=ORIGIN||!valid_bearer(credential,"aaw_agt_")||!crate::exact_cpu_contract::safe_id(issue){return Err(());}
        read_contract(Endpoint::ExactIssue,credential,Some(issue))
    }
    pub(crate) fn dispatch_claim_receipt(origin:&str,credential:&str,hold:&aegis_node_core::device::ClaimHold)->Result<Vec<u8>,()>{
        if origin!=ORIGIN||!valid_bearer(credential,"aaw_agt_")||
            !crate::exact_cpu_contract::safe_id(&hold.mission)||
            !(8..=80).contains(&hold.key.len())||!hold.key.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-')){
            return Err(());
        }
        let id=request_id()?;
        let payload=serde_json::json!({"issue_id":hold.mission,"claim_receipt":{"retry_key":hold.key,
            "resource_profile":aegis_node_core::admission::CPU_TIME_US_V1}});
        let raw=Body(post(Endpoint::ExactIssue,envelope_body(&id,payload)?,Some(credential))?);
        status_data(&raw.0)
    }
    pub(crate) fn dispatch_return_receipt(origin:&str,credential:&str,payload:serde_json::Value)->Result<Vec<u8>,()>{
        dispatch_return_receipt_controlled(origin,credential,payload,None)
    }
    pub(crate) fn dispatch_return_receipt_controlled(origin:&str,credential:&str,payload:serde_json::Value,
        fence:Option<&RequestFence<'_>>)->Result<Vec<u8>,()>{
        if origin!=ORIGIN||!valid_bearer(credential,"aaw_agt_")||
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
        fence:&RequestFence<'_>)->Result<crate::claim_receipt::ClaimedLease,()>{
        if origin!=ORIGIN||!valid_bearer(credential,"aaw_agt_")||
            !crate::exact_cpu_contract::safe_id(&hold.mission)||!crate::exact_cpu_contract::safe_id(&hold.agent)||
            hold.required.ai_tokens!=0||hold.required.compute_units==0||
            hold.required.compute_units>aegis_node_core::admission::JSON_SAFE_MAX||
            hold.policy_revision==0||hold.policy_revision>aegis_node_core::admission::JSON_SAFE_MAX{return Err(());}
        let body=mutation_body(&request_id()?,&hold.key,serde_json::json!({"issue_id":hold.mission,
            "resource_profile":aegis_node_core::admission::CPU_TIME_US_V1}))?;
        let raw=Body(post_fenced(Endpoint::FirstClaim,body,credential,fence)?);
        crate::claim_receipt::parse_first_cpu_claim(&status_data(&raw.0)?,hold)
    }
    pub(crate) fn dispatch_execution_binding_controlled(origin:&str,credential:&str,issue:&str,
        fence:&RequestFence<'_>)->Result<Vec<u8>,()>{
        if origin!=ORIGIN||!valid_bearer(credential,"aaw_agt_")||!crate::exact_cpu_contract::safe_id(issue){return Err(());}
        let body=envelope_body(&request_id()?,serde_json::json!({"issue_id":issue,"execution_binding":true}))?;
        let raw=Body(post_fenced(Endpoint::ExactIssue,body,credential,fence)?);
        status_data(&raw.0)
    }
    pub(crate) fn dispatch_first_return_controlled(origin:&str,credential:&str,handle:&str,
        c:&aegis_node_core::Candidate,spool:&[u8],intent:&[u8],fence:&RequestFence<'_>)->Result<crate::return_receipt::ReturnState,()>{
        if origin!=ORIGIN||!valid_bearer(credential,"aaw_agt_"){return Err(());}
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
        pub(crate) fn receive(&self,signals:&Signals,remaining_ms:u64)->Result<StreamRead,()>{
            let start=Instant::now();
            let mut data=[0u8;128];let mut used=0usize;
            loop{
                let left=remaining_ms.saturating_sub(start.elapsed().as_millis().min(u64::MAX as u128) as u64);
                if left==0||!signals.clear(){return Ok(StreamRead::End);}
                if used==data.len(){return Err(());}
                let rc=unsafe{WinHttpWebSocketReceive(self.socket.0,self.state.buffer.get().cast(),
                    (data.len()-used) as u32,ptr::null_mut(),ptr::null_mut())};
                if rc!=0&&rc!=997{return if retryable(rc){Ok(StreamRead::Retry)}else{Err(())};}
                let Some(completion)=self.state.wait(signals,left)? else{return Ok(StreamRead::End);};
                match completion{
                    Completion::Error(e) if retryable(e)=>return Ok(StreamRead::Retry),
                    Completion::Read(_,4)=>{
                        let mut code=0u16;let mut n=0u32;let mut reason=[0u8;123];
                        if unsafe{WinHttpWebSocketQueryCloseStatus(self.socket.0,&mut code,reason.as_mut_ptr().cast(),123,&mut n)}!=0{
                            return Err(());
                        }
                        // Revoked/expired/normal/policy closes are terminal.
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
        if origin!=ORIGIN||!valid_bearer(bearer,"aaw_agt_"){return Err(());}
        if !signals.clear()||remaining_ms==0{return Ok(StreamOpen::End);}
        let start=Instant::now();
        let left=||remaining_ms.min(20_000).saturating_sub(start.elapsed().as_millis().min(u64::MAX as u128) as u64);
        let agent=wide("AegisNode-Windows/0.1");
        let session=Handle::new(unsafe{WinHttpOpen(agent.as_ptr(),1,ptr::null(),ptr::null(),0x10000000)})?;
        ok(unsafe{WinHttpSetTimeouts(session.0,4000,4000,4000,4000)})?;
        option(&session,84,0x00000800|0x00002000)?;
        let host=wide(HOST);
        let connection=Handle::new(unsafe{WinHttpConnect(session.0,host.as_ptr(),443,0)})?;
        let method=wide("GET");let path=wide("/api/v2/hub/stream/non-displacing");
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
        let bearer=status_input(origin,payload)?;
        let raw=Body(post_fenced(Endpoint::NodeStatus,status_body(&request_id()?)?,bearer,fence)?);
        status_data(&raw.0)
    }
    pub(crate) fn dispatch_next_event_fenced(origin:&str,credential:&str,after:u64,fence:&RequestFence<'_>)->Result<Vec<u8>,()>{
        if origin!=ORIGIN||!valid_bearer(credential,"aaw_agt_")||after>aegis_node_core::admission::JSON_SAFE_MAX{return Err(());}
        let body=envelope_body(&request_id()?,serde_json::json!({"after":after,"limit":1}))?;
        let raw=Body(post_fenced(Endpoint::EventsNext,body,credential,fence)?);
        status_data(&raw.0)
    }
    pub(crate) fn dispatch_exact_issue_fenced(origin:&str,credential:&str,issue:&str,fence:&RequestFence<'_>)->Result<Vec<u8>,()>{
        if origin!=ORIGIN||!valid_bearer(credential,"aaw_agt_")||!crate::exact_cpu_contract::safe_id(issue){return Err(());}
        let raw=Body(post_fenced(Endpoint::ExactIssue,read_body(&request_id()?,Some(issue))?,credential,fence)?);
        status_data(&raw.0)
    }
    fn post_controlled(endpoint:Endpoint,body:Body,bearer:&str,fence:Option<&RequestFence<'_>>)->Result<Vec<u8>,()>{
        match fence{Some(f)=>post_fenced(endpoint,body,bearer,f),None=>post(endpoint,body,Some(bearer))}
    }
    // Exact approved-turn endpoints only, with the existing original
    // idempotency key and durable intent. Closing a request never proves
    // it was not committed: every failure returns uncertainty to the core.
    fn post_fenced(endpoint:Endpoint,body:Body,bearer:&str,fence:&RequestFence<'_>)->Result<Vec<u8>,()>{
        if !matches!(endpoint,Endpoint::NodeStatus|Endpoint::EventsNext|Endpoint::ExactIssue|
            Endpoint::ExecutionReceipt|Endpoint::FirstClaim|Endpoint::FirstReturn){return Err(());}
        let start=Instant::now();
        if fence.left(start)==0{return Err(());}
        let agent=wide("AegisNode-Windows/0.1");
        let session=Handle::new(unsafe{WinHttpOpen(agent.as_ptr(),1,ptr::null(),ptr::null(),0x10000000)})?;
        ok(unsafe{WinHttpSetTimeouts(session.0,4000,4000,4000,4000)})?;
        option(&session,84,0x00000800|0x00002000)?;
        let host=wide(HOST);
        let connection=Handle::new(unsafe{WinHttpConnect(session.0,host.as_ptr(),443,0)})?;
        let method=wide("POST");let path=wide(endpoint.path());
        let request=Handle::new(unsafe{WinHttpOpenRequest(connection.0,method.as_ptr(),path.as_ptr(),
            ptr::null(),ptr::null(),ptr::null(),0x00800000)})?;
        option(&request,63,1|2|4|8)?;
        let mut headers=Header(format!("Content-Type: {}\r\nAccept: application/json\r\nCache-Control: no-store\r\nAuthorization: Bearer ",
            endpoint.content_type()).encode_utf16().collect());
        headers.0.extend(bearer.encode_utf16());headers.0.extend("\r\n".encode_utf16());headers.0.push(0);
        let state=AsyncState::with_body(headers,Some(body))?;
        let context=request_context(&request,&state)?;
        if fence.left(start)==0{return Err(());}
        let body=state.body.as_ref().ok_or(())?;
        let len=u32::try_from(body.0.len()).map_err(|_|())?;
        ok(unsafe{WinHttpSendRequest(request.0,state.headers.0.as_ptr(),(state.headers.0.len()-1) as u32,
            body.0.as_ptr() as *mut c_void,len,len,context)})?;
        if !matches!(fence.wait(&state,start)?,Completion::Sent){return Err(());}
        if fence.left(start)==0{return Err(());}
        ok(unsafe{WinHttpReceiveResponse(request.0,ptr::null_mut())})?;
        if !matches!(fence.wait(&state,start)?,Completion::Headers){return Err(());}
        let mut status=0u32;let mut n=4u32;
        ok(unsafe{WinHttpQueryHeaders(request.0,19|0x20000000,ptr::null(),
            (&mut status as *mut u32).cast(),&mut n,ptr::null_mut())})?;
        if n!=4||status!=200{return Err(());}
        let mut response=Body(Vec::new());
        loop{
            if fence.left(start)==0{return Err(());}
            // Async WinHTTP requires NULL byte-count output. READ_COMPLETE
            // supplies the byte count; the callback never starts another read.
            ok(unsafe{WinHttpReadData(request.0,state.buffer.get().cast(),2048,ptr::null_mut())})?;
            let Completion::Read(n,0)=fence.wait(&state,start)? else{return Err(());};
            if n>2048||response.0.len()+n as usize>12_000{return Err(());}
            if n==0{break;}
            response.0.extend_from_slice(unsafe{&(&*state.buffer.get())[..n as usize]});
        }
        if fence.left(start)==0||response.0.is_empty(){return Err(());}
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
        let host=wide(HOST);
        let connection=Handle::new(unsafe{WinHttpConnect(session.0,host.as_ptr(),443,0)})?;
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
        if n!=4||status!=200{return Err(());}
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
pub(crate) use native::{dispatch,dispatch_status,dispatch_agent_settings,dispatch_exact_issue,dispatch_claim_receipt,dispatch_return_receipt,dispatch_first_claim_controlled,dispatch_execution_binding_controlled,dispatch_first_return_controlled,dispatch_return_receipt_controlled,dispatch_next_event,dispatch_trial_evidence,connect_hint_stream,HintStream,StreamRead,StreamOpen,RequestFence,dispatch_status_fenced,dispatch_next_event_fenced,dispatch_exact_issue_fenced};
#[cfg(test)]
mod tests{
    use super::*;
    fn fields()->[(&'static str,&'static str);7]{[
        ("grant_type","authorization_code"),("client_id",CLIENT),("code","synthetic"),
        ("redirect_uri","http://127.0.0.1:49331/device/return"),("code_verifier","synthetic"),
        ("device_issued_at","100"),("device_signature","a+b/=")]}
    #[test]fn node_status_uses_only_exact_node_bearer_and_read_envelope(){
        let key=format!("aaw_nod_{}_{}","1".repeat(12),"2".repeat(48));
        let raw=serde_json::to_vec(&serde_json::json!({"credential":key})).unwrap();
        assert_eq!(status_input(ORIGIN,&raw).unwrap(),key);
        assert!(status_input("https://other.example",&raw).is_err());
        assert!(status_input(ORIGIN,br#"{"credential":"aaw_agt_invalid"}"#).is_err());
        assert!(status_input(ORIGIN,&serde_json::to_vec(&serde_json::json!({"credential":key,"extra":1})).unwrap()).is_err());
        let body=status_body(&format!("req_{}","3".repeat(64))).unwrap();
        let v:serde_json::Value=serde_json::from_slice(&body.0).unwrap();
        assert_eq!(v["payload"],serde_json::json!({}));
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
        for bad in ["","short","invalid key","invalid/key"]{assert!(mutation_body(&id,bad,serde_json::json!({})).is_err());}
    }
    #[test]fn exact_form_and_encoding(){
        let body=form(ORIGIN,&fields()).unwrap();
        let s=std::str::from_utf8(&body.0).unwrap();
        assert!(s.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A49331%2Fdevice%2Freturn"));
        assert!(s.ends_with("device_signature=a%2Bb%2F%3D"));
        assert_eq!(s.split('&').count(),7);
    }
    #[test]fn unexpected_origin_or_field_denied(){
        assert!(form("https://other.example",&fields()).is_err());
        let mut f=fields();f[1].1="aegisnode_mac";assert!(form(ORIGIN,&f).is_err());
        let mut f=fields();f[6].0="code";assert!(form(ORIGIN,&f).is_err());
    }
}

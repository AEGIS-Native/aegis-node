//! Existing personal enrollment transaction exposed to a trusted Android
//! host through synchronous callbacks. No direct network or activation.
use crate::{native_device_crypto::{NativeDeviceCrypto,NativeKeyOps},
    node_enrollment::Platform,personal_enrollment::{self,PersonalEnrollment,PersonalEnrollmentVault,EnrollError}};
use std::{cell::Cell,ffi::c_void,panic::{catch_unwind,AssertUnwindSafe}};

type Call=unsafe extern "C" fn(*mut c_void,u32,*const u8,usize,*mut u8,usize)->i32;
#[derive(Clone,Copy)]
struct Host{context:*mut c_void,call:Call}
impl Host{
    fn op(&self,op:u32,input:&[u8],capacity:usize)->Result<Vec<u8>,()>{
        let mut output=vec![0;capacity];
        let result=unsafe{(self.call)(self.context,op,input.as_ptr(),input.len(),output.as_mut_ptr(),capacity)};
        if result<0||result as usize>capacity{return Err(());}
        output.truncate(result as usize);Ok(output)
    }
    fn fixed(&self,op:u32,input:&[u8],size:usize)->Result<Vec<u8>,()>{
        let out=self.op(op,input,size)?;
        if out.len()!=size{return Err(());}Ok(out)
    }
}
impl NativeKeyOps for Host{
    fn platform(&self)->Platform{Platform::Android}
    fn public_key(&mut self)->Result<Vec<u8>,()>{self.fixed(1,&[],32)}
    fn sha256(&mut self,b:&[u8])->Result<Vec<u8>,()>{self.fixed(2,b,32)}
    fn sign_ed25519(&mut self,b:&[u8])->Result<Vec<u8>,()>{self.fixed(3,b,64)}
}
impl PersonalEnrollmentVault for Host{
    fn reserve(&mut self,tag:&[u8;32])->Result<(),EnrollError>{
        self.fixed(4,tag,0).map(|_|()).map_err(|_|{diag(stage::RESERVE,0);EnrollError::Occupied})
    }
    fn publish(&mut self,tag:&[u8;32],record:&[u8])->Result<(),EnrollError>{
        let mut data=Vec::with_capacity(32+record.len());
        data.extend_from_slice(tag);data.extend_from_slice(record);
        let r=self.fixed(6,&data,0);data.fill(0);
        r.map(|_|()).map_err(|_|{diag(stage::PUBLISH,0);EnrollError::Uncertain})
    }
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Request{origin:String,owner_id:String,agent_id:Option<String>,node_id:String,label:String,connect_code:String}

// Same contract-v0 envelope and c05_do provenance checks as the existing
// node-enrollment-pipe. The TLS callback must independently verify HTTP
// success and origin; neither HTTP success nor this envelope grants work.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    schema_version:String,status:String,observed_at_utc:String,
    provenance:Provenance,error:serde_json::Value,data:serde_json::Value,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Provenance{source_of_truth:String,authoritative_ref:String}
pub(crate) fn checked_data(raw:&[u8])->Result<Vec<u8>,()>{checked_data_labelled(raw).map_err(|_|())}
// Err carries a closed label: 0 = not a parseable envelope, else the first
// refused envelope field (see envelope_check). Same verdict as before.
fn checked_data_labelled(raw:&[u8])->Result<Vec<u8>,u8>{
    use envelope_check as e;
    if raw.is_empty()||raw.len()>16384{return Err(e::SIZE);}
    let r:Envelope=serde_json::from_slice(raw).map_err(|_|0u8)?;
    if r.schema_version!="aegis.hearthwork.v0"{return Err(e::SCHEMA);}
    if r.status!="OK"{return Err(e::STATUS);}
    if r.observed_at_utc.is_empty(){return Err(e::OBSERVED_AT);}
    if r.provenance.source_of_truth!="c05_do"{return Err(e::SOURCE_OF_TRUTH);}
    if r.provenance.authoritative_ref.is_empty(){return Err(e::AUTHORITATIVE_REF);}
    if !r.error.is_null(){return Err(e::ERROR_PRESENT);}
    if !r.data.is_object(){return Err(e::DATA_NOT_OBJECT);}
    serde_json::to_vec(&r.data).map_err(|_|0u8)
}
mod envelope_check{
    pub const SCHEMA:u8=1;pub const STATUS:u8=2;pub const OBSERVED_AT:u8=3;pub const SOURCE_OF_TRUTH:u8=4;
    pub const AUTHORITATIVE_REF:u8=5;pub const ERROR_PRESENT:u8=6;pub const DATA_NOT_OBJECT:u8=7;pub const SIZE:u8=8;
}
/// Closed enrollment-failure labels handed to the host as op 23 (two bytes:
/// stage, check). Labels only: no field value, body, code or credential.
/// They never change the result, never authorize a retry.
pub(crate) mod stage{
    pub const REQUEST:u8=1;pub const DEVICE_KEY:u8=2;pub const BEFORE_DISPATCH:u8=3;pub const RESERVE:u8=4;
    pub const TRANSPORT:u8=5;pub const ENVELOPE_PARSE:u8=6;pub const ENVELOPE_FIELD:u8=7;
    pub const RESPONSE_WINDOW:u8=8;pub const ACCEPT:u8=9;pub const PUBLISH:u8=10;pub const PANIC:u8=11;
}
thread_local!{static DIAG:Cell<[u8;2]>=const{Cell::new([0,0])};}
// First label wins: the earliest refusal is the cause.
fn diag(s:u8,c:u8){DIAG.with(|d|if d.get()[0]==0{d.set([s,c])})}

fn execute(host:Host,request:&[u8])->Result<(),()>{
    let r:Request=serde_json::from_slice(request).map_err(|_|diag(stage::REQUEST,0))?;
    let req=PersonalEnrollment{origin:&r.origin,owner_id:&r.owner_id,agent_id:r.agent_id.as_deref(),
        node_id:&r.node_id,label:&r.label,connect_code:&r.connect_code};
    let mut vault=host;
    let mut crypto=NativeDeviceCrypto::bind(host,Platform::Android).map_err(|_|diag(stage::DEVICE_KEY,0))?;
    // Local clock readings, kept only to label a response-window refusal.
    let clocks=std::cell::RefCell::new(Vec::<u64>::with_capacity(3));
    let dispatched=Cell::new(false);
    // The trusted host owns the origin and the transport. Its callback
    // receives the exact origin AND canonical payload, and must validate the
    // existing authenticated envelope before returning raw data.
    let result=personal_enrollment::enroll_personal(&mut vault,Platform::Android,&req,&mut crypto,
        ||{let t=host.fixed(7,&[],8).ok().and_then(|b|b.try_into().ok()).map(u64::from_le_bytes).unwrap_or(0);
            clocks.borrow_mut().push(t);t},
        |origin,payload|{
            let mut bytes=serde_json::to_vec(&serde_json::json!({
                "origin":origin,"payload":serde_json::from_slice::<serde_json::Value>(payload).map_err(|_|())?
            })).map_err(|_|())?;
            let result=host.op(5,&bytes,16384);bytes.fill(0);
            let mut raw=result.map_err(|_|diag(stage::TRANSPORT,0))?;
            let data=checked_data_labelled(&raw).map_err(|k|diag(if k==0{stage::ENVELOPE_PARSE}else{stage::ENVELOPE_FIELD},k));
            raw.fill(0);
            if data.is_ok(){dispatched.set(true);}
            data.map_err(|_|())
        }).map(|_|());
    if result.is_err(){
        let c=clocks.borrow();
        // enroll_personal reads the clock at issue, before dispatch, and on receipt.
        let window=dispatched.get()&&c.len()>=3&&(c[2]<c[1]||c[2]-c[1]>=20_000);
        let check=crate::node_enrollment::last_accept_check();
        if !dispatched.get(){diag(stage::BEFORE_DISPATCH,0);}
        else if window{diag(stage::RESPONSE_WINDOW,0);}
        else if check!=0{diag(stage::ACCEPT,check);}
    }
    result.map_err(|_|())
}
/// 0 means verified enrollment record durably published; -1 means failure
/// or uncertainty, NEVER permission to retry. No bearer returned.
/// # Safety
/// Caller supplies valid request/context and synchronous non-unwinding
/// callbacks; host serializes key rotation and protects private payloads.
#[no_mangle]
pub unsafe extern "C" fn aegis_node_android_enroll_v1(
    context:*mut c_void,call:Option<Call>,request:*const u8,n:usize
)->i32{
    if !cfg!(any(target_os="android",test))||context.is_null()||request.is_null()||
        !(1..=4096).contains(&n){return -1;}
    let Some(call)=call else{return -1;};
    let mut bytes=unsafe{std::slice::from_raw_parts(request,n)}.to_vec();
    DIAG.with(|d|d.set([0,0]));
    let host=Host{context,call};
    let r=catch_unwind(AssertUnwindSafe(||execute(host,&bytes)));
    bytes.fill(0);
    if matches!(r,Ok(Ok(()))){return 0;}
    if r.is_err(){diag(stage::PANIC,0);}
    // Log-only hand-off of the closed label; its result is ignored and it
    // changes nothing. A host with a pending exception never sees it.
    let label=DIAG.with(|d|d.get());
    if label[0]!=0{let _=host.op(23,&label,0);}
    -1
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryRequest{origin:String,owner_id:String,agent_id:Option<String>,node_id:String}
fn recover(host:Host,request:&[u8])->Result<(),()>{
    let r:RecoveryRequest=serde_json::from_slice(request).map_err(|_|())?;
    let selection=crate::personal_recovery::PersonalRecovery{origin:&r.origin,owner_id:&r.owner_id,
        agent_id:r.agent_id.as_deref(),node_id:&r.node_id};
    let mut crypto=NativeDeviceCrypto::bind(host,Platform::Android)?;
    let mut record=host.op(8,&[],16384)?;
    let result=crate::personal_recovery::recover_personal(&record,Platform::Android,&selection,&mut crypto,
        ||host.fixed(7,&[],8).ok().and_then(|b|b.try_into().ok()).map(u64::from_le_bytes).unwrap_or(0),
        |origin,payload|{
            let mut bytes=serde_json::to_vec(&serde_json::json!({
                "origin":origin,"payload":serde_json::from_slice::<serde_json::Value>(payload).map_err(|_|())?
            })).map_err(|_|())?;
            let result=host.op(9,&bytes,16384);bytes.fill(0);
            let mut raw=result?;let data=checked_data(&raw);raw.fill(0);data
        });
    record.fill(0);
    result.map(|_|()).map_err(|_|())
}
/// Read-only recovery. No bearer or execution authority is returned.
/// # Safety
/// Same synchronous callback and valid buffer contract as enrollment.
#[no_mangle]
pub unsafe extern "C" fn aegis_node_android_recover_v1(
    context:*mut c_void,call:Option<Call>,request:*const u8,n:usize
)->i32{
    if !cfg!(any(target_os="android",test))||context.is_null()||request.is_null()||
        !(1..=4096).contains(&n){return -1;}
    let Some(call)=call else{return -1;};
    let bytes=unsafe{std::slice::from_raw_parts(request,n)};
    if matches!(catch_unwind(AssertUnwindSafe(||recover(Host{context,call},bytes))),Ok(Ok(()))){0}else{-1}
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::cell::RefCell;
    unsafe extern "C" fn cb(c:*mut c_void,op:u32,_:*const u8,_:usize,out:*mut u8,cap:usize)->i32{
        let order=unsafe{&mut *(c as *mut RefCell<Vec<u32>>)};
        order.borrow_mut().push(op);
        match op{
            1|2|3=>{unsafe{std::ptr::write_bytes(out,op as u8,cap)};cap as i32}
            7=>{unsafe{std::ptr::copy_nonoverlapping(101u64.to_le_bytes().as_ptr(),out,8)};8}
            4=>0,5=>-1,_=>-1
        }
    }
    #[test]fn rejects_non_authoritative_or_failed_envelopes(){
        let v=serde_json::json!({"schema_version":"aegis.hearthwork.v0","status":"OK",
            "observed_at_utc":"2026-12-08T00:00:00Z",
            "provenance":{"source_of_truth":"c05_do","authoritative_ref":"fixture"},"error":null,"data":{"x":1}});
        assert_eq!(checked_data(&serde_json::to_vec(&v).unwrap()).unwrap(),br#"{"x":1}"#);
        for (k,bad) in [("status",serde_json::json!("QUEUED")),("error",serde_json::json!({"code":"UNAVAILABLE"})),
            ("provenance",serde_json::json!({"source_of_truth":"github","authoritative_ref":"fixture"})),
            ("data",serde_json::json!([])),("observed_at_utc",serde_json::json!(""))]{
            let mut x=v.clone();x[k]=bad;
            assert!(checked_data(&serde_json::to_vec(&x).unwrap()).is_err());
        }
    }
    #[test]fn callback_transport_failure_has_durable_reserve_before_dispatch(){
        let mut trace=RefCell::new(Vec::<u32>::new());
        let request=serde_json::to_vec(&serde_json::json!({"origin":"https://hub.example",
            "owner_id":"own_1111111111111111","agent_id":null,"node_id":"nod_2222222222222222",
            "label":"Android","connect_code":format!("aaw_cc_{}_{}","1".repeat(8),"2".repeat(32))})).unwrap();
        let result=unsafe{aegis_node_android_enroll_v1((&mut trace as *mut RefCell<Vec<u32>>).cast(),
            Some(cb),request.as_ptr(),request.len())};
        assert_eq!(result,-1);
        let seen=trace.into_inner();
        assert!(seen.windows(2).any(|w|w==[4,5]));
        assert!(!seen.contains(&6));
    }

    // Scripted host: answers op 5 with `reply` (None = transport failure),
    // reads the clock from `clocks`, and records every op 23 label.
    struct Script{reply:Option<Vec<u8>>,clocks:Vec<u64>,ops:Vec<u32>,labels:Vec<[u8;2]>}
    unsafe extern "C" fn scripted(c:*mut c_void,op:u32,input:*const u8,n:usize,out:*mut u8,cap:usize)->i32{
        let s=unsafe{&mut *(c as *mut Script)};
        s.ops.push(op);
        match op{
            1|2|3=>{unsafe{std::ptr::write_bytes(out,op as u8,cap)};cap as i32}
            7=>{let t=if s.clocks.len()>1{s.clocks.remove(0)}else{s.clocks[0]};
                unsafe{std::ptr::copy_nonoverlapping(t.to_le_bytes().as_ptr(),out,8)};8}
            4|6=>0,
            5=>match &s.reply{Some(r) if r.len()<=cap=>{unsafe{std::ptr::copy_nonoverlapping(r.as_ptr(),out,r.len())};r.len() as i32}_=>-1},
            23=>{assert_eq!((n,cap),(2,0));let b=unsafe{std::slice::from_raw_parts(input,n)};s.labels.push([b[0],b[1]]);0}
            _=>-1
        }
    }
    fn data()->serde_json::Value{
        let fp=format!("sha256:{}","02".repeat(32));
        let pk="AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let prefix=format!("aaw_nod_{}","5".repeat(12));let cid=format!("nodcred_{}","4".repeat(16));
        serde_json::json!({"bound_tenant":"own_1111111111111111","credential":format!("{}_{}",prefix,"6".repeat(48)),
            "node":{"node_id":"nod_2222222222222222","owner_id":"own_1111111111111111","agent_id":null,"label":"Android",
                "platform":"android","public_key_b64":pk,"public_fingerprint":fp,"key_generation":1,"status":"active",
                "credential_id":cid,"created_at":100,"updated_at":100,"rotated_at":null,"revoked_at":null},
            "credential_record":{"credential_id":cid,"node_id":"nod_2222222222222222","owner_id":"own_1111111111111111",
                "agent_id":null,"key_prefix":prefix,"public_key_b64":pk,"public_fingerprint":fp,"key_generation":1,
                "issued_at":100,"expires_at":200,"revoked_at":null,"status":"ACTIVE"}})
    }
    fn envelope(d:serde_json::Value)->serde_json::Value{
        serde_json::json!({"schema_version":"aegis.hearthwork.v0","status":"OK","observed_at_utc":"2026-12-12T00:00:00Z",
            "provenance":{"source_of_truth":"c05_do","authoritative_ref":"fixture"},"error":null,"data":d})
    }
    fn run(reply:Option<Vec<u8>>,clocks:Vec<u64>)->(i32,Script){
        let mut s=Script{reply,clocks,ops:vec![],labels:vec![]};
        let request=serde_json::to_vec(&serde_json::json!({"origin":"https://hub.example",
            "owner_id":"own_1111111111111111","agent_id":null,"node_id":"nod_2222222222222222",
            "label":"Android","connect_code":format!("aaw_cc_{}_{}","1".repeat(8),"2".repeat(32))})).unwrap();
        let rc=unsafe{aegis_node_android_enroll_v1((&mut s as *mut Script).cast(),Some(scripted),request.as_ptr(),request.len())};
        (rc,s)
    }
    #[test]fn success_publishes_once_and_hands_no_label(){
        let (rc,s)=run(Some(serde_json::to_vec(&envelope(data())).unwrap()),vec![101]);
        assert_eq!(rc,0);assert_eq!(s.ops.iter().filter(|o|**o==5).count(),1);
        assert!(s.ops.contains(&6));assert!(!s.ops.contains(&23));
    }
    #[test]fn every_refusal_hands_one_closed_label_and_never_seals(){
        use crate::node_enrollment::accept_check as a;
        let mut extra=data();extra["max_nodes"]=serde_json::json!(3);
        let mut node_extra=data();node_extra["node"]["plan"]=serde_json::json!("staff");
        let mut future=data();for k in [("credential_record","issued_at"),("node","created_at"),("node","updated_at")]{future[k.0][k.1]=serde_json::json!(101+crate::node_enrollment::HUB_CLOCK_AHEAD_MS+1);}
        let mut queued=envelope(data());queued["status"]=serde_json::json!("QUEUED");
        let mut refused=envelope(serde_json::Value::Null);refused["status"]=serde_json::json!("REFUSED");
        let ok=serde_json::to_vec(&envelope(data())).unwrap();
        for (reply,clocks,want) in [
            (None,vec![101],[stage::TRANSPORT,0]),
            (Some(b"not json".to_vec()),vec![101],[stage::ENVELOPE_PARSE,0]),
            (Some(serde_json::to_vec(&queued).unwrap()),vec![101],[stage::ENVELOPE_FIELD,envelope_check::STATUS]),
            (Some(serde_json::to_vec(&refused).unwrap()),vec![101],[stage::ENVELOPE_FIELD,envelope_check::STATUS]),
            (Some(serde_json::to_vec(&envelope(extra)).unwrap()),vec![101],[stage::ACCEPT,a::PARSE_UNKNOWN_FIELD]),
            (Some(serde_json::to_vec(&envelope(node_extra)).unwrap()),vec![101],[stage::ACCEPT,a::PARSE_UNKNOWN_FIELD]),
            (Some(serde_json::to_vec(&envelope(future)).unwrap()),vec![101],[stage::ACCEPT,a::ISSUED_AT]),
            (Some(ok.clone()),vec![101,101,20_101],[stage::RESPONSE_WINDOW,0]),
        ]{
            let (rc,s)=run(reply,clocks);
            assert_eq!(rc,-1);assert_eq!(s.labels,vec![want],"{want:?}");
            assert!(!s.ops.contains(&6));assert_eq!(s.ops.iter().filter(|o|**o==5).count(),1);
            assert_eq!(*s.ops.last().unwrap(),23);
        }
    }
}

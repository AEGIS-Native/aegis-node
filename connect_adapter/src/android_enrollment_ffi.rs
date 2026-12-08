//! Existing personal enrollment transaction exposed to a trusted Android
//! host through synchronous callbacks. No direct network or activation.
use crate::{native_device_crypto::{NativeDeviceCrypto,NativeKeyOps},
    node_enrollment::Platform,personal_enrollment::{self,PersonalEnrollment,PersonalEnrollmentVault,EnrollError}};
use std::{ffi::c_void,panic::{catch_unwind,AssertUnwindSafe}};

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
        self.fixed(4,tag,0).map(|_|()).map_err(|_|EnrollError::Occupied)
    }
    fn publish(&mut self,tag:&[u8;32],record:&[u8])->Result<(),EnrollError>{
        let mut data=Vec::with_capacity(32+record.len());
        data.extend_from_slice(tag);data.extend_from_slice(record);
        let r=self.fixed(6,&data,0);data.fill(0);
        r.map(|_|()).map_err(|_|EnrollError::Uncertain)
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
pub(crate) fn checked_data(raw:&[u8])->Result<Vec<u8>,()>{
    if raw.is_empty()||raw.len()>16384{return Err(());}
    let r:Envelope=serde_json::from_slice(raw).map_err(|_|())?;
    if r.schema_version!="aegis.hearthwork.v0"||r.status!="OK"||
        r.observed_at_utc.is_empty()||r.provenance.source_of_truth!="c05_do"||
        r.provenance.authoritative_ref.is_empty()||!r.error.is_null()||!r.data.is_object(){return Err(());}
    serde_json::to_vec(&r.data).map_err(|_|())
}

fn execute(host:Host,request:&[u8])->Result<(),()>{
    let r:Request=serde_json::from_slice(request).map_err(|_|())?;
    let req=PersonalEnrollment{origin:&r.origin,owner_id:&r.owner_id,agent_id:r.agent_id.as_deref(),
        node_id:&r.node_id,label:&r.label,connect_code:&r.connect_code};
    let mut vault=host;
    let mut crypto=NativeDeviceCrypto::bind(host,Platform::Android)?;
    // The trusted host owns the origin and the transport. Its callback
    // receives the exact origin AND canonical payload, and must validate the
    // existing authenticated envelope before returning raw data.
    personal_enrollment::enroll_personal(&mut vault,Platform::Android,&req,&mut crypto,
        ||host.fixed(7,&[],8).ok().and_then(|b|b.try_into().ok()).map(u64::from_le_bytes).unwrap_or(0),
        |origin,payload|{
            let mut bytes=serde_json::to_vec(&serde_json::json!({
                "origin":origin,"payload":serde_json::from_slice::<serde_json::Value>(payload).map_err(|_|())?
            })).map_err(|_|())?;
            let result=host.op(5,&bytes,16384);bytes.fill(0);
            let mut raw=result?;let data=checked_data(&raw);raw.fill(0);data
        }).map(|_|()).map_err(|_|())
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
    let r=catch_unwind(AssertUnwindSafe(||execute(Host{context,call},&bytes)));
    bytes.fill(0);
    if matches!(r,Ok(Ok(()))){0}else{-1}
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
}

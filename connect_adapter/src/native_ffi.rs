//! Synchronous C boundary for the existing NE9 proof builder. No network,
//! credential store, allocation, or mission execution. Private key stays
//! inside the trusted native host; only fixed crypto operations cross ABI.
use crate::{native_device_crypto::{NativeDeviceCrypto,NativeKeyOps},node_enrollment::Platform,node_pop};
use std::{ffi::c_void,panic::{catch_unwind,AssertUnwindSafe}};

type Callback=unsafe extern "C" fn(*mut c_void,u32,*const u8,usize,*mut u8,usize)->i32;
struct Native{platform:Platform,context:*mut c_void,callback:Callback}
impl Native{
    fn call(&mut self,op:u32,input:&[u8],size:usize)->Result<Vec<u8>,()>{
        let mut out=vec![0;size];
        // Native caller guarantees a synchronous, non-unwinding callback.
        let rc=unsafe{(self.callback)(self.context,op,input.as_ptr(),input.len(),out.as_mut_ptr(),size)};
        if rc!=0{return Err(());}
        Ok(out)
    }
}
impl NativeKeyOps for Native{
    fn platform(&self)->Platform{self.platform}
    fn public_key(&mut self)->Result<Vec<u8>,()>{self.call(1,&[],32)}
    fn sha256(&mut self,bytes:&[u8])->Result<Vec<u8>,()>{self.call(2,bytes,32)}
    fn sign_ed25519(&mut self,bytes:&[u8])->Result<Vec<u8>,()>{self.call(3,bytes,64)}
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Request{origin:String,code:String,node:String,issued_at_ms:u64}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ExchangeRequest{origin:String,code_sha256_hex:String,expected_public_key_b64:String,issued_at_ms:u64}
fn proof(native:Native,request:&[u8],exchange:bool)->Result<Vec<u8>,()>{
    let platform=native.platform;
    let mut c=NativeDeviceCrypto::bind(native,platform)?;
    let p=if exchange{
        let r:ExchangeRequest=serde_json::from_slice(request).map_err(|_|())?;
        node_pop::device_exchange(&mut c,&r.origin,&r.code_sha256_hex,&r.expected_public_key_b64,r.issued_at_ms)
    }else{
        let r:Request=serde_json::from_slice(request).map_err(|_|())?;
        node_pop::enrollment(&mut c,&r.origin,&r.code,&r.node,r.issued_at_ms)
    }.map_err(|_|())?;
    serde_json::to_vec(&serde_json::json!({
        "public_key_b64":p.public_key_b64,
        "signature_b64":p.signature_b64,
        "issued_at_ms":p.issued_at_ms,
        "public_key_fingerprint":p.public_key_fingerprint.iter().map(|b|format!("{b:02x}")).collect::<String>()
    })).map_err(|_|())
}
/// Returns positive JSON byte count or -1 on failure. No NUL terminator.
/// # Safety
/// Valid caller-owned buffers for the stated lengths, non-overlapping with
/// each other or callback storage; callback/context valid for the entire
/// synchronous invocation, no unwinding or concurrent key rotation.
#[no_mangle]
pub unsafe extern "C" fn aegis_node_native_enrollment_proof_v1(
    platform:u32,context:*mut c_void,callback:Option<Callback>,
    request:*const u8,request_len:usize,out:*mut u8,out_len:usize
)->i32{
    unsafe{proof_ffi(platform,context,callback,request,request_len,out,out_len,false)}
}
/// Same buffer and synchronous callback safety contract as enrollment proof.
/// No raw authorization code, verifier, credentials, transport or storage.
#[no_mangle]
pub unsafe extern "C" fn aegis_node_native_device_exchange_proof_v1(
    platform:u32,context:*mut c_void,callback:Option<Callback>,
    request:*const u8,request_len:usize,out:*mut u8,out_len:usize
)->i32{
    unsafe{proof_ffi(platform,context,callback,request,request_len,out,out_len,true)}
}
unsafe fn proof_ffi(platform:u32,context:*mut c_void,callback:Option<Callback>,
    request:*const u8,request_len:usize,out:*mut u8,out_len:usize,exchange:bool)->i32{
    if request.is_null()||out.is_null()||context.is_null()||
        !(1..=4096).contains(&request_len)||out_len!=512{return -1;}
    let Some(callback)=callback else{return -1;};
    let platform=match platform{
        1 if cfg!(any(target_os="macos",test))=>Platform::Macos,
        2 if cfg!(any(target_os="android",test))=>Platform::Android,
        // Proof only; no Windows enrollment/transport/runtime is opened here.
        3 if cfg!(any(windows,test))=>Platform::Windows,
        _=>return -1,
    };
    // Copy before crossing the callback boundary. Output is written only
    // after all checks; no partially returned proof.
    let request=unsafe{std::slice::from_raw_parts(request,request_len)}.to_vec();
    match catch_unwind(AssertUnwindSafe(||proof(Native{platform,context,callback},&request,exchange))){
        Ok(Ok(bytes)) if !bytes.is_empty()&&bytes.len()<=out_len=>{
            unsafe{std::ptr::copy_nonoverlapping(bytes.as_ptr(),out,bytes.len());}
            bytes.len() as i32
        }
        _=>-1,
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    unsafe extern "C" fn callback(ctx:*mut c_void,op:u32,input:*const u8,len:usize,out:*mut u8,n:usize)->i32{
        let fail=unsafe{*(ctx as *const bool)};
        if fail||!matches!((op,n),(1,32)|(2,32)|(3,64)){return -1;}
        if op==3{
            let b=unsafe{std::slice::from_raw_parts(input,len)};
            if !b.starts_with(b"aegis-node-enroll/v1|https://hub.example|"){return -1;}
        }
        unsafe{std::ptr::write_bytes(out,op as u8,n);}
        0
    }
    #[test] fn exchange_ffi_is_key_bound_and_no_partial_output(){
        let req=|pk:String|serde_json::to_vec(&serde_json::json!({"origin":"https://hub.example",
            "code_sha256_hex":"ab".repeat(32),"expected_public_key_b64":pk,"issued_at_ms":1000})).unwrap();
        let mut out=[0u8;512];let mut fail=false;let ctx=(&mut fail as *mut bool).cast();
        let good=req(node_pop::base64(&[1;32]));
        let n=unsafe{aegis_node_native_device_exchange_proof_v1(2,ctx,Some(callback),good.as_ptr(),good.len(),out.as_mut_ptr(),out.len())};
        assert!(n>0);let p:serde_json::Value=serde_json::from_slice(&out[..n as usize]).unwrap();
        assert!(p.get("code_sha256_hex").is_none());
        let same=out;
        let w=unsafe{aegis_node_native_device_exchange_proof_v1(3,ctx,Some(callback),good.as_ptr(),good.len(),out.as_mut_ptr(),out.len())};
        assert_eq!(w,n);
        assert_eq!(&out[..w as usize],&same[..n as usize]);
        let wrong=req(node_pop::base64(&[2;32]));let old=out;
        assert_eq!(unsafe{aegis_node_native_device_exchange_proof_v1(2,ctx,Some(callback),wrong.as_ptr(),wrong.len(),out.as_mut_ptr(),out.len())},-1);
        assert_eq!(out,old);
        assert_eq!(unsafe{aegis_node_native_device_exchange_proof_v1(3,ctx,Some(callback),wrong.as_ptr(),wrong.len(),out.as_mut_ptr(),out.len())},-1);
        assert_eq!(out,old);
    }
    #[test] fn ffi_uses_existing_proof_builder_and_never_returns_code(){
        let req=serde_json::to_vec(&serde_json::json!({"origin":"https://hub.example",
            "code":format!("aaw_cc_{}_{}","1".repeat(8),"2".repeat(32)),
            "node":format!("nod_{}","3".repeat(16)),"issued_at_ms":1000})).unwrap();
        let mut out=[0u8;512];let mut fail=false;
        let ctx=(&mut fail as *mut bool).cast();
        let n=unsafe{aegis_node_native_enrollment_proof_v1(1,ctx,Some(callback),req.as_ptr(),req.len(),out.as_mut_ptr(),out.len())};
        assert!(n>0);let v:serde_json::Value=serde_json::from_slice(&out[..n as usize]).unwrap();
        assert_eq!(v["issued_at_ms"],1000);
        assert!(v.get("code").is_none());
        assert_eq!(v["public_key_fingerprint"],"02".repeat(32));
        fail=true;assert!(fail);
        let old=out;
        assert_eq!(unsafe{aegis_node_native_enrollment_proof_v1(2,ctx,Some(callback),req.as_ptr(),req.len(),out.as_mut_ptr(),out.len())},-1);
        assert_eq!(out,old);
    }
}

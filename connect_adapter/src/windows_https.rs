//! Internal Windows OAuth HTTPS transport. No generic URL or credential
//! export API; exactly one application-level POST to the configured staging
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
    pub(crate) fn dispatch(origin:&str,fields:&[(&str,&str)])->Result<Vec<u8>,()>{
        let mut body=form(origin,fields)?;let start=Instant::now();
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
        let method=wide("POST");let path=wide("/oauth/token");
        let request=Handle::new(unsafe{WinHttpOpenRequest(connection.0,method.as_ptr(),path.as_ptr(),
            ptr::null(),ptr::null(),ptr::null(),0x00800000)})?;
        // WINHTTP_OPTION_DISABLE_FEATURE: cookies, redirects, automatic
        // authentication and keepalive. Reject 3xx rather than resending.
        option(&request,63,1|2|4|8)?;
        let headers=wide("Content-Type: application/x-www-form-urlencoded\r\nAccept: application/json\r\nCache-Control: no-store\r\n");
        let len=body.0.len() as u32;
        deadline(start)?;
        ok(unsafe{WinHttpSendRequest(request.0,headers.as_ptr(),(headers.len()-1) as u32,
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
pub(crate) use native::dispatch;
#[cfg(test)]
mod tests{
    use super::*;
    fn fields()->[(&'static str,&'static str);7]{[
        ("grant_type","authorization_code"),("client_id",CLIENT),("code","synthetic"),
        ("redirect_uri","http://127.0.0.1:49331/device/return"),("code_verifier","synthetic"),
        ("device_issued_at","100"),("device_signature","a+b/=")]}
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

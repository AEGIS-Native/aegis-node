//! Local browser return transport for the existing Windows device exchange.
//! One ephemeral IPv4 loopback listener, bounded request and deadline.
//! No credentials, login, remote listener or execution authority.
use crate::windows_pairing::{Pending,Returned,CLIENT};
use crate::{node_pop::{self,DeviceCrypto},node_enrollment::lower_hex};
use std::{collections::BTreeMap,io::{self,Read,Write},net::{Ipv4Addr,TcpListener,TcpStream},time::{Duration,Instant}};

const PATH:&str="/device/return";
const LIMIT:usize=8192;
fn invalid()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid device return")}
fn timeout()->io::Error{io::Error::new(io::ErrorKind::TimedOut,"device return expired")}
fn same(a:&str,b:&str)->bool{a.len()==b.len()&&a.bytes().zip(b.bytes()).fold(0u8,|v,(a,b)|v|(a^b))==0}
fn decode(s:&str)->Option<String>{
    let mut out=Vec::new();let mut bytes=s.bytes();
    while let Some(b)=bytes.next(){
        match b{
            b'%'=>{let a=(bytes.next()? as char).to_digit(16)?;let b=(bytes.next()? as char).to_digit(16)?;out.push((a*16+b) as u8);}
            b'+'=>out.push(b' '),_=>out.push(b),
        }
    }
    let s=String::from_utf8(out).ok()?;
    (!s.chars().any(char::is_control)).then_some(s)
}
pub(crate) fn encode(s:&str)->String{
    s.bytes().map(|b|if b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.'|b'~'){
        (b as char).to_string()
    }else{format!("%{b:02X}")}).collect()
}
fn unreserved(s:&str,min:usize,max:usize)->bool{
    (min..=max).contains(&s.len())&&s.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.'|b'~'))
}
pub(crate) fn authorize_url<C:DeviceCrypto>(p:&Pending<'_>,label:&str,crypto:&mut C)->io::Result<String>{
    if !node_pop::origin_ok(p.origin)||p.port<1024||!unreserved(p.state,24,128)||
        !unreserved(p.verifier,43,128)||label.trim().is_empty()||label.encode_utf16().count()>80||
        label.chars().any(|c|c.is_control()||matches!(c,'<'|'>'))||
        node_pop::base64(&crypto.public_key().map_err(|_|invalid())?)!=p.public_key_b64{return Err(invalid());}
    let challenge=node_pop::base64(&crypto.sha256(p.verifier.as_bytes()).map_err(|_|invalid())?)
        .replace('+',"-").replace('/',"_").trim_end_matches('=').to_owned();
    let redirect=format!("http://127.0.0.1:{}{PATH}",p.port);
    let params=[("response_type","code"),("client_id",CLIENT),("redirect_uri",&redirect),
        ("code_challenge",&challenge),("code_challenge_method","S256"),("state",p.state),
        ("device_public_key",p.public_key_b64),("device_label",label)];
    Ok(format!("{}/oauth/authorize?{}",p.origin,params.iter().map(|(k,v)|format!("{k}={}",encode(v))).collect::<Vec<_>>().join("&")))
}
pub(crate) struct Return{state:String,issuer:String,code:String}
impl Return{pub(crate) fn borrowed(&self)->Returned<'_>{Returned{state:&self.state,issuer:&self.issuer,code:&self.code}}}
impl Drop for Return{fn drop(&mut self){unsafe{for b in self.code.as_bytes_mut(){std::ptr::write_volatile(b,0);}}}}
enum Callback{Code(Return),Denied}
fn parse(head:&str,port:u16,state:&str,origin:&str)->Option<Callback>{
    let head=head.strip_suffix("\r\n\r\n")?;
    let mut lines=head.split("\r\n");
    let mut request=lines.next()?.split(' ');
    if request.next()? != "GET"{return None;}
    let target=request.next()?;
    if request.next()? != "HTTP/1.1"||request.next().is_some(){return None;}
    let mut host=None;
    for line in lines{
        let (k,v)=line.split_once(':')?;
        if k.eq_ignore_ascii_case("host"){
            if host.replace(v.trim()).is_some(){return None;}
        }else if k.eq_ignore_ascii_case("transfer-encoding")||
            (k.eq_ignore_ascii_case("content-length")&&v.trim()!="0"){return None;}
    }
    if host?!=format!("127.0.0.1:{port}")||target.contains('#'){return None;}
    let (path,query)=target.split_once('?')?;
    if path!=PATH{return None;}
    let mut q=BTreeMap::new();
    for pair in query.split('&'){
        let (k,v)=pair.split_once('=')?;
        if q.insert(decode(k)?,decode(v)?).is_some(){return None;}
    }
    if !same(q.get("state")?,state)||q.get("iss")?!=origin{return None;}
    if q.get("error").is_some(){
        if q.get("code").is_some(){return None;}
        return Some(Callback::Denied);
    }
    let code=q.remove("code")?;
    if !code.strip_prefix("devc_").is_some_and(|s|s.len()==64&&s.bytes().all(lower_hex)){return None;}
    Some(Callback::Code(Return{state:q.remove("state")?,issuer:q.remove("iss")?,code}))
}
fn read_head(s:&mut TcpStream,deadline:Instant)->io::Result<String>{
    let mut bytes=Vec::new();let mut buf=[0u8;512];
    loop{
        let remain=deadline.saturating_duration_since(Instant::now());
        if remain.is_zero(){return Err(timeout());}
        s.set_read_timeout(Some(remain))?;
        let n=s.read(&mut buf)?;
        if n==0||bytes.len()+n>LIMIT{return Err(invalid());}
        bytes.extend_from_slice(&buf[..n]);
        if let Some(i)=bytes.windows(4).position(|w|w==b"\r\n\r\n"){
            if i+4!=bytes.len(){return Err(invalid());}
            return String::from_utf8(bytes).map_err(|_|invalid());
        }
    }
}
fn respond(s:&mut TcpStream,accepted:bool){
    let (status,body)=if accepted{("200 OK","Return received. Go back to Aegis Node for the result.")}
        else{("404 Not Found","Not found.")};
    let _=s.set_write_timeout(Some(Duration::from_millis(200)));
    let _=write!(s,"HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",body.len());
}
pub(crate) struct Listener{socket:TcpListener,port:u16}
impl Listener{
    pub(crate) fn bind()->io::Result<Self>{
        let socket=TcpListener::bind((Ipv4Addr::LOCALHOST,0))?;
        let port=socket.local_addr()?.port();if port<1024{return Err(invalid());}
        socket.set_nonblocking(true)?;Ok(Self{socket,port})
    }
    pub(crate) fn port(&self)->u16{self.port}
    // Consumes listener. Invalid callbacks do not end pairing. All socket
    // reads are bounded by both a per-connection and overall deadline.
    pub(crate) fn wait(self,p:&Pending<'_>,ttl:Duration)->io::Result<Return>{
        self.wait_cancel(p,ttl,||false)
    }
    pub(crate) fn wait_cancel(self,p:&Pending<'_>,ttl:Duration,mut cancelled:impl FnMut()->bool)->io::Result<Return>{
        if self.port!=p.port||!node_pop::origin_ok(p.origin)||!unreserved(p.state,24,128)||
            ttl.is_zero()||ttl>Duration::from_secs(600){return Err(invalid());}
        let end=Instant::now()+ttl;
        loop{
            if cancelled(){return Err(io::Error::new(io::ErrorKind::Interrupted,"cancelled"));}
            if Instant::now()>=end{return Err(timeout());}
            match self.socket.accept(){
                Ok((mut s,peer))=>{
                    if !peer.ip().is_loopback(){continue;}
                    s.set_nonblocking(false)?;
                    let limit=end.min(Instant::now()+Duration::from_millis(750));
                    let result=read_head(&mut s,limit).ok().and_then(|h|parse(&h,self.port,p.state,p.origin));
                    if cancelled(){respond(&mut s,false);return Err(io::Error::new(io::ErrorKind::Interrupted,"cancelled"));}
                    if Instant::now()>=end{return Err(timeout());}
                    respond(&mut s,result.is_some());
                    match result{
                        Some(Callback::Code(r))=>return Ok(r),
                        Some(Callback::Denied)=>return Err(io::Error::new(io::ErrorKind::PermissionDenied,"consent declined")),
                        None=>{}
                    }
                }
                Err(e) if e.kind()==io::ErrorKind::WouldBlock=>std::thread::sleep(Duration::from_millis(10)),
                Err(e)=>return Err(e),
            }
        }
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    const STATE:&str="abcdefghijklmnopqrstuvwx";
    const ORIGIN:&str="https://hub.example";
    fn request(port:u16,state:&str)->String{
        format!("GET {PATH}?code=devc_{}&state={state}&iss=https%3A%2F%2Fhub.example HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n","a".repeat(64))
    }
    fn pending(port:u16)->Pending<'static>{Pending{origin:ORIGIN,port,state:STATE,
        verifier:"abcdefghijklmnopqrstuvwxyz0123456789abcdefg",public_key_b64:"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        created_at_ms:100,owner:"own_1111111111111111",agent:"agt_2222222222222222"}}
    #[test]fn strict_callback_denies_duplicate_and_wrong_host(){
        let r=request(49331,STATE);
        assert!(matches!(parse(&r,49331,STATE,ORIGIN),Some(Callback::Code(_))));
        for bad in [r.replace("&iss=",&format!("&state={STATE}&iss=")),
            r.replace("Host: 127.0.0.1","Host: localhost"),
            r.replace("GET /device/return","GET /other"),
            r.replace("https%3A%2F%2Fhub.example","https%3A%2F%2Fwrong.example")]{
            assert!(parse(&bad,49331,STATE,ORIGIN).is_none());
        }
    }
    #[test]fn actual_loopback_fragmented_return_after_wrong_state(){
        let l=Listener::bind().unwrap();let port=l.port();
        let t=std::thread::spawn(move||{
            for state in ["wrong",STATE]{
                let mut s=TcpStream::connect((Ipv4Addr::LOCALHOST,port)).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let r=request(port,state);let (a,b)=r.as_bytes().split_at(20);
                s.write_all(a).unwrap();std::thread::sleep(Duration::from_millis(15));s.write_all(b).unwrap();
                let mut reply=String::new();s.read_to_string(&mut reply).unwrap();
                assert!(reply.starts_with(if state==STATE{"HTTP/1.1 200"}else{"HTTP/1.1 404"}));
                assert!(!reply.contains("Connected"));
            }
        });
        let r=l.wait(&pending(port),Duration::from_secs(3)).unwrap();assert_eq!(r.borrowed().state,STATE);t.join().unwrap();
    }
    #[test]fn cancelled_listener_returns_without_accepting(){
        let l=Listener::bind().unwrap();let p=pending(l.port());
        assert!(matches!(l.wait_cancel(&p,Duration::from_secs(3),||true),Err(e)
            if e.kind()==io::ErrorKind::Interrupted));
    }
    #[test]fn actual_loopback_expires_without_callback(){
        let l=Listener::bind().unwrap();let p=pending(l.port());
        assert!(matches!(l.wait(&p,Duration::from_millis(40)),Err(e) if e.kind()==io::ErrorKind::TimedOut));
    }
}

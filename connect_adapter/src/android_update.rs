//! The phone's part of an update that is rules and not Android (node-release-v1 section 5): one question in, one answer out, both JSON.
//! No file, no clock, no network: the app reads and writes, and keeps `state` before it does anything else with an answer.
use crate::node_update::State;
use aegis_node_release::{keys,Key};
use serde::{Deserialize,Serialize};

const PLATFORM:&str="android";
/// One pair of keys in one program, never both: a program for our own walks knows only the test keys.
const KEYS:&[Key]=if cfg!(feature="update-walk"){&keys::TEST}else{&keys::RELEASE};
pub const MAX_QUESTION:usize=262_144;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Question{
    /// What the last answer said to keep; nothing at the first start.
    state:Option<String>,
    /// SHA-256 of the app that runs.
    in_use:String,
    ask:Ask,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="snake_case")]
enum Ask{
    /// The two files as they came.
    Check{origin:String,now_ms:u64,slot:String,owner:bool,file:String,signature:String},
    Auto(bool),
    /// This build was refused here for good.
    Failed(String),
    Read,
}
#[derive(Serialize,Default)]
pub struct Answer{
    word:&'static str,
    #[serde(skip_serializing_if="Option::is_none")]state:Option<String>,
    auto_update:bool,walk:bool,
    build:String,version:String,url:String,bytes:u64,in_use_stopped:bool,
}
fn word(word:&'static str)->Answer{Answer{word,walk:cfg!(feature="update-walk"),..Answer::default()}}
pub fn answer(question:&[u8])->Answer{
    let Some(q)=(question.len()<=MAX_QUESTION).then(||serde_json::from_slice::<Question>(question).ok()).flatten()else{return word("not_understood");};
    let mut s=match State::open(q.state.as_deref().map(str::as_bytes),&q.in_use){Ok(s)=>s,Err(e)=>return word(e)};
    let mut a=match q.ask{
        Ask::Read=>word("read"),
        Ask::Auto(on)=>{s.auto_update=on;word("kept")}
        Ask::Failed(build)=>word(if s.failed(&build){"kept"}else{"version_in_use"}),
        Ask::Check{origin,now_ms,slot,owner,file,signature}=>match s.check(KEYS,PLATFORM,&origin,file.as_bytes(),signature.as_bytes(),now_ms){
            None=>word("refused"),
            // One file is the whole package: its own hash is the name of the build, so that an app can tell which one it is.
            Some(r) if !r.archive_fits(r.bytes(),r.build())=>word("refused"),
            Some(r)=>Answer{build:r.build().into(),version:r.version().into(),url:r.url().into(),bytes:r.bytes(),in_use_stopped:s.in_use_is_stopped(&r),..word(s.answer(&r,&slot,owner))},
        },
    };
    a.auto_update=s.auto_update;a.state=String::from_utf8(s.text()).ok();a
}
/// The answer's bytes in `out`; its length, or -1.
/// # Safety
/// Both buffers must be valid for the duration of this synchronous call.
#[no_mangle]
pub unsafe extern "C" fn aegis_node_android_update_v1(question:*const u8,n:usize,out:*mut u8,cap:usize)->i32{
    if question.is_null()||out.is_null()||n==0||n>MAX_QUESTION{return -1;}
    let Ok(text)=std::panic::catch_unwind(||serde_json::to_vec(&answer(unsafe{std::slice::from_raw_parts(question,n)})).ok())else{return -1;};
    let Some(text)=text.filter(|t|t.len()<=cap&&t.len()<=i32::MAX as usize)else{return -1;};
    unsafe{std::ptr::copy_nonoverlapping(text.as_ptr(),out,text.len());}
    text.len() as i32
}
#[cfg(test)]
mod tests{
    use super::*;
    const STAGING:&str="https://staging.aegishome.org";
    fn b(c:char)->String{c.to_string().repeat(64)}
    fn say(state:Option<&str>,in_use:&str,ask:serde_json::Value)->serde_json::Value{
        let q=serde_json::to_vec(&serde_json::json!({"state":state,"in_use":in_use,"ask":ask})).unwrap();
        let mut out=vec![0u8;131_072];let n=unsafe{aegis_node_android_update_v1(q.as_ptr(),q.len(),out.as_mut_ptr(),out.len())};
        assert!(n>0);serde_json::from_slice(&out[..n as usize]).unwrap()
    }
    #[test]fn a_first_start_the_switch_and_a_build_that_was_refused_here(){
        let a=say(None,&b('a'),serde_json::json!("read"));
        assert_eq!((a["word"].as_str(),a["auto_update"].as_bool(),a["walk"].as_bool()),(Some("read"),Some(true),Some(false)));
        let off=say(a["state"].as_str(),&b('a'),serde_json::json!({"auto":false}));assert_eq!(off["auto_update"],false);
        assert_eq!(say(off["state"].as_str(),&b('b'),serde_json::json!("read"))["auto_update"],false,"kept over an update");
        assert_eq!(say(None,&b('a'),serde_json::json!({"failed":b('c')}))["word"],"kept");
        assert_eq!(say(None,&b('a'),serde_json::json!({"failed":b('a')}))["word"],"version_in_use");
        assert_eq!(say(Some("{}"),&b('a'),serde_json::json!("read"))["word"],"state_unreadable");
        assert_eq!(say(None,"x",serde_json::json!("read"))["word"],"no_version_in_use");
        assert_eq!(say(None,&b('a'),serde_json::json!({"check":{"origin":STAGING,"now_ms":1,"slot":"nod_1","owner":true,"file":"{}","signature":"0"}}))["word"],"refused");
    }
    #[test]fn an_app_that_is_handed_out_knows_no_test_key(){assert!(KEYS.iter().all(|k|!k.test)&&KEYS.len()==2);}
    #[test]fn what_is_no_question_gets_no_answer(){
        assert_eq!(answer(b"{").word,"not_understood");assert_eq!(answer(&vec![b' ';MAX_QUESTION+1]).word,"not_understood");
        let mut small=[0u8;8];assert_eq!(unsafe{aegis_node_android_update_v1(b"{".as_ptr(),1,small.as_mut_ptr(),8)},-1);
    }
}

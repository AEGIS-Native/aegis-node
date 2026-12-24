//! What an app remembers about updates, and what it does with a signed file
//! (node-release-v1). The rules are the crate's; here is only the
//! state between two questions. No file, no clock, no network: tested anywhere.
use aegis_node_release::{is_sha256,Builds,By,Here,Key,Offer,Release,Seen};
use serde::{Deserialize,Serialize};

pub const MAX_STATE:usize=65_536;
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State{
    version:u8,
    pub auto_update:bool,
    /// The last time the Hub was asked. Never a proof of anything.
    pub asked_at_ms:u64,
    seen:Option<Seen>,
    builds:Builds,
}
impl State{
    /// The stored state, brought in line with the version that is in use now. Nothing stored is a first start; a state
    /// that can not be read is an error, never a fresh start: it holds the lower limit for release numbers.
    pub fn open(raw:Option<&[u8]>,in_use:&str)->Result<Self,&'static str>{
        let first=Builds::first(in_use).ok_or("no_version_in_use")?;
        let Some(raw)=raw else{return Ok(Self{version:1,auto_update:true,asked_at_ms:0,seen:None,builds:first});};
        let mut s:Self=(raw.len()<=MAX_STATE).then(||serde_json::from_slice(raw).ok()).flatten().filter(|s:&Self|s.version==1).ok_or("state_unreadable")?;
        if s.builds.current!=in_use{s.builds.before=Some(std::mem::replace(&mut s.builds.current,in_use.into()));}
        // The starter counts the starts of a new version, not this state.
        s.builds.trying=None;
        Ok(s)
    }
    pub fn text(&self)->Vec<u8>{serde_json::to_vec(self).expect("plain values")}
    /// Checks the two files. Store the state BEFORE anything else is done with the release: its number is the lower limit now.
    pub fn check(&mut self,keys:&[Key],platform:&str,origin:&str,file:&[u8],sig:&[u8],now_ms:u64)->Option<Release>{
        let r=Release::check(file,sig,&Here{keys,platform,origin,now_ms,last:self.seen.as_ref()}).ok()?;
        self.seen=Some(r.seen().clone());Some(r)
    }
    /// One word for the shell. `slot`: this PC, for the share.
    pub fn answer(&self,r:&Release,slot:&str,owner:bool)->&'static str{
        let by=if owner{By::Owner}else{By::Itself{auto_update:self.auto_update}};
        match r.offer(&self.builds,Some(slot),by){
            Offer::Update=>"update",Offer::Newest=>"newest",Offer::TurnedOff=>"turned_off",Offer::Stopped=>"stopped",
            Offer::FailedHere=>"failed_here",Offer::Later|Offer::StillTrying=>"later",
        }
    }
    pub fn in_use_is_stopped(&self,r:&Release)->bool{r.is_stopped(&self.builds.current)}
    /// This version failed itself on this PC: it is not offered here again. False: it is the one in use, or no version.
    pub fn failed(&mut self,build:&str)->bool{
        if !is_sha256(build)||build==self.builds.current{return false;}
        if self.builds.try_new(build,true){self.builds.failed();}
        true
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    const HUB:&str="https://hub.example";
    fn b(c:char)->String{c.to_string().repeat(64)}
    #[test]fn a_first_start_a_switch_and_a_broken_state(){
        let s=State::open(None,&b('a')).unwrap();assert!(s.auto_update&&s.asked_at_ms==0);
        let t=State::open(Some(&s.text()),&b('b')).unwrap();
        assert_eq!((t.builds.current.clone(),t.builds.before.clone()),(b('b'),Some(b('a'))));
        assert_eq!(State::open(Some(&t.text()),&b('b')).unwrap(),t);
        for bad in [&b"{}"[..],b"",b"null",br#"{"version":2}"#]{assert_eq!(State::open(Some(bad),&b('a')),Err("state_unreadable"));}
        assert_eq!(State::open(Some(&vec![b' ';MAX_STATE+1]),&b('a')),Err("state_unreadable"));
        assert_eq!(State::open(None,"a"),Err("no_version_in_use"));
    }
    #[test]fn what_failed_here_is_never_offered_again_and_the_one_in_use_never_fails_by_name(){
        let mut s=State::open(None,&b('a')).unwrap();
        assert!(!s.failed(&b('a'))&&!s.failed("x"));assert!(s.failed(&b('c')));assert!(s.failed(&b('c')));
        assert_eq!((s.builds.current.as_str(),s.builds.bad.clone()),(b('a').as_str(),vec![b('c')]));
        // Also after a restart, and when another version came between.
        let t=State::open(Some(&s.text()),&b('d')).unwrap();assert_eq!(t.builds.bad,vec![b('c')]);
    }
    #[test]fn a_file_that_is_not_signed_changes_nothing(){
        let mut s=State::open(None,&b('a')).unwrap();let before=s.clone();
        assert!(s.check(&aegis_node_release::keys::TEST,"windows-x86_64",HUB,b"{}",&[b'0';128],1).is_none());
        assert_eq!(s,before);
    }
    #[test]fn the_shared_vectors_answer_here_as_everywhere(){
        let v:serde_json::Value=serde_json::from_str(include_str!("../../node_release/tests/data/release_vectors.json")).unwrap();
        let (now,mut seen)=(v["now_ms"].as_u64().unwrap(),0);
        for c in v["cases"].as_array().unwrap().iter().filter(|c|c["answer"]=="ok"){
            let file=c["file"].as_str().unwrap();let w:serde_json::Value=serde_json::from_str(file).unwrap();
            let mut s=State::open(None,&b('a')).unwrap();
            let Some(r)=s.check(&aegis_node_release::keys::TEST,w["platform"].as_str().unwrap(),w["origin"].as_str().unwrap(),file.as_bytes(),c["signature"].as_str().unwrap().as_bytes(),now)else{panic!("{}",c["name"])};
            if s.in_use_is_stopped(&r)||r.is_stopped(r.build()){continue;}
            seen+=1;assert_eq!(s.answer(&r,&b('1'),true),"update");
            s.auto_update=false;assert_eq!(s.answer(&r,&b('1'),false),"turned_off");assert_eq!(s.answer(&r,&b('1'),true),"update");
            assert!(s.failed(r.build()));assert_eq!(s.answer(&r,&b('1'),true),"failed_here");
            let s=State::open(Some(&s.text()),r.build()).unwrap();assert_eq!(s.answer(&r,&b('1'),true),"newest");
        }
        assert!(seen>0,"no accepted case in the shared vectors");
    }
}

//! The host's part of an update of the Windows app (windows-node-v1 WN-UPDATE): ask, check, load. It opens
//! nothing of what it loaded and changes no version; the shell does that, and only the starter chooses what runs.
use crate::{node_update::{State,MAX_STATE},windows_https::get_public,windows_origin::origin_pin};
use aegis_node_core::hub_clock::local_now_ms;
use sha2::{Digest,Sha256};
use std::{fs,io::{Read,Write},path::Path,time::Duration};

const PLATFORM:&str="windows-x86_64";
/// Where the files come from and whose signature counts.
pub enum Source{
    /// The Hub this app belongs to, and the release keys.
    Hub,
    /// Only for the host program of our own walks (`-trial`), which no package that is handed out contains: a folder on that
    /// computer and the keys of the shared test vectors. A program that knows this folder does not know the release keys.
    Folder(std::path::PathBuf),
}
impl Source{
    fn keys(&self)->&'static [aegis_node_release::Key]{match self{Self::Hub=>&aegis_node_release::keys::RELEASE,Self::Folder(_)=>&aegis_node_release::keys::TEST}}
    fn get(&self,path:&str,max:u64,whole:Duration,mut take:impl FnMut(&[u8])->bool)->Result<u64,()>{
        match self{
            Self::Hub=>get_public(path,max,whole,take),
            Self::Folder(f)=>{let raw=fs::read(f.join(path.trim_start_matches('/').replace('/',"\\"))).map_err(|_|())?;
                if raw.len() as u64>max||!raw.chunks(65_536).all(&mut take){Err(())}else{Ok(raw.len() as u64)}}
        }
    }
}
/// One question or one change of the state. The first word is the answer.
pub struct Answer{pub word:&'static str,pub build:String,pub version:String,pub in_use_stopped:bool}
fn word(word:&'static str)->Answer{Answer{word,build:String::new(),version:String::new(),in_use_stopped:false}}

fn read(home:&Path)->Result<Option<Vec<u8>>,&'static str>{
    match fs::File::open(home.join("update.json")){
        Ok(f)=>{let mut out=Vec::new();f.take(MAX_STATE as u64+1).read_to_end(&mut out).map_err(|_|"state_unreadable")?;Ok(Some(out))}
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(None),Err(_)=>Err("state_unreadable"),
    }
}
/// Beside its place, to the disk, then moved there: whole or not there.
fn write(home:&Path,s:&State)->Result<(),&'static str>{
    let new=home.join("update.json.new");
    (||{let mut f=fs::File::create(&new)?;f.write_all(&s.text())?;f.sync_all()?;drop(f);fs::rename(&new,home.join("update.json"))})()
        .map_err(|_:std::io::Error|"state_not_written")
}
pub fn asked_at(home:&Path,in_use:&str)->Result<(bool,u64),&'static str>{
    let s=State::open(read(home)?.as_deref(),in_use)?;Ok((s.auto_update,s.asked_at_ms))
}
pub fn set_auto(home:&Path,in_use:&str,on:bool)->Result<(),&'static str>{
    let mut s=State::open(read(home)?.as_deref(),in_use)?;s.auto_update=on;write(home,&s)
}
pub fn set_failed(home:&Path,in_use:&str,build:&str)->Result<(),&'static str>{
    let mut s=State::open(read(home)?.as_deref(),in_use)?;if !s.failed(build){return Err("version_in_use");}write(home,&s)
}
/// `get`: the private folder of the app for what is being loaded; the zip lies there as `node.msi` after "update".
/// `go_on` is asked between two pieces.
pub fn ask(source:&Source,home:&Path,get:&Path,in_use:&str,slot:&str,owner:bool,mut go_on:impl FnMut()->bool)->Answer{
    let mut s=match read(home).and_then(|raw|State::open(raw.as_deref(),in_use)){Ok(s)=>s,Err(e)=>return word(e)};
    if !owner&&!s.auto_update{return word("turned_off");}
    // Noted before the Hub is asked, so that a try without an answer counts too.
    s.asked_at_ms=local_now_ms();if let Err(e)=write(home,&s){return word(e);}
    let mut small=|name:&str,max:usize|{let mut out=Vec::new();
        source.get(&format!("/node/release/{PLATFORM}/{name}"),max as u64,Duration::from_secs(40),|b|{out.extend_from_slice(b);true}).ok().map(|_|out)};
    let (Some(file),Some(sig))=(small("release.json",aegis_node_release::MAX_FILE),small("release.sig",256))else{return word("no_answer");};
    let Some(r)=s.check(source.keys(),PLATFORM,origin_pin(),&file,&sig,local_now_ms())else{return word("refused");};
    if let Err(e)=write(home,&s){return word(e);}
    let mut answer=Answer{word:s.answer(&r,slot,owner),build:r.build().into(),version:r.version().into(),in_use_stopped:s.in_use_is_stopped(&r)};
    if answer.word=="update"{answer.word=load(source,get,&r,&mut go_on);}
    answer
}
fn load(source:&Source,get:&Path,r:&aegis_node_release::Release,go_on:&mut dyn FnMut()->bool)->&'static str{
    let Some(path)=r.url().strip_prefix(origin_pin())else{return "refused";};
    let zip=get.join("node.msi");
    if fs::remove_file(&zip).is_err_and(|e|e.kind()!=std::io::ErrorKind::NotFound){return "not_written";}
    let Ok(mut f)=fs::File::create_new(&zip)else{return "not_written";};
    let mut sum=Sha256::new();let mut full=false;
    let got=source.get(path,r.bytes(),Duration::from_secs(1_200),|b|{sum.update(b);if f.write_all(b).is_err(){full=true;return false;}go_on()});
    let hex:String=sum.finalize().iter().map(|b|format!("{b:02x}")).collect();
    let word=match got{Ok(n) if r.archive_fits(n,&hex)=>if f.sync_all().is_ok(){"update"}else{"not_written"},Ok(_)=>"refused",Err(())=>if full{"not_written"}else{"no_answer"}};
    drop(f);if word!="update"{let _=fs::remove_file(&zip);}
    word
}

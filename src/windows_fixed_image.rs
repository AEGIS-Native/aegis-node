//! Fixed Windows image pin. Reuses local NTFS, handle ACL and directory
//! chain checks. A caller must supply a trusted installer release SHA256,
//! never a digest read from the same executable or untrusted mission data.
//! This is not Authenticode, package provenance or a DLL trust verifier.
use super::snapshot::{Result,StoreError};
use super::windows_snapshot::{directory_chain,pin_read_only_file};
use std::{ffi::c_void,fs::File,io::Read,path::{Path,PathBuf},ptr};

const MAX_IMAGE:u64=64*1024*1024;
type Handle=*mut c_void;
#[link(name="bcrypt")]
extern "system"{
    fn BCryptOpenAlgorithmProvider(out:*mut Handle,id:*const u16,implementation:*const u16,flags:u32)->i32;
    fn BCryptHash(algorithm:Handle,secret:*const u8,secret_len:u32,input:*const u8,input_len:u32,
        output:*mut u8,output_len:u32)->i32;
    fn BCryptCloseAlgorithmProvider(algorithm:Handle,flags:u32)->i32;
}
struct Algorithm(Handle);
impl Drop for Algorithm{fn drop(&mut self){unsafe{BCryptCloseAlgorithmProvider(self.0,0);}}}
pub(crate) fn sha256(bytes:&[u8])->Result<[u8;32]>{
    let size=u32::try_from(bytes.len()).map_err(|_|StoreError::Corrupt)?;
    let name:[u16;7]=[83,72,65,50,53,54,0];
    let mut raw=ptr::null_mut();
    if unsafe{BCryptOpenAlgorithmProvider(&mut raw,name.as_ptr(),ptr::null(),0)}!=0||raw.is_null(){
        return Err(StoreError::Corrupt);
    }
    let algorithm=Algorithm(raw);
    let mut hash=[0u8;32];
    if unsafe{BCryptHash(algorithm.0,ptr::null(),0,bytes.as_ptr(),size,hash.as_mut_ptr(),32)}!=0{
        return Err(StoreError::Corrupt);
    }
    Ok(hash)
}
pub(crate) struct PinnedFixedImage{
    path:PathBuf,
    _dirs:Vec<File>,
    _file:File,
}
impl PinnedFixedImage{
    // The directory is a separate trusted installer-selected private
    // package directory, never a claim-supplied path. No PATH search.
    pub(crate) fn open(dir:&Path,release_sha256:[u8;32])->Result<Self>{
        if release_sha256==[0;32]{return Err(StoreError::Corrupt);}
        let (dirs,volume)=directory_chain(dir)?;
        let path=dir.join("aegis-node-cpu-worker.exe");
        let mut file=pin_read_only_file(&path,volume)?;
        let len=file.metadata()?.len();
        if !(1..=MAX_IMAGE).contains(&len){return Err(StoreError::Corrupt);}
        let mut bytes=Vec::new();
        (&mut file).take(MAX_IMAGE+1).read_to_end(&mut bytes)?;
        if bytes.len() as u64!=len||sha256(&bytes)?!=release_sha256{return Err(StoreError::Corrupt);}
        Ok(Self{path,_dirs:dirs,_file:file})
    }
    pub(crate) fn path(&self)->&Path{&self.path}
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn cng_sha256_known_vector(){
        assert_eq!(sha256(b"abc").unwrap(),
            [0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
             0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad]);
    }
    #[test]fn release_pin_denies_wrong_bytes_and_holds_write_and_delete_fence(){
        use std::sync::atomic::{AtomicU64,Ordering};
        static SEQ:AtomicU64=AtomicU64::new(0);
        let dir=std::env::temp_dir().join(format!("aegis-image-pin-{}-{}",std::process::id(),SEQ.fetch_add(1,Ordering::Relaxed)));
        super::super::windows_acl::create_test_directory(&dir,false);
        let path=dir.join("aegis-node-cpu-worker.exe");
        // The production verifier must remain strict; stage this fixture
        // with the same explicit-owner create-new primitive.
        let (_dirs,volume)=directory_chain(&dir).unwrap();
        {
            use std::io::Write;
            let mut f=super::super::windows_snapshot::file(&path,true,true,volume).unwrap();
            f.write_all(b"synthetic image fixture").unwrap();f.sync_all().unwrap();
        }
        drop(_dirs);
        assert!(PinnedFixedImage::open(&dir,[0;32]).is_err());
        assert!(PinnedFixedImage::open(&dir,[1;32]).is_err());
        let image=PinnedFixedImage::open(&dir,sha256(b"synthetic image fixture").unwrap()).unwrap();
        assert!(std::fs::OpenOptions::new().write(true).open(&path).is_err());
        assert!(std::fs::rename(&path,dir.join("other.exe")).is_err());
        drop(image);std::fs::remove_dir_all(dir).unwrap();
    }
}

//! Handle-based private Windows storage ACL validation and create-new.
//! No existing ACL mutation, privilege elevation or permission weakening.
//! Same-account code, SYSTEM and privileged administrators remain trusted.
use super::snapshot::{Result,StoreError};
use std::{ffi::c_void,fs::File,mem::size_of,os::windows::{ffi::OsStrExt,io::{AsRawHandle,FromRawHandle,OwnedHandle}},ptr};

type P=*mut c_void;
const OWNER_AND_DACL:u32=5;
const SE_FILE_OBJECT:i32=1;
const TOKEN_QUERY:u32=8;
const DACL_PRESENT:u16=4;
const DACL_PROTECTED:u16=0x1000;
const FILE_ALL_ACCESS:u32=0x001f01ff;
const GENERIC_ALL:u32=0x10000000;

#[repr(C)]
struct TokenUser{sid:P,attributes:u32}
#[repr(C)]
#[derive(Default)]
struct AclSize{count:u32,used:u32,free:u32}
#[repr(C)]
struct AceHeader{kind:u8,flags:u8,size:u16}

#[link(name="kernel32")]
extern "system"{
    fn GetCurrentProcess()->P;
    fn LocalFree(p:P)->P;
}
#[link(name="advapi32")]
extern "system"{
    fn OpenProcessToken(process:P,access:u32,token:*mut P)->i32;
    fn GetTokenInformation(token:P,class:i32,out:P,len:u32,needed:*mut u32)->i32;
    fn IsValidSid(sid:P)->i32;
    fn EqualSid(a:P,b:P)->i32;
    fn IsWellKnownSid(sid:P,kind:i32)->i32;
    fn IsValidAcl(acl:P)->i32;
    fn GetAclInformation(acl:P,out:P,len:u32,class:i32)->i32;
    fn GetAce(acl:P,index:u32,ace:*mut P)->i32;
    fn GetSecurityInfo(handle:P,kind:i32,what:u32,owner:*mut P,group:*mut P,
        dacl:*mut P,sacl:*mut P,descriptor:*mut P)->u32;
    fn GetSecurityDescriptorControl(descriptor:P,control:*mut u16,revision:*mut u32)->i32;
}
struct Local(P);
impl Drop for Local{fn drop(&mut self){if !self.0.is_null(){unsafe{LocalFree(self.0);}}}}
fn denied<T>()->Result<T>{Err(StoreError::UntrustedDirectory)}

struct UserSid{buffer:Vec<usize>}
impl UserSid{
    fn current()->Result<Self>{
        let mut raw=ptr::null_mut();
        if unsafe{OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&mut raw)}==0{return denied();}
        let token=unsafe{OwnedHandle::from_raw_handle(raw)};
        let mut needed=0;
        unsafe{GetTokenInformation(token.as_raw_handle(),1,ptr::null_mut(),0,&mut needed);}
        if needed<(size_of::<TokenUser>() as u32)||needed>65536{return denied();}
        let mut buffer=vec![0usize;(needed as usize).div_ceil(size_of::<usize>())];
        let capacity=(buffer.len()*size_of::<usize>()) as u32;
        if unsafe{GetTokenInformation(token.as_raw_handle(),1,buffer.as_mut_ptr().cast(),capacity,&mut needed)}==0{return denied();}
        let result=Self{buffer};
        if result.sid().is_null()||unsafe{IsValidSid(result.sid())}==0{return denied();}
        Ok(result)
    }
    fn sid(&self)->P{unsafe{(*self.buffer.as_ptr().cast::<TokenUser>()).sid}}
}

/// Strict allowlist: owner is the runtime's current process SID; only plain
/// allow ACEs for that SID or LocalSystem are accepted. No null DACL,
/// unknown/conditional ACE, broad group, or inheritance into the store root.
/// Child files may inherit the verified private ACL. We verify each handle.
pub(super) fn verify_private_acl(f:&File,root:bool)->Result<()>{verify_acl(f,root,false)}
/// The folder of programs that Windows Installer laid for this user: it takes
/// the rights of the user's own profile, so the administrators of this PC are
/// named there too. They may change every file here anyway, and what is started
/// is held open and compared by its hash. Nobody else, and nothing else.
pub(super) fn verify_package_acl(f:&File)->Result<()>{verify_acl(f,false,true)}
fn verify_acl(f:&File,root:bool,package:bool)->Result<()>{
    let user=UserSid::current()?;
    // 22 the system, 26 the administrators of this PC.
    let trusted=|sid:P|unsafe{IsWellKnownSid(sid,22)!=0||package&&IsWellKnownSid(sid,26)!=0};
    let mut owner=ptr::null_mut();
    let mut dacl=ptr::null_mut();
    let mut sd=ptr::null_mut();
    let status=unsafe{GetSecurityInfo(f.as_raw_handle(),SE_FILE_OBJECT,OWNER_AND_DACL,
        &mut owner,ptr::null_mut(),&mut dacl,ptr::null_mut(),&mut sd)};
    let sd=Local(sd);
    if status!=0||sd.0.is_null()||owner.is_null()||dacl.is_null()||
        unsafe{IsValidSid(owner)}==0||unsafe{EqualSid(owner,user.sid())}==0&&!(package&&trusted(owner))||
        unsafe{IsValidAcl(dacl)}==0{return denied();}
    let mut control=0;
    let mut rev=0;
    if unsafe{GetSecurityDescriptorControl(sd.0,&mut control,&mut rev)}==0||
        control&DACL_PRESENT==0||(root&&control&DACL_PROTECTED==0){return denied();}
    let mut size=AclSize::default();
    if unsafe{GetAclInformation(dacl,(&mut size as *mut AclSize).cast(),size_of::<AclSize>() as u32,2)}==0||
        size.count==0||size.count>64{return denied();}
    let mut owner_access=0u32;
    for i in 0..size.count{
        let mut ace=ptr::null_mut();
        if unsafe{GetAce(dacl,i,&mut ace)}==0||ace.is_null(){return denied();}
        let header=unsafe{&*ace.cast::<AceHeader>()};
        // ACCESS_ALLOWED_ACE: header, mask, SID. Require all SID bytes
        // within the validated ACE before reading it as a Windows SID.
        if header.kind!=0||header.size<16||header.flags&!0x1f!=0{return denied();}
        let base=ace.cast::<u8>();
        let count=unsafe{*base.add(9)} as usize;
        if 8+8+count*4!=usize::from(header.size){return denied();}
        let sid=unsafe{base.add(8)}.cast();
        if unsafe{IsValidSid(sid)}==0{return denied();}
        let is_owner=unsafe{EqualSid(sid,user.sid())}!=0;
        if !is_owner&&!trusted(sid){return denied();}
        if is_owner&&header.flags&0x08==0{
            owner_access|=unsafe{ptr::read_unaligned(base.add(4).cast::<u32>())};
        }
    }
    if owner_access&FILE_ALL_ACCESS!=FILE_ALL_ACCESS&&owner_access&GENERIC_ALL==0{return denied();}
    Ok(())
}

#[repr(C)]
struct Attributes{len:u32,descriptor:P,inherit:i32}
#[link(name="advapi32")]
extern "system"{
    fn ConvertSidToStringSidW(sid:P,text:*mut *mut u16)->i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(text:*const u16,rev:u32,sd:*mut P,len:*mut u32)->i32;
}
#[link(name="kernel32")]
extern "system"{
    fn CreateDirectoryW(path:*const u16,attr:*const Attributes)->i32;
    fn CreateFileW(path:*const u16,access:u32,share:u32,attr:*const Attributes,
        disposition:u32,flags:u32,template:P)->P;
}
// A child inherits its DACL but NOT its owner's SID. Elevated tokens can
// default to Administrators, so explicitly bind every new private object.
fn private_descriptor(directory:bool,broad:bool)->Result<Local>{
    if broad&&!cfg!(test){return denied();}
    let user=UserSid::current()?;
    let mut sid=ptr::null_mut();
    if unsafe{ConvertSidToStringSidW(user.sid(),&mut sid)}==0||sid.is_null(){return denied();}
    let sid_mem=Local(sid.cast());
    let n=(0..256).find(|n|unsafe{*sid.add(*n)}==0).ok_or(StoreError::UntrustedDirectory)?;
    let text=String::from_utf16(unsafe{std::slice::from_raw_parts(sid,n)}).map_err(|_|StoreError::UntrustedDirectory)?;
    drop(sid_mem);
    let inherit=if directory{"OICI"}else{""};
    let extra=if broad{"(A;OICI;FR;;;WD)"}else{""};
    let sddl=format!("O:{text}D:P(A;{inherit};FA;;;{text})(A;{inherit};FA;;;SY){extra}");
    let sddl=sddl.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    let mut sd=ptr::null_mut();
    if unsafe{ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(),1,&mut sd,ptr::null_mut())}==0||sd.is_null(){return denied();}
    Ok(Local(sd))
}
fn attributes(sd:&Local)->Attributes{
    Attributes{len:size_of::<Attributes>() as u32,descriptor:sd.0,inherit:0}
}
fn wide_path(path:&std::path::Path)->Result<Vec<u16>>{
    let mut w=path.as_os_str().encode_wide().collect::<Vec<_>>();
    if !path.is_absolute()||w.contains(&0){return denied();}
    w.push(0);Ok(w)
}
// Create only a new directory; never change an existing ACL.
fn create_directory_with_acl(path:&std::path::Path,broad:bool)->Result<()>{
    let sd=private_descriptor(true,broad)?;
    let attr=attributes(&sd);
    let path=wide_path(path)?;
    if unsafe{CreateDirectoryW(path.as_ptr(),&attr)}==0{
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
/// Create-new atomically supplies the explicit owner and private DACL.
/// No ACL repair, truncation, handle inheritance or permission broadening.
pub(super) fn create_private_file(path:&std::path::Path,write:bool,flags:u32)->Result<File>{
    let sd=private_descriptor(false,false)?;
    let attr=attributes(&sd);
    let path=wide_path(path)?;
    let access=0x80000000|if write{0x40000000}else{0};
    let raw=unsafe{CreateFileW(path.as_ptr(),access,0,&attr,1,flags,ptr::null_mut())};
    if raw as usize==usize::MAX{return Err(std::io::Error::last_os_error().into());}
    Ok(unsafe{File::from_raw_handle(raw)})
}
pub(super) fn create_private_directory(path:&std::path::Path)->Result<()>{
    create_directory_with_acl(path,false)
}
#[cfg(test)]
pub(super) fn create_test_directory(path:&std::path::Path,broad:bool){
    create_directory_with_acl(path,broad).unwrap();
}

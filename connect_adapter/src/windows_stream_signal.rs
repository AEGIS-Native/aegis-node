//! One native wait set per explicit owner Start: a change to the original consent directory ends this generation
//! conservatively. When the next session is opened is not decided here (windows_run.rs).
use std::{ffi::c_void,os::windows::ffi::OsStrExt,path::Path,ptr};
pub(crate) type H=*mut c_void;
#[link(name="kernel32")]
extern "system"{
    fn CreateEventW(attributes:H,manual:i32,initial:i32,name:*const u16)->H;
    fn SetEvent(event:H)->i32;
    fn CloseHandle(handle:H)->i32;
    fn WaitForSingleObject(handle:H,ms:u32)->u32;
    fn WaitForMultipleObjects(count:u32,handles:*const H,all:i32,ms:u32)->u32;
    fn FindFirstChangeNotificationW(path:*const u16,subtree:i32,filter:u32)->H;
    fn FindCloseChangeNotification(handle:H)->i32;
}
const WAIT_TIMEOUT:u32=258;
const MAX_WAIT:u64=0xffff_fffe;
fn timeout(ms:u64)->u32{ms.min(MAX_WAIT) as u32}
pub(crate) struct Event(H);
// Windows event handles permit SetEvent on a callback thread while the
// owning thread waits. Closing is serialized by the registration lifetime.
unsafe impl Send for Event{}
unsafe impl Sync for Event{}
impl Event{
    pub(crate) fn new()->Result<Self,()>{
        let h=unsafe{CreateEventW(ptr::null_mut(),0,0,ptr::null())};
        if h.is_null(){Err(())}else{Ok(Self(h))}
    }
    pub(crate) fn set(&self){unsafe{SetEvent(self.0);}}
}
impl Drop for Event{fn drop(&mut self){unsafe{CloseHandle(self.0);}}}
struct StopWatch(H);
impl StopWatch{
    fn new(dir:&Path)->Result<Self,()>{
        let mut w=dir.as_os_str().encode_wide().collect::<Vec<_>>();
        if !dir.is_absolute()||w.contains(&0){return Err(());}
        w.push(0);
        // Exact protected generation; any file/directory-name change
        // is fail-closed. Never reset this notification in this session.
        let h=unsafe{FindFirstChangeNotificationW(w.as_ptr(),0,1|2)};
        if h.is_null()||h as usize==usize::MAX{Err(())}else{Ok(Self(h))}
    }
}
impl Drop for StopWatch{fn drop(&mut self){unsafe{FindCloseChangeNotification(self.0);}}}
pub(crate) struct Signals{stop:StopWatch}
impl Signals{
    pub(crate) fn stop_only(dir:&Path)->Result<Self,()>{Ok(Self{stop:StopWatch::new(dir)?})}
    pub(crate) fn clear(&self)->bool{
        (unsafe{WaitForSingleObject(self.stop.0,0)})==WAIT_TIMEOUT
    }
    pub(crate) fn wait_completion(&self,event:&Event,remaining:u64)->Result<bool,()>{
        let handles=[self.stop.0,event.0];
        match unsafe{WaitForMultipleObjects(2,handles.as_ptr(),0,timeout(remaining))}{
            0|WAIT_TIMEOUT=>Ok(false),1=>Ok(self.clear()),_=>Err(())
        }
    }
}

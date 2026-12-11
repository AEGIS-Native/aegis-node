//! One native wait set per explicit owner Start. No polling thread or
//! scheduled retry. A change to the original consent directory ends this
//! generation conservatively; a real interface notification permits one
//! bounded reconnect after the existing server's minimum retry interval.
use std::{ffi::c_void,os::windows::ffi::OsStrExt,path::Path,ptr,time::{Duration,Instant}};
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
#[link(name="iphlpapi")]
extern "system"{
    fn NotifyIpInterfaceChange(family:u16,callback:unsafe extern "system" fn(H,H,i32),
        context:H,initial:u8,notification:*mut H)->u32;
    fn CancelMibChangeNotify2(notification:H)->u32;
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
unsafe extern "system" fn changed(context:H,_row:H,_kind:i32){
    if !context.is_null(){SetEvent(context);}
}
struct NetworkWatch{notification:H,event:Option<Event>}
impl NetworkWatch{
    fn new()->Result<Self,()>{
        let event=Event::new()?;let mut notification=ptr::null_mut();
        if unsafe{NotifyIpInterfaceChange(0,changed,event.0,0,&mut notification)}!=0||notification.is_null(){
            return Err(());
        }
        Ok(Self{notification,event:Some(event)})
    }
    fn handle(&self)->H{self.event.as_ref().expect("live registration").0}
}
impl Drop for NetworkWatch{
    fn drop(&mut self){
        // Cancel synchronizes with callbacks; on an unexpected OS failure
        // retain the event rather than letting a late callback hit a reused handle.
        if unsafe{CancelMibChangeNotify2(self.notification)}!=0{
            if let Some(event)=self.event.take(){std::mem::forget(event);}
        }
    }
}
pub(crate) struct Signals{stop:StopWatch,network:Option<NetworkWatch>}
impl Signals{
    pub(crate) fn new(dir:&Path)->Result<Self,()>{
        Ok(Self{stop:StopWatch::new(dir)?,network:Some(NetworkWatch::new()?)})
    }
    // Explicit one-turn event command needs no network registration.
    pub(crate) fn stop_only(dir:&Path)->Result<Self,()>{
        Ok(Self{stop:StopWatch::new(dir)?,network:None})
    }
    pub(crate) fn clear(&self)->bool{
        (unsafe{WaitForSingleObject(self.stop.0,0)})==WAIT_TIMEOUT
    }
    pub(crate) fn wait_completion(&self,event:&Event,remaining:u64)->Result<bool,()>{
        let handles=[self.stop.0,event.0];
        match unsafe{WaitForMultipleObjects(2,handles.as_ptr(),0,timeout(remaining))}{
            0|WAIT_TIMEOUT=>Ok(false),1=>Ok(self.clear()),_=>Err(())
        }
    }
    /// Consume exactly one coalesced native change notification. An early
    /// notification permits one delayed attempt, never a periodic retry.
    /// No attempt if stopped or authority expires before the delay.
    pub(crate) fn reconnect(&self,remaining:u64,not_before:Instant)->Result<bool,()>{
        let start=Instant::now();
        let handles=[self.stop.0,self.network.as_ref().ok_or(())?.handle()];
        match unsafe{WaitForMultipleObjects(2,handles.as_ptr(),0,timeout(remaining))}{
            0|WAIT_TIMEOUT=>return Ok(false),1=>{},_=>return Err(())
        }
        let left=remaining.saturating_sub(start.elapsed().as_millis().min(u64::MAX as u128) as u64);
        self.wait_retry_delay(left,not_before)
    }
    /// One cancellation-aware wait for an already authorized reconnect.
    /// A wait completing never creates a retry permit by itself.
    pub(crate) fn wait_retry_delay(&self,remaining:u64,not_before:Instant)->Result<bool,()>{
        let start=Instant::now();
        let delay=not_before.saturating_duration_since(start);
        if remaining==0||delay>=Duration::from_millis(remaining){return Ok(false);}
        if !delay.is_zero(){
            let ms=delay.as_millis().saturating_add(1).min(MAX_WAIT as u128) as u32;
            match unsafe{WaitForSingleObject(self.stop.0,ms)}{
                WAIT_TIMEOUT=>{},0=>return Ok(false),_=>return Err(())
            }
        }
        Ok(self.clear()&&Instant::now()>=not_before&&start.elapsed()<Duration::from_millis(remaining))
    }
}

//! Windows fixed worker entry candidate, no network/credentials/child.
//! The parent MUST create the process suspended in its private Job, verify
//! limits and durable admission, then resume it. This check does not prove
//! that arbitrary invocations are authorized, or certify a hard CPU cap.
//! Do not advertise capacity or enable a personal host from this alone.
use std::{ffi::c_void,time::{Duration,Instant}};
type Handle=*mut c_void;
#[repr(C)]
#[derive(Default)]
struct FileTime{low:u32,high:u32}
impl FileTime{fn ticks(&self)->u64{(u64::from(self.high)<<32)|u64::from(self.low)}}
#[link(name="kernel32")]
extern "system"{
    fn GetCurrentProcess()->Handle;
    fn IsProcessInJob(process:Handle,job:Handle,result:*mut i32)->i32;
    fn GetProcessTimes(process:Handle,created:*mut FileTime,exited:*mut FileTime,
        kernel:*mut FileTime,user:*mut FileTime)->i32;
}
fn in_job()->bool{
    let mut member=0;
    unsafe{IsProcessInJob(GetCurrentProcess(),std::ptr::null_mut(),&mut member)!=0&&member!=0}
}
fn used_cpu_us()->Option<u64>{
    let(mut created,mut exited,mut kernel,mut user)=
        (FileTime::default(),FileTime::default(),FileTime::default(),FileTime::default());
    if unsafe{GetProcessTimes(GetCurrentProcess(),&mut created,&mut exited,&mut kernel,&mut user)}==0{return None;}
    let ticks=kernel.ticks().checked_add(user.ticks())?;
    Some(ticks/10+u64::from(ticks%10!=0))
}
// Only the same fixed work and a shorter cooperative cutoff. No authority
// or credential from arguments. OS termination and final accounting remain
// the parent's responsibility, including a missed checkpoint or cap breach.
pub(crate) fn child(stop_cpu_us:u64,wall_ms:u64)->i32{
    if !(1_000_000..=aegis_node_core::admission::JSON_SAFE_MAX).contains(&stop_cpu_us)||
        !(1..=60_000).contains(&wall_ms)||!in_job(){return 21;}
    let end=Instant::now()+Duration::from_millis(wall_ms);
    if super::workload::compute_checked(end,||in_job()&&used_cpu_us().is_some_and(|n|n<stop_cpu_us)){0}else{24}
}

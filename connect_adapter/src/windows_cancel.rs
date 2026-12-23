//! Cancellation gate shared by the Windows UI and pairing worker.
//! Linearization point is before the permanent exchange intent. Once
//! exchange has won, cancellation cannot abandon an uncertain mutation.
use std::sync::{Arc,atomic::{AtomicU8,Ordering}};
#[cfg(windows)]
mod event{
    use std::{ffi::c_void,ptr};
    #[link(name="kernel32")]
    extern "system"{
        fn CreateEventW(attr:*mut c_void,manual:i32,initial:i32,name:*const u16)->*mut c_void;
        fn SetEvent(handle:*mut c_void)->i32;
        fn CloseHandle(handle:*mut c_void)->i32;
    }
    // Stored as usize for shared ownership across the UI/worker threads.
    pub(super) struct Event(pub(super) usize);
    impl Default for Event{
        fn default()->Self{Self(unsafe{CreateEventW(ptr::null_mut(),1,0,ptr::null())} as usize)}
    }
    impl Event{
        pub(super) fn signal(&self){if self.0!=0{unsafe{SetEvent(self.0 as *mut c_void);}}}
    }
    impl Drop for Event{
        fn drop(&mut self){if self.0!=0{unsafe{CloseHandle(self.0 as *mut c_void);}}}
    }
}
#[derive(Default)]
struct Gate{
    state:AtomicU8,
    #[cfg(windows)]
    event:event::Event,
}
#[derive(Clone,Default)]
pub struct PairCancellation(Arc<Gate>);
impl PairCancellation{
    pub fn new()->Self{Self::default()}
    pub fn cancel(&self)->bool{
        let won=self.0.state.compare_exchange(0,1,Ordering::AcqRel,Ordering::Acquire).is_ok();
        #[cfg(windows)]
        if won{self.0.event.signal();}
        won
    }
    pub fn cancelled(&self)->bool{self.0.state.load(Ordering::Acquire)==1}
    pub fn finishing(&self)->bool{self.0.state.load(Ordering::Acquire)==2}
    #[cfg(windows)]
    pub(crate) fn wait_handle(&self)->Option<*mut std::ffi::c_void>{
        (self.0.event.0!=0).then_some(self.0.event.0 as *mut std::ffi::c_void)
    }
    pub(crate) fn begin_exchange(&self)->bool{
        self.0.state.compare_exchange(0,2,Ordering::AcqRel,Ordering::Acquire).is_ok()
    }
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn cancellation_and_exchange_are_mutually_exclusive(){
        let a=PairCancellation::new();let b=a.clone();
        assert!(a.cancel());assert!(b.cancelled());assert!(!b.begin_exchange());
        let a=PairCancellation::new();let b=a.clone();
        assert!(b.begin_exchange());assert!(a.finishing());assert!(!a.cancel());assert!(!b.begin_exchange());
    }
}

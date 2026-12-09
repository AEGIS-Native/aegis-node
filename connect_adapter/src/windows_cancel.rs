//! Cancellation gate shared by the Windows UI and pairing worker.
//! Linearization point is before the permanent exchange intent. Once
//! exchange has won, cancellation cannot abandon an uncertain mutation.
use std::sync::{Arc,atomic::{AtomicU8,Ordering}};
#[derive(Clone,Default)]
pub struct PairCancellation(Arc<AtomicU8>);
impl PairCancellation{
    pub fn new()->Self{Self::default()}
    pub fn cancel(&self)->bool{
        self.0.compare_exchange(0,1,Ordering::AcqRel,Ordering::Acquire).is_ok()
    }
    pub fn cancelled(&self)->bool{self.0.load(Ordering::Acquire)==1}
    pub fn finishing(&self)->bool{self.0.load(Ordering::Acquire)==2}
    pub(crate) fn begin_exchange(&self)->bool{
        self.0.compare_exchange(0,2,Ordering::AcqRel,Ordering::Acquire).is_ok()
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

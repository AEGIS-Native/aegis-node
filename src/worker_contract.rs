//! Shared worker outcome contract. No platform runtime, launch, authority,
//! or claim. Native implementations must prove the original stop semantics.
use crate::Attempt;
/// Provider must distinguish a proven absence of execution from ambiguity.
/// A transport timeout, lost acknowledgement or unknown process is Uncertain.
pub enum Started<H>{Running(H),NotStarted,Uncertain}
pub enum Polled{Running,Stopped(Option<[u8;32]>),Uncertain}
/// Trusted, bounded, non-blocking adapter. Stopped means exact worker AND
/// any descendants are reaped; result digest is verified by the provider,
/// not an arbitrary worker-supplied string. Unknown must remain unknown.
pub trait WorkerProvider{
    type Handle;
    fn start(&mut self,attempt:&Attempt)->Started<Self::Handle>;
    fn poll(&mut self,handle:&mut Self::Handle)->Polled;
    fn stop(&mut self,handle:&mut Self::Handle)->bool;
}

pub enum CpuWorkerResult{
    Completed{digest:[u8;32],used_cpu_us:u64},
    ProvenStopped,
    Uncertain,
}

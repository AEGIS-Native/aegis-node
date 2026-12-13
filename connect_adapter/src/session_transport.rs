//! Shared Connect session transport slot. Keep existing ConnectSession
//! envelope decoding, typed CPU profile and durable return checks for all
//! platform hosts. No authority is issued by this interface. Implementors
//! are trusted installed Connect adapters, not mission-supplied callbacks.
//! Unsupported verbs default to Configuration; never translate a Node
//! registration into agent mission authority or fall back to another identity.
use aegis_node_core::connect_transport::{ConnectReply,ConnectTransport,TransportError};
use std::{path::Path,time::Duration};
type Reply=Result<ConnectReply,TransportError>;
pub trait SessionTransport {
    fn resources(&self,_limit:u8,_cursor:Option<&str>)->Reply{Err(TransportError::Configuration)}
    fn cpu_time_brief_bound(&self,_issue:&str,_agent:&str,_origin:&str)->Reply{Err(TransportError::Configuration)}
    fn claim(&self,_issue:&str,_key:&str)->Reply{Err(TransportError::Configuration)}
    fn claim_receipt(&self,_issue:&str,_key:&str)->Reply{Err(TransportError::Configuration)}
    fn claim_bound(&self,_issue:&str,_key:&str,_agent:&str,_origin:&str)->Reply{Err(TransportError::Configuration)}
    fn claim_receipt_bound(&self,_issue:&str,_key:&str,_agent:&str,_origin:&str)->Reply{Err(TransportError::Configuration)}
    fn claim_cpu_time_bound(&self,_issue:&str,_key:&str,_agent:&str,_origin:&str)->Reply{Err(TransportError::Configuration)}
    fn claim_cpu_time_receipt_bound(&self,_issue:&str,_key:&str,_agent:&str,_origin:&str)->Reply{Err(TransportError::Configuration)}
    fn binding(&self,_issue:&str)->Reply{Err(TransportError::Configuration)}
    fn repository_plan(&self,_issue:&str,_remaining:Duration)->Reply{Err(TransportError::Configuration)}
    fn binding_within(&self,_issue:&str,_remaining:Duration)->Reply{Err(TransportError::Configuration)}
    fn submit(&self,_candidate:&Path)->Reply{Err(TransportError::Configuration)}
    // Current repository proof is distinct from historical recovery. No
    // installed transport advertises it until the Hub contract is agreed.
    fn repository_proof_supported(&self)->bool{false}
    fn submit_repository_attested(&self,_candidate:&Path,_proof:&[u8])->Reply{Err(TransportError::Configuration)}
    fn recover(&self,_candidate:&Path)->Reply{Err(TransportError::Configuration)}
    fn recover_attested(&self,_candidate:&Path,_proof:&[u8])->Reply{Err(TransportError::Configuration)}
    fn receipt_origin_matches(&self,_origin:&str)->bool{false}
}
impl SessionTransport for ConnectTransport{
    fn resources(&self,l:u8,c:Option<&str>)->Reply{ConnectTransport::resources(self,l,c)}
    fn cpu_time_brief_bound(&self,i:&str,a:&str,o:&str)->Reply{ConnectTransport::cpu_time_brief_bound(self,i,a,o)}
    fn claim(&self,i:&str,k:&str)->Reply{ConnectTransport::claim(self,i,k)}
    fn claim_receipt(&self,i:&str,k:&str)->Reply{ConnectTransport::claim_receipt(self,i,k)}
    fn claim_bound(&self,i:&str,k:&str,a:&str,o:&str)->Reply{ConnectTransport::claim_bound(self,i,k,a,o)}
    fn claim_receipt_bound(&self,i:&str,k:&str,a:&str,o:&str)->Reply{ConnectTransport::claim_receipt_bound(self,i,k,a,o)}
    fn claim_cpu_time_bound(&self,i:&str,k:&str,a:&str,o:&str)->Reply{ConnectTransport::claim_cpu_time_bound(self,i,k,a,o)}
    fn claim_cpu_time_receipt_bound(&self,i:&str,k:&str,a:&str,o:&str)->Reply{ConnectTransport::claim_cpu_time_receipt_bound(self,i,k,a,o)}
    fn binding(&self,i:&str)->Reply{ConnectTransport::binding(self,i)}
    fn repository_plan(&self,i:&str,t:Duration)->Reply{ConnectTransport::repository_plan(self,i,t)}
    fn binding_within(&self,i:&str,t:Duration)->Reply{ConnectTransport::binding_within(self,i,t)}
    fn submit(&self,p:&Path)->Reply{ConnectTransport::submit(self,p)}
    fn repository_proof_supported(&self)->bool{ConnectTransport::repository_proof_supported(self)}
    fn submit_repository_attested(&self,p:&Path,proof:&[u8])->Reply{ConnectTransport::submit_repository_attested(self,p,proof)}
    fn recover(&self,p:&Path)->Reply{ConnectTransport::recover(self,p)}
    fn recover_attested(&self,p:&Path,proof:&[u8])->Reply{ConnectTransport::recover_attested(self,p,proof)}
    fn receipt_origin_matches(&self,origin:&str)->bool{ConnectTransport::receipt_origin_matches(self,origin)}
}
#[cfg(test)]
mod tests{
    use super::*;
    struct Unavailable;
    impl SessionTransport for Unavailable{}
    #[test]fn unimplemented_native_transport_denies_every_operation(){
        let t=Unavailable;
        let p=Path::new("unused");
        assert!(!t.repository_proof_supported());
        assert!(matches!(t.submit_repository_attested(p,b"{}"),Err(TransportError::Configuration)));
        for r in [t.resources(1,None),t.cpu_time_brief_bound("m","a","o"),
            t.claim("m","k"),t.claim_receipt("m","k"),t.claim_bound("m","k","a","o"),
            t.claim_receipt_bound("m","k","a","o"),t.claim_cpu_time_bound("m","k","a","o"),
            t.claim_cpu_time_receipt_bound("m","k","a","o"),t.binding("m"),
            t.binding_within("m",Duration::from_secs(1)),t.submit(p),t.recover(p),t.recover_attested(p,b"{}")]{
            assert!(matches!(r,Err(TransportError::Configuration)));
        }
    }
    #[test]fn shared_session_does_not_bypass_denied_transport(){
        let s=crate::ConnectSession::with_transport(Unavailable,"test".into(),1000).unwrap();
        assert!(s.discover_cpu_time(1,None).is_err());
        assert!(s.read_cpu_time_exact("m","a","o").is_err());
    }
}

//! NE4 local storage policy for all platform adapters.
//! A configured ceiling is permission, not a preallocation or a promise of
//! free disk. This pure calculation does not allocate, scan, delete, or reserve
//! files and does not enable distributed storage. The trusted host must
//! serialize check/reserve/write, reconcile actual usage, and enforce limits.
use crate::admission::{Availability,JSON_SAFE_MAX};

/// Installer-selected limit in bytes; None or zero means no storage offered.
/// There are no platform defaults, minimum contributions, or Hub overrides.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct StorageLimit{
    pub max_bytes:Option<u64>,
}

/// Current trusted host observation of the SAME storage pool and quota scope.
/// All byte counts must be exact. used_bytes counts all committed Node-owned
/// content in that scope (including temporary/cache/checkpoint data).
/// reserved_bytes counts outstanding additional bytes NOT included in used.
/// safe_free_bytes is the usable filesystem free space after the platform's
/// local safety reserve and other restrictions, BEFORE these outstanding
/// Node reservations. Do not pass total volume capacity here.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct StorageObservation{
    pub used_bytes:u64,
    pub reserved_bytes:u64,
    pub safe_free_bytes:u64,
    pub observed_at_ms:u64,
    pub expires_at_ms:u64,
}

/// Return only additional capacity available at this instant. An absent,
/// stale, future, or invalid observation never authorizes an allocation.
/// A lowering of the local limit takes effect at the next admission check;
/// it does not itself delete existing data or terminate an active writer.
pub fn storage_available(limit:StorageLimit,sample:Option<StorageObservation>,now_ms:u64)->Availability{
    let Some(cap)=limit.max_bytes else{return Availability::Unavailable;};
    if cap==0{return Availability::Unavailable;}
    if cap>JSON_SAFE_MAX||now_ms==0||now_ms>JSON_SAFE_MAX{return Availability::Unknown;}
    let Some(s)=sample else{return Availability::Unknown;};
    if s.observed_at_ms==0||s.observed_at_ms>now_ms||
        s.expires_at_ms<=now_ms||s.expires_at_ms>JSON_SAFE_MAX||
        s.expires_at_ms<=s.observed_at_ms||
        [s.used_bytes,s.reserved_bytes,s.safe_free_bytes].iter().any(|&n|n>JSON_SAFE_MAX){
        return Availability::Unknown;
    }
    // Pending writes consume BOTH owner quota and safe filesystem headroom.
    // Saturating subtraction denies new allocations after a limit reduction,
    // even when existing protected content exceeds the new ceiling.
    let additional=cap.saturating_sub(s.used_bytes)
        .min(s.safe_free_bytes).saturating_sub(s.reserved_bytes);
    if additional==0{Availability::Unavailable}else{Availability::Available(additional)}
}

#[cfg(test)]
mod tests{
    use super::*;
    fn cap(n:u64)->StorageLimit{StorageLimit{max_bytes:Some(n)}}
    fn sample(used:u64,reserved:u64,free:u64)->StorageObservation{
        StorageObservation{used_bytes:used,reserved_bytes:reserved,safe_free_bytes:free,
            observed_at_ms:100,expires_at_ms:200}
    }
    #[test]fn installer_limit_is_the_only_quota(){
        let s=sample(10,5,1000);
        for n in [16,25,100,300,1000]{
            assert_eq!(storage_available(cap(n),Some(s),150),Availability::Available(n-15));
        }
        assert_eq!(storage_available(StorageLimit{max_bytes:None},Some(s),150),Availability::Unavailable);
        assert_eq!(storage_available(cap(0),None,150),Availability::Unavailable);
    }
    #[test]fn free_space_and_reservations_both_constrain(){
        assert_eq!(storage_available(cap(100),Some(sample(20,10,35)),150),Availability::Available(25));
        assert_eq!(storage_available(cap(50),Some(sample(20,10,100)),150),Availability::Available(20));
        assert_eq!(storage_available(cap(100),Some(sample(20,35,35)),150),Availability::Unavailable);
        assert_eq!(storage_available(cap(100),Some(sample(20,36,35)),150),Availability::Unavailable);
    }
    #[test]fn lowering_limit_does_not_delete_or_refill(){
        let s=sample(60,10,1000);
        for n in [0,1,60,69,70]{
            assert_eq!(storage_available(cap(n),Some(s),150),Availability::Unavailable);
        }
        assert_eq!(storage_available(cap(71),Some(s),150),Availability::Available(1));
        // Same committed and reserved bytes after the owner's policy change.
        assert_eq!(s.used_bytes,60);assert_eq!(s.reserved_bytes,10);
    }
    #[test]fn absent_stale_future_and_invalid_observations_fail_closed(){
        assert_eq!(storage_available(cap(100),None,150),Availability::Unknown);
        let base=sample(20,10,100);
        for (s,now) in [
            (base,0),(base,99),(base,200),(base,JSON_SAFE_MAX+1),
            (StorageObservation{observed_at_ms:0,..base},150),
            (StorageObservation{expires_at_ms:100,..base},150),
            (StorageObservation{expires_at_ms:JSON_SAFE_MAX+1,..base},150),
            (StorageObservation{used_bytes:JSON_SAFE_MAX+1,..base},150),
            (StorageObservation{reserved_bytes:JSON_SAFE_MAX+1,..base},150),
            (StorageObservation{safe_free_bytes:JSON_SAFE_MAX+1,..base},150),
        ]{
            assert_eq!(storage_available(cap(100),Some(s),now),Availability::Unknown);
        }
        assert_eq!(storage_available(cap(JSON_SAFE_MAX+1),Some(base),150),Availability::Unknown);
    }
    #[test]fn exact_boundaries_and_large_integer_no_wrap(){
        let s=sample(JSON_SAFE_MAX-10,9,JSON_SAFE_MAX);
        assert_eq!(storage_available(cap(JSON_SAFE_MAX),Some(s),100),Availability::Available(1));
        assert_eq!(storage_available(cap(JSON_SAFE_MAX),Some(sample(JSON_SAFE_MAX,JSON_SAFE_MAX,JSON_SAFE_MAX)),150),Availability::Unavailable);
    }
    #[test]fn a_new_sample_cannot_double_count_the_same_pending_bytes(){
        let before=sample(20,30,100);
        let committed=sample(50,0,70);
        assert_eq!(storage_available(cap(100),Some(before),150),Availability::Available(50));
        assert_eq!(storage_available(cap(100),Some(committed),150),Availability::Available(50));
    }
}

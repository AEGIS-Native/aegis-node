//! When a computer that found no work asks the Hub again. One rule for every
//! host: ten thousand waiting computers must cost almost nothing, must not come
//! at the same second, and none of them may wait long for its first job.
//! The first look is at once, and so is the look after somebody pressed Start
//! or Contribute, or after a job was found: then `empty` begins at 0 again.
const MINUTE_MS:u64=60_000;
/// No wait is longer than this, its random part included.
pub const LONGEST_MS:u64=15*MINUTE_MS;
/// The wait after `empty` looks in a row that found nothing, not counting this
/// one: 60 to 90 s, then 2, 4, 8 minutes and up to a quarter more, then 12 to 15.
pub fn until_next_look(node:&str,now_ms:u64,empty:u32)->u64{
    if empty==0{return MINUTE_MS+own_moment(node,now_ms,MINUTE_MS/2);}
    let base=MINUTE_MS.saturating_mul(1u64.checked_shl(empty).unwrap_or(u64::MAX)).min(LONGEST_MS/5*4);
    base+own_moment(node,now_ms,base/4)
}
/// A number below `range` that is another one for every computer and every
/// moment: for all waits that many computers begin at the same second. Not a
/// secret and not for one.
pub fn own_moment(node:&str,now_ms:u64,range:u64)->u64{
    if range==0{return 0;}
    // FNV-1a over both, then the finish of splitmix64: near inputs lie far apart.
    let mut h=0xcbf2_9ce4_8422_2325u64;
    for b in node.bytes().chain(now_ms.to_be_bytes()){h=(h^u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);}
    h=(h^(h>>30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h=(h^(h>>27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    (h^(h>>31))%range
}
#[cfg(test)]
mod tests{
    use super::*;
    const NOW:u64=1_798_000_000_000;
    fn node(n:u64)->String{format!("nod_{n:016x}")}
    #[test]fn the_wait_doubles_up_to_a_quarter_of_an_hour(){
        for (empty,from,to) in [(0u32,60u64,90u64),(1,120,150),(2,240,300),(3,480,600),(4,720,900),(5,720,900),(63,720,900),(64,720,900),(u32::MAX,720,900)]{
            for n in 0..500{
                let wait=until_next_look(&node(n),NOW+n,empty);
                assert!((from*1_000..to*1_000).contains(&wait),"{empty}: {wait}");assert!(wait<LONGEST_MS);
            }
        }
    }
    #[test]fn ten_thousand_that_begin_together_do_not_come_together(){
        for empty in [0u32,1,4]{
            let mut parts=[0u32;30];let (low,range)=match empty{0=>(60_000,30_000),1=>(120_000,30_000),_=>(720_000,180_000)};
            for n in 0..10_000{parts[((until_next_look(&node(n),NOW,empty)-low)*30/range) as usize]+=1;}
            // 333 in each part, were it even.
            assert!(parts.iter().all(|n|(240..430).contains(n)),"{empty}: {parts:?}");
        }
        assert_ne!(until_next_look("nod_1",NOW,0),until_next_look("nod_1",NOW+1,0),"the next look is another moment");
        assert_eq!(own_moment("nod_1",NOW,0),0);assert_eq!(own_moment("nod_1",NOW,1),0);
    }
    #[test]fn a_month_of_waiting_is_few_calls(){
        // ATLAS MAIL-8511E03A: once a minute was 43,200 calls a month for each computer.
        let (mut at,mut looks)=(NOW,0u32);
        while at<NOW+30*24*60*MINUTE_MS{at+=until_next_look("nod_1",at,looks);looks+=1;}
        assert!((2_900..3_700).contains(&looks),"{looks}");
    }
}

//! NE4 bounded logical payload writer for trusted storage adapters.
//! No new file store, quota ledger or filesystem API. The host must hold
//! its existing exclusive admission/write guard through reconciliation.
//! Logical bytes are not physical blocks: platform quota is still required.
use crate::{admission::Availability,storage_policy::{StorageLimit,StorageObservation,storage_available}};
use std::io::{self,Write};

pub struct StorageWriter<'a,W:Write>{
    inner:&'a mut W,remaining:u64,poisoned:bool,
}
impl<'a,W:Write> StorageWriter<'a,W>{
    /// One operation using a fresh trusted observation and an exact upper
    /// bound. Never refill this allowance or discard uncertain writes.
    pub fn new(inner:&'a mut W,limit:StorageLimit,observation:Option<StorageObservation>,
        now_ms:u64,requested_bytes:u64)->io::Result<Self>{
        match storage_available(limit,observation,now_ms){
            Availability::Available(n) if requested_bytes>0&&requested_bytes<=n=>
                Ok(Self{inner,remaining:requested_bytes,poisoned:false}),
            _=>Err(io::Error::new(io::ErrorKind::PermissionDenied,"storage allowance unavailable")),
        }
    }
    pub fn remaining(&self)->u64{self.remaining}
    pub fn is_poisoned(&self)->bool{self.poisoned}
    fn uncertain(&mut self)->io::Error{
        self.poisoned=true;self.remaining=0;
        io::Error::new(io::ErrorKind::Other,"storage write outcome uncertain")
    }
}
impl<W:Write> Write for StorageWriter<'_,W>{
    fn write(&mut self,buf:&[u8])->io::Result<usize>{
        if self.poisoned{return Err(io::Error::new(io::ErrorKind::Other,"storage writer poisoned"));}
        if buf.is_empty(){return Ok(0);}
        let n=u64::try_from(buf.len()).map_err(|_|io::Error::new(io::ErrorKind::InvalidInput,"payload too large"))?;
        if n>self.remaining{return Err(io::Error::new(io::ErrorKind::PermissionDenied,"storage allowance exceeded"));}
        match self.inner.write(buf){
            Ok(w) if w>0&&w<=buf.len()=>{self.remaining-=w as u64;Ok(w)}
            // Even Interrupted is not retried: reconcile uncertain effects.
            _=>Err(self.uncertain()),
        }
    }
    fn flush(&mut self)->io::Result<()>{
        if self.poisoned{return Err(io::Error::new(io::ErrorKind::Other,"storage writer poisoned"));}
        if self.inner.flush().is_err(){return Err(self.uncertain());}
        Ok(())
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    fn limit(n:u64)->StorageLimit{StorageLimit{max_bytes:Some(n)}}
    fn observation()->Option<StorageObservation>{Some(StorageObservation{used_bytes:10,reserved_bytes:5,safe_free_bytes:80,observed_at_ms:100,expires_at_ms:200})}
    #[test]fn actual_sink_never_receives_overlimit_write(){
        let mut sink=Vec::new();
        {let mut w=StorageWriter::new(&mut sink,limit(25),observation(),150,10).unwrap();
         w.write_all(b"123456").unwrap();assert_eq!(w.remaining(),4);
         assert!(w.write_all(b"12345").is_err());assert_eq!(w.remaining(),4);
         w.write_all(b"7890").unwrap();w.flush().unwrap();assert!(w.write_all(b"!").is_err());}
        assert_eq!(sink,b"1234567890");
    }
    #[test]fn invalid_freshness_and_disabled_policy_never_admit(){
        let mut sink=Vec::<u8>::new();
        assert!(StorageWriter::new(&mut sink,limit(25),observation(),200,1).is_err());
        assert!(StorageWriter::new(&mut sink,limit(0),observation(),150,1).is_err());
        assert!(StorageWriter::new(&mut sink,limit(25),None,150,1).is_err());
        assert!(StorageWriter::new(&mut sink,limit(25),observation(),150,11).is_err());
        assert!(StorageWriter::new(&mut sink,limit(25),observation(),150,0).is_err());
        assert!(sink.is_empty());
    }
    struct Short(Vec<u8>);
    impl Write for Short{
        fn write(&mut self,b:&[u8])->io::Result<usize>{let n=b.len().min(2);self.0.extend_from_slice(&b[..n]);Ok(n)}
        fn flush(&mut self)->io::Result<()>{Ok(())}
    }
    #[test]fn short_writes_debit_exact_bytes(){
        let mut sink=Short(Vec::new());
        {let mut w=StorageWriter::new(&mut sink,limit(25),observation(),150,5).unwrap();
         w.write_all(b"12345").unwrap();assert_eq!(w.remaining(),0);w.flush().unwrap();}
        assert_eq!(sink.0,b"12345");
    }
    struct Failing{calls:u32,flush_failure:bool}
    impl Write for Failing{
        fn write(&mut self,b:&[u8])->io::Result<usize>{self.calls+=1;if self.flush_failure{Ok(b.len())}else{Err(io::Error::from(io::ErrorKind::Interrupted))}}
        fn flush(&mut self)->io::Result<()>{Err(io::Error::from(io::ErrorKind::Other))}
    }
    #[test]fn uncertain_write_poison_blocks_replay(){
        let mut sink=Failing{calls:0,flush_failure:false};
        {let mut w=StorageWriter::new(&mut sink,limit(25),observation(),150,5).unwrap();
         assert!(w.write_all(b"123").is_err());assert!(w.is_poisoned());assert_eq!(w.remaining(),0);
         assert!(w.write_all(b"123").is_err());assert!(w.flush().is_err());}
        assert_eq!(sink.calls,1);
    }
    #[test]fn uncertain_flush_poison_blocks_further_writes(){
        let mut sink=Failing{calls:0,flush_failure:true};
        {let mut w=StorageWriter::new(&mut sink,limit(25),observation(),150,5).unwrap();
         w.write_all(b"12").unwrap();assert!(w.flush().is_err());assert!(w.is_poisoned());
         assert!(w.write_all(b"3").is_err());}
        assert_eq!(sink.calls,1);
    }
}

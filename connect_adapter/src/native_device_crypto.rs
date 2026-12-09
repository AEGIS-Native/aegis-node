//! Host-native bridge to the existing NE9 Ed25519 protocol.
//! A trusted in-process Swift/Kotlin binding implements these operations.
//! No key export, new proof format, remote transport or enrollment authority.
use crate::node_pop::DeviceCrypto;
use crate::node_enrollment::Platform;

pub trait NativeKeyOps {
    fn platform(&self)->Platform;
    fn public_key(&mut self)->Result<Vec<u8>,()>;
    fn sha256(&mut self,bytes:&[u8])->Result<Vec<u8>,()>;
    fn sign_ed25519(&mut self,canonical_bytes:&[u8])->Result<Vec<u8>,()>;
}

/// Pin the actual existing public key at composition. Before and after each
/// signature check the same key; a missing or changed key denies. Native
/// implementation must serialize against installer-driven key replacement.
pub struct NativeDeviceCrypto<N>{
    native:N,
    pinned:[u8;32],
}
fn exact<const N:usize>(bytes:Vec<u8>)->Result<[u8;N],()>{
    let a:[u8;N]=bytes.try_into().map_err(|_|())?;
    if a.iter().all(|b|*b==0){return Err(());}
    Ok(a)
}
impl<N:NativeKeyOps> NativeDeviceCrypto<N>{
    pub fn bind(mut native:N,expected:Platform)->Result<Self,()>{
        if !matches!(expected,Platform::Macos|Platform::Android|Platform::Windows)||native.platform()!=expected{return Err(());}
        let pinned=exact(native.public_key()?)?;
        Ok(Self{native,pinned})
    }
    fn current(&mut self)->Result<[u8;32],()>{
        let actual=exact(self.native.public_key()?)?;
        if actual!=self.pinned{return Err(());}
        Ok(actual)
    }
}
impl<N:NativeKeyOps> DeviceCrypto for NativeDeviceCrypto<N>{
    fn public_key(&mut self)->Result<[u8;32],()>{self.current()}
    fn sha256(&mut self,bytes:&[u8])->Result<[u8;32],()>{
        if bytes.is_empty()||bytes.len()>4096{return Err(());}
        exact(self.native.sha256(bytes)?)
    }
    fn sign_ed25519(&mut self,message:&[u8])->Result<[u8;64],()>{
        if message.is_empty()||message.len()>4096{return Err(());}
        self.current()?;
        let sig=exact(self.native.sign_ed25519(message)?)?;
        self.current()?;
        Ok(sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fake {platform:Platform,key:Vec<u8>,signature:Vec<u8>,rotate_on_sign:bool}
    impl NativeKeyOps for Fake {
        fn platform(&self)->Platform{self.platform}
        fn public_key(&mut self)->Result<Vec<u8>,()>{Ok(self.key.clone())}
        fn sha256(&mut self,_:&[u8])->Result<Vec<u8>,()>{Ok(vec![3;32])}
        fn sign_ed25519(&mut self,_:&[u8])->Result<Vec<u8>,()>{
            if self.rotate_on_sign{self.key=vec![2;32];}
            Ok(self.signature.clone())
        }
    }
    fn fake(platform:Platform)->Fake{Fake{platform,key:vec![1;32],signature:vec![4;64],rotate_on_sign:false}}
    #[test] fn accepts_only_exact_supported_platform_and_shapes(){
        for p in [Platform::Macos,Platform::Android,Platform::Windows]{
            let mut b=NativeDeviceCrypto::bind(fake(p),p).unwrap();
            assert_eq!(b.public_key(),Ok([1;32]));
            assert_eq!(b.sha256(b"test"),Ok([3;32]));
            assert_eq!(b.sign_ed25519(b"test"),Ok([4;64]));
            assert!(b.sign_ed25519(b"").is_err());
            assert!(b.sign_ed25519(&[1;4097]).is_err());
        }
        assert!(NativeDeviceCrypto::bind(fake(Platform::Android),Platform::Macos).is_err());
        assert!(NativeDeviceCrypto::bind(fake(Platform::Windows),Platform::Macos).is_err());
        assert!(NativeDeviceCrypto::bind(fake(Platform::Android),Platform::Windows).is_err());
        assert!(NativeDeviceCrypto::bind(fake(Platform::Linux),Platform::Linux).is_err());
        let mut bad=fake(Platform::Macos);bad.key=vec![1;31];
        assert!(NativeDeviceCrypto::bind(bad,Platform::Macos).is_err());
    }
    #[test] fn rejects_key_change_and_malformed_signature(){
        let mut b=NativeDeviceCrypto::bind(fake(Platform::Macos),Platform::Macos).unwrap();
        b.native.key=vec![2;32];assert!(b.sign_ed25519(b"test").is_err());
        let mut b=NativeDeviceCrypto::bind(fake(Platform::Android),Platform::Android).unwrap();
        b.native.rotate_on_sign=true;assert!(b.sign_ed25519(b"test").is_err());
        let mut b=NativeDeviceCrypto::bind(fake(Platform::Android),Platform::Android).unwrap();
        b.native.signature=vec![0;64];assert!(b.sign_ed25519(b"test").is_err());
        b.native.signature=vec![1;63];assert!(b.sign_ed25519(b"test").is_err());
    }
}

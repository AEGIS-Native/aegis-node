//! Ed25519 + SHA-256 provider for the protected device key slot (ATLAS MAIL-54E8E1DE:
//! ed25519-dalek exclusively, no custom crypto). The 32-byte seed is only BORROWED from the
//! caller (DeviceKeyVault::with_seed on Windows); the SigningKey is built inside each call,
//! never returned, and zeroized when it drops (dalek "zeroize" feature). Only public results
//! leave: the public key, the 64-byte RFC 8032 signature and the SHA-256 digest.
//! Portable on purpose (also built under cfg(test) on Linux) so the RFC 8032 known answers
//! run in the normal lane, not only on a Windows runner.
#![cfg_attr(not(windows),allow(dead_code))]
use ed25519_dalek::{Signer,SigningKey};
use sha2::{Digest,Sha256};

pub(crate) fn public_key(seed:&[u8;32])->[u8;32]{SigningKey::from_bytes(seed).verifying_key().to_bytes()}
pub(crate) fn sign(seed:&[u8;32],message:&[u8])->[u8;64]{SigningKey::from_bytes(seed).sign(message).to_bytes()}
pub(crate) fn sha256(bytes:&[u8])->[u8;32]{
    let d=Sha256::digest(bytes);let mut out=[0u8;32];out.copy_from_slice(&d);out
}
#[cfg(test)]
mod tests{
    use super::*;
    fn hex(s:&str)->Vec<u8>{(0..s.len()/2).map(|i|u8::from_str_radix(&s[2*i..2*i+2],16).unwrap()).collect()}
    fn a32(s:&str)->[u8;32]{hex(s).try_into().unwrap()}
    // RFC 8032 section 7.1, TEST 1 (empty message) and TEST 2 (one byte): synthetic public vectors.
    const V:[(&str,&str,&str,&str);2]=[
        ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60","d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a","","e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
        ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb","3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c","72","92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ];
    #[test]fn rfc8032_known_answers_for_public_key_and_signature(){
        for (sk,pk,m,sig) in V{
            let seed=a32(sk);
            assert_eq!(public_key(&seed),a32(pk));
            assert_eq!(sign(&seed,&hex(m)).to_vec(),hex(sig));
        }
    }
    #[test]fn a_signature_verifies_and_a_changed_message_or_key_does_not(){
        let seed=a32(V[1].0);let msg=b"aegis";
        let pk=ed25519_dalek::VerifyingKey::from_bytes(&public_key(&seed)).unwrap();
        let sig=ed25519_dalek::Signature::from_bytes(&sign(&seed,msg));
        assert!(pk.verify_strict(msg,&sig).is_ok());
        assert!(pk.verify_strict(b"aegiS",&sig).is_err());
        let other=ed25519_dalek::VerifyingKey::from_bytes(&public_key(&a32(V[0].0))).unwrap();
        assert!(other.verify_strict(msg,&sig).is_err());
    }
    #[test]fn signatures_are_deterministic_and_distinct_seeds_give_distinct_keys(){
        let a=a32(V[0].0);let b=a32(V[1].0);
        assert_eq!(sign(&a,b"m"),sign(&a,b"m"));
        assert_ne!(sign(&a,b"m"),sign(&a,b"n"));
        assert_ne!(public_key(&a),public_key(&b));
    }
    #[test]fn sha256_known_answers(){
        assert_eq!(sha256(b"abc").to_vec(),hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
        assert_eq!(sha256(b"").to_vec(),hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    }
}

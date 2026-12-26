//! Wire projection of the installer-owned storage setting. This is a section
//! of the existing local settings document, not a second settings store.
//! The host is responsible for authenticating the file and its owner,
//! persisting edits atomically, and re-reading it before allocation.
//! Never feed Hub mission payloads into this interface.
use aegis_node_core::{admission::JSON_SAFE_MAX,storage_policy::StorageLimit};
use serde::{Deserialize,Serialize};

#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct StorageSection{
    max_bytes:Option<u64>,
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum SettingsError{Invalid}

fn validated(max_bytes:Option<u64>)->Result<StorageLimit,SettingsError>{
    if max_bytes.is_some_and(|n|n>JSON_SAFE_MAX){return Err(SettingsError::Invalid);}
    Ok(StorageLimit{max_bytes})
}

/// None means this installer has not opted into storage. For a present
/// section accept only an exact object, with an optional integer max_bytes.
/// Invalid input is an error, never a reason to choose a default quota.
pub fn decode_storage_setting(section:Option<&[u8]>)->Result<StorageLimit,SettingsError>{
    let Some(raw)=section else{return validated(None);};
    if raw.len()>1024||raw.iter().copied().find(|b|!b.is_ascii_whitespace())!=Some(b'{'){
        return Err(SettingsError::Invalid);
    }
    let s:StorageSection=serde_json::from_slice(raw).map_err(|_|SettingsError::Invalid)?;
    validated(s.max_bytes)
}

/// Return only the normalized setting for the existing trusted settings
/// writer; this performs no filesystem operation or resource reservation.
pub fn encode_storage_setting(limit:StorageLimit)->Result<Vec<u8>,SettingsError>{
    let l=validated(limit.max_bytes)?;
    serde_json::to_vec(&StorageSection{max_bytes:l.max_bytes}).map_err(|_|SettingsError::Invalid)
}

#[cfg(test)]
mod tests{
    use super::*;
    use aegis_node_core::{admission::Availability,storage_policy::{storage_available,StorageObservation}};
    #[test]fn omitted_or_explicit_disabled_has_no_default_allocation(){
        for raw in [None,Some(b"{}".as_slice()),Some(b"{\"max_bytes\":null}".as_slice()),Some(b"{\"max_bytes\":0}".as_slice())]{
            let limit=decode_storage_setting(raw).unwrap();
            assert_eq!(storage_available(limit,None,100),Availability::Unavailable);
        }
    }
    #[test]fn arbitrary_installer_choices_roundtrip_exactly(){
        for max_bytes in [None,Some(0),Some(17),Some(987654321),Some(JSON_SAFE_MAX)]{
            let limit=StorageLimit{max_bytes};
            let raw=encode_storage_setting(limit).unwrap();
            assert_eq!(decode_storage_setting(Some(&raw)).unwrap(),limit);
        }
    }
    #[test]fn invalid_settings_fail_closed(){
        for raw in [b"null".as_slice(),b"[42]",b"{\"max_bytes\":-1}",b"{\"max_bytes\":1.5}",
            b"{\"max_bytes\":\"100\"}",b"{\"max_bytes\":true}",b"{\"max_bytes\":1,\"max_bytes\":2}",
            b"{\"max_bytes\":null,\"max_bytes\":2}",b"{\"max_bytes\":9007199254740992}",
            b"{\"max_bytes\":100,\"platform_default\":100}",b"{} {}"]{
            assert_eq!(decode_storage_setting(Some(raw)),Err(SettingsError::Invalid));
        }
        assert!(decode_storage_setting(Some(&[b' ';1025])).is_err());
        assert!(encode_storage_setting(StorageLimit{max_bytes:Some(JSON_SAFE_MAX+1)}).is_err());
    }
    #[test]fn changing_setting_changes_projection_without_changing_usage(){
        let observation=StorageObservation{used_bytes:20,reserved_bytes:5,safe_free_bytes:100,observed_at_ms:100,expires_at_ms:200};
        let old=decode_storage_setting(Some(b"{\"max_bytes\":80}")).unwrap();
        let new=decode_storage_setting(Some(b"{\"max_bytes\":15}")).unwrap();
        assert_eq!(storage_available(old,Some(observation),150),Availability::Available(55));
        assert_eq!(storage_available(new,Some(observation),150),Availability::Unavailable);
        assert_eq!(observation.used_bytes,20);
    }
}

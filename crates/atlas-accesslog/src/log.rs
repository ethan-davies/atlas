use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use atlas_core::PrincipalId;
use atlas_crypto::{SigningSecret, VerifyingKey};

use crate::entry::{AccessEntry, EntryBody, ZERO_HASH};
use crate::error::Error;
use crate::state::AccessState;

pub fn encode_log(entries: &[AccessEntry]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    for entry in entries {
        let bytes = entry.encode()?;
        let len =
            u32::try_from(bytes.len()).map_err(|_| Error::Invalid("entry too large".into()))?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&bytes);
    }
    Ok(out)
}

pub fn decode_log(bytes: &[u8]) -> Result<Vec<AccessEntry>, Error> {
    let mut entries = Vec::new();
    let mut offset = 0;
    while offset < bytes.len() {
        if bytes.len() - offset < 4 {
            return Err(Error::Truncated);
        }
        let len = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if bytes.len() - offset < len {
            return Err(Error::Truncated);
        }
        entries.push(AccessEntry::decode(&bytes[offset..offset + len])?);
        offset += len;
    }
    Ok(entries)
}

pub fn verify_and_replay(entries: &[AccessEntry]) -> Result<AccessState, Error> {
    if entries.is_empty() {
        return Err(Error::Empty);
    }
    if !matches!(entries[0].body, EntryBody::Genesis { .. }) {
        return Err(Error::MissingGenesis);
    }
    let mut state = AccessState::default();
    let mut prev = ZERO_HASH;
    for (index, entry) in entries.iter().enumerate() {
        if entry.seq != index as u64 {
            return Err(Error::BadSequence(entry.seq));
        }
        if entry.prev.as_slice() != prev {
            return Err(Error::BrokenChain(entry.seq));
        }
        let key = if index == 0 {
            genesis_key(entry)?
        } else {
            state.verifying_key(entry.author)?
        };
        entry.verify_signature(&key)?;
        state.apply(entry)?;
        prev = entry.hash()?;
    }
    Ok(state)
}

fn genesis_key(entry: &AccessEntry) -> Result<VerifyingKey, Error> {
    match &entry.body {
        EntryBody::Genesis { founder, .. } => {
            let bytes: [u8; 32] = founder
                .verifying_key
                .as_slice()
                .try_into()
                .map_err(|_| Error::Invalid("verifying key must be 32 bytes".into()))?;
            if founder.id != atlas_core::principal_id(&bytes) {
                return Err(Error::Invalid("founder principal id mismatch".into()));
            }
            if entry.author != founder.id {
                return Err(Error::Unauthorized);
            }
            Ok(VerifyingKey::from_bytes(bytes))
        }
        _ => Err(Error::MissingGenesis),
    }
}

pub fn read_log(path: &Path) -> Result<Vec<AccessEntry>, Error> {
    let bytes = fs::read(path).map_err(|err| Error::Invalid(err.to_string()))?;
    decode_log(&bytes)
}

pub fn write_log(path: &Path, entries: &[AccessEntry]) -> Result<(), Error> {
    let bytes = encode_log(entries)?;
    fs::write(path, bytes).map_err(|err| Error::Invalid(err.to_string()))
}

pub fn append_entry(path: &Path, entry: &AccessEntry) -> Result<(), Error> {
    let bytes = entry.encode()?;
    let len = u32::try_from(bytes.len()).map_err(|_| Error::Invalid("entry too large".into()))?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|err| Error::Invalid(err.to_string()))?;
    file.write_all(&len.to_be_bytes())
        .and_then(|_| file.write_all(&bytes))
        .map_err(|err| Error::Invalid(err.to_string()))?;
    Ok(())
}

pub fn sign_next(
    state: &AccessState,
    author: PrincipalId,
    secret: &SigningSecret,
    time: i64,
    body: EntryBody,
) -> Result<AccessEntry, Error> {
    let mut entry = AccessEntry::unsigned(state.next_seq, state.tip, time, author, body);
    entry.sign(secret)?;
    Ok(entry)
}

use cbor2::Cbor;

use crate::encoding::{decode, encode};
use crate::error::Error;
use crate::hash::hash;
use crate::id::{CommitId, PrincipalId};
use crate::object::{FORMAT_VERSION, SIGNATURE_LEN};

pub const DOMAIN_REF_ENTRY: &str = "atlas/ref-entry/v1";
pub const ZERO_HASH: [u8; 32] = [0u8; 32];

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct RefLogBody {
    #[cbor(key = 0)]
    pub version: u16,
    #[cbor(key = 1)]
    pub seq: u64,
    #[cbor(key = 2)]
    #[serde(with = "serde_bytes")]
    pub prev: Vec<u8>,
    #[cbor(key = 3)]
    pub name: String,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old: Option<CommitId>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new: Option<CommitId>,
    #[cbor(key = 6)]
    pub signer: PrincipalId,
    #[cbor(key = 7)]
    pub time: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct RefLogEntry {
    #[cbor(key = 0)]
    pub version: u16,
    #[cbor(key = 1)]
    pub seq: u64,
    #[cbor(key = 2)]
    #[serde(with = "serde_bytes")]
    pub prev: Vec<u8>,
    #[cbor(key = 3)]
    pub name: String,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old: Option<CommitId>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new: Option<CommitId>,
    #[cbor(key = 6)]
    pub signer: PrincipalId,
    #[cbor(key = 7)]
    pub time: i64,
    #[cbor(key = 8)]
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl RefLogEntry {
    pub fn unsigned(
        seq: u64,
        prev: [u8; 32],
        name: String,
        old: Option<CommitId>,
        new: Option<CommitId>,
        signer: PrincipalId,
        time: i64,
    ) -> Self {
        Self {
            version: FORMAT_VERSION,
            seq,
            prev: prev.to_vec(),
            name,
            old,
            new,
            signer,
            time,
            signature: Vec::new(),
        }
    }

    pub fn body(&self) -> RefLogBody {
        RefLogBody {
            version: self.version,
            seq: self.seq,
            prev: self.prev.clone(),
            name: self.name.clone(),
            old: self.old,
            new: self.new,
            signer: self.signer,
            time: self.time,
        }
    }

    pub fn hash(&self) -> Result<[u8; 32], Error> {
        Ok(hash(DOMAIN_REF_ENTRY, &encode(&self.body())?).0)
    }

    pub fn validate(&self) -> Result<(), Error> {
        if self.version != FORMAT_VERSION {
            return Err(Error::UnsupportedVersion(self.version));
        }
        if self.prev.len() != 32 {
            return Err(Error::Decode("ref log prev hash must be 32 bytes".into()));
        }
        if !self.signature.is_empty() && self.signature.len() != SIGNATURE_LEN {
            return Err(Error::InvalidSignature);
        }
        if self.name.is_empty() {
            return Err(Error::Decode("ref name is empty".into()));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        encode(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let entry: Self = decode(bytes)?;
        entry.validate()?;
        Ok(entry)
    }
}

pub fn encode_ref_log(entries: &[RefLogEntry]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    for entry in entries {
        let bytes = entry.encode()?;
        let len =
            u32::try_from(bytes.len()).map_err(|_| Error::Encode("entry too large".into()))?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&bytes);
    }
    Ok(out)
}

pub fn decode_ref_log(bytes: &[u8]) -> Result<Vec<RefLogEntry>, Error> {
    let mut entries = Vec::new();
    let mut offset = 0;
    while offset < bytes.len() {
        if bytes.len() - offset < 4 {
            return Err(Error::Decode("ref log is truncated".into()));
        }
        let len = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if bytes.len() - offset < len {
            return Err(Error::Decode("ref log is truncated".into()));
        }
        entries.push(RefLogEntry::decode(&bytes[offset..offset + len])?);
        offset += len;
    }
    Ok(entries)
}

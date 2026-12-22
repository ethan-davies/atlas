use cbor2::Cbor;
use serde::{Deserialize, Serialize};

use crate::conflict::Conflict;
use crate::encoding::{decode, encode};
use crate::error::Error;
use crate::id::{BlobId, ChangeId, CommitId, Commitment, FileId, PrincipalId, ScopeId};

pub const FORMAT_VERSION: u16 = 1;
pub const SALT_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const SIGNATURE_LEN: usize = 64;

fn require_version(version: u16) -> Result<(), Error> {
    if version == FORMAT_VERSION {
        Ok(())
    } else {
        Err(Error::UnsupportedVersion(version))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct TreeEntry {
    #[cbor(key = 0)]
    pub path: String,
    #[cbor(key = 1)]
    pub file_id: FileId,
    #[cbor(key = 2)]
    pub blob_refs: Vec<BlobId>,
    #[cbor(key = 3)]
    pub mode: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Put {
        path: String,
        file_id: FileId,
        blob_refs: Vec<BlobId>,
        mode: u32,
    },
    Delete {
        path: String,
    },
    Rename {
        from: String,
        to: String,
        file_id: FileId,
    },
    SetMode {
        path: String,
        mode: u32,
    },
}

#[derive(Cbor)]
#[serde(deny_unknown_fields)]
struct OpWire {
    #[cbor(key = 0)]
    kind: u8,
    #[cbor(key = 1)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    file_id: Option<FileId>,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blob_refs: Option<Vec<BlobId>>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mode: Option<u32>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    from: Option<String>,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    to: Option<String>,
}

impl From<&Op> for OpWire {
    fn from(op: &Op) -> Self {
        match op {
            Op::Put {
                path,
                file_id,
                blob_refs,
                mode,
            } => Self {
                kind: 1,
                path: Some(path.clone()),
                file_id: Some(*file_id),
                blob_refs: Some(blob_refs.clone()),
                mode: Some(*mode),
                from: None,
                to: None,
            },
            Op::Delete { path } => Self {
                kind: 2,
                path: Some(path.clone()),
                file_id: None,
                blob_refs: None,
                mode: None,
                from: None,
                to: None,
            },
            Op::Rename { from, to, file_id } => Self {
                kind: 3,
                path: None,
                file_id: Some(*file_id),
                blob_refs: None,
                mode: None,
                from: Some(from.clone()),
                to: Some(to.clone()),
            },
            Op::SetMode { path, mode } => Self {
                kind: 4,
                path: Some(path.clone()),
                file_id: None,
                blob_refs: None,
                mode: Some(*mode),
                from: None,
                to: None,
            },
        }
    }
}

impl TryFrom<OpWire> for Op {
    type Error = Error;

    fn try_from(wire: OpWire) -> Result<Self, Self::Error> {
        match wire.kind {
            1 => Ok(Op::Put {
                path: wire
                    .path
                    .ok_or_else(|| Error::Decode("put missing path".into()))?,
                file_id: wire
                    .file_id
                    .ok_or_else(|| Error::Decode("put missing file_id".into()))?,
                blob_refs: wire
                    .blob_refs
                    .ok_or_else(|| Error::Decode("put missing blob_refs".into()))?,
                mode: wire
                    .mode
                    .ok_or_else(|| Error::Decode("put missing mode".into()))?,
            }),
            2 => Ok(Op::Delete {
                path: wire
                    .path
                    .ok_or_else(|| Error::Decode("delete missing path".into()))?,
            }),
            3 => Ok(Op::Rename {
                from: wire
                    .from
                    .ok_or_else(|| Error::Decode("rename missing from".into()))?,
                to: wire
                    .to
                    .ok_or_else(|| Error::Decode("rename missing to".into()))?,
                file_id: wire
                    .file_id
                    .ok_or_else(|| Error::Decode("rename missing file_id".into()))?,
            }),
            4 => Ok(Op::SetMode {
                path: wire
                    .path
                    .ok_or_else(|| Error::Decode("set_mode missing path".into()))?,
                mode: wire
                    .mode
                    .ok_or_else(|| Error::Decode("set_mode missing mode".into()))?,
            }),
            other => Err(Error::Decode(format!("unknown op kind {other}"))),
        }
    }
}

impl Serialize for Op {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        OpWire::from(self).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Op {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = OpWire::deserialize(deserializer)?;
        Op::try_from(wire).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct LayerPlainBody {
    #[cbor(key = 0)]
    pub version: u16,
    #[cbor(key = 1)]
    pub ops: Vec<Op>,
    #[cbor(key = 2)]
    pub deps: Vec<Commitment>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<Vec<TreeEntry>>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<Conflict>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct LayerPlain {
    #[cbor(key = 0)]
    pub version: u16,
    #[cbor(key = 1)]
    pub ops: Vec<Op>,
    #[cbor(key = 2)]
    pub deps: Vec<Commitment>,
    #[cbor(key = 3)]
    #[serde(with = "serde_bytes")]
    pub salt: Vec<u8>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<Vec<TreeEntry>>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<Conflict>,
}

impl LayerPlain {
    pub fn body_without_salt(&self) -> LayerPlainBody {
        LayerPlainBody {
            version: self.version,
            ops: self.ops.clone(),
            deps: self.deps.clone(),
            checkpoint: self.checkpoint.clone(),
            note: self.note.clone(),
            conflicts: self.conflicts.clone(),
        }
    }

    pub fn validate(&self) -> Result<(), Error> {
        require_version(self.version)?;
        if self.salt.len() != SALT_LEN {
            return Err(Error::InvalidSalt);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        encode(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let layer: Self = decode(bytes)?;
        layer.validate()?;
        Ok(layer)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct LayerSealed {
    #[cbor(key = 0)]
    pub version: u16,
    #[cbor(key = 1)]
    pub scope_id: ScopeId,
    #[cbor(key = 2)]
    pub epoch: u32,
    #[cbor(key = 3)]
    #[serde(with = "serde_bytes")]
    pub nonce: Vec<u8>,
    #[cbor(key = 4)]
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
}

impl LayerSealed {
    pub fn validate(&self) -> Result<(), Error> {
        require_version(self.version)?;
        if self.nonce.len() != NONCE_LEN {
            return Err(Error::InvalidNonce);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        encode(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let layer: Self = decode(bytes)?;
        layer.validate()?;
        Ok(layer)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct LayerRef {
    #[cbor(key = 0)]
    pub scope_id: ScopeId,
    #[cbor(key = 1)]
    pub commitment: Commitment,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    #[cbor(key = 0)]
    pub agent: String,
    #[cbor(key = 1)]
    pub model: String,
    #[cbor(key = 2)]
    pub session: String,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "serde_bytes")]
    pub tool_calls_digest: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct CommitBody {
    #[cbor(key = 0)]
    pub version: u16,
    #[cbor(key = 1)]
    pub change_id: ChangeId,
    #[cbor(key = 2)]
    pub parents: Vec<CommitId>,
    #[cbor(key = 3)]
    pub layers: Vec<LayerRef>,
    #[cbor(key = 4)]
    pub policy_ref: Commitment,
    #[cbor(key = 5)]
    pub author: PrincipalId,
    #[cbor(key = 6)]
    pub time: i64,
    #[cbor(key = 7)]
    pub message: String,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<Provenance>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct Commit {
    #[cbor(key = 0)]
    pub version: u16,
    #[cbor(key = 1)]
    pub change_id: ChangeId,
    #[cbor(key = 2)]
    pub parents: Vec<CommitId>,
    #[cbor(key = 3)]
    pub layers: Vec<LayerRef>,
    #[cbor(key = 4)]
    pub policy_ref: Commitment,
    #[cbor(key = 5)]
    pub author: PrincipalId,
    #[cbor(key = 6)]
    pub time: i64,
    #[cbor(key = 7)]
    pub message: String,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<Provenance>,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "serde_bytes")]
    pub signature: Option<Vec<u8>>,
}

impl Commit {
    pub fn body_without_signature(&self) -> CommitBody {
        let mut layers = self.layers.clone();
        layers.sort_by_key(|layer| layer.scope_id);
        CommitBody {
            version: self.version,
            change_id: self.change_id,
            parents: self.parents.clone(),
            layers,
            policy_ref: self.policy_ref,
            author: self.author,
            time: self.time,
            message: self.message.clone(),
            provenance: self.provenance.clone(),
        }
    }

    pub fn validate(&self) -> Result<(), Error> {
        require_version(self.version)?;
        if let Some(signature) = &self.signature
            && signature.len() != SIGNATURE_LEN
        {
            return Err(Error::InvalidSignature);
        }
        if !self
            .layers
            .windows(2)
            .all(|pair| pair[0].scope_id <= pair[1].scope_id)
        {
            return Err(Error::UnsortedLayers);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        encode(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let commit: Self = decode(bytes)?;
        commit.validate()?;
        Ok(commit)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct KeyEnvelope {
    #[cbor(key = 0)]
    pub recipient_kind: u8,
    #[cbor(key = 1)]
    #[serde(with = "serde_bytes")]
    pub recipient_id: Vec<u8>,
    #[cbor(key = 2)]
    #[serde(with = "serde_bytes")]
    pub wrapped_key: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct Epoch {
    #[cbor(key = 0)]
    pub n: u32,
    #[cbor(key = 1)]
    pub key_envelopes: Vec<KeyEnvelope>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    #[cbor(key = 0)]
    pub version: u16,
    #[cbor(key = 1)]
    pub id: ScopeId,
    #[cbor(key = 2)]
    pub label: String,
    #[cbor(key = 3)]
    pub epochs: Vec<Epoch>,
}

impl Scope {
    pub fn validate(&self) -> Result<(), Error> {
        require_version(self.version)
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        encode(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let scope: Self = decode(bytes)?;
        scope.validate()?;
        Ok(scope)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct WriteAudience {
    #[cbor(key = 0)]
    pub scopes: Vec<ScopeId>,
    #[cbor(key = 1)]
    pub principals: Vec<PrincipalId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefFlags {
    pub fast_forward_only: bool,
    pub require_review: bool,
    pub protected: bool,
    pub immutable: bool,
}

impl RefFlags {
    pub const FAST_FORWARD_ONLY: u32 = 1;
    pub const REQUIRE_REVIEW: u32 = 1 << 1;
    pub const PROTECTED: u32 = 1 << 2;
    pub const IMMUTABLE: u32 = 1 << 3;

    pub fn bits(self) -> u32 {
        let mut bits = 0;
        if self.fast_forward_only {
            bits |= Self::FAST_FORWARD_ONLY;
        }
        if self.require_review {
            bits |= Self::REQUIRE_REVIEW;
        }
        if self.protected {
            bits |= Self::PROTECTED;
        }
        if self.immutable {
            bits |= Self::IMMUTABLE;
        }
        bits
    }

    pub fn from_bits(bits: u32) -> Result<Self, Error> {
        if bits & !0b1111 != 0 {
            return Err(Error::Decode("unknown ref flag bits".into()));
        }
        Ok(Self {
            fast_forward_only: bits & Self::FAST_FORWARD_ONLY != 0,
            require_review: bits & Self::REQUIRE_REVIEW != 0,
            protected: bits & Self::PROTECTED != 0,
            immutable: bits & Self::IMMUTABLE != 0,
        })
    }
}

impl Serialize for RefFlags {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u32(self.bits())
    }
}

impl<'de> Deserialize<'de> for RefFlags {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bits = u32::deserialize(deserializer)?;
        RefFlags::from_bits(bits).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct Ref {
    #[cbor(key = 0)]
    pub version: u16,
    #[cbor(key = 1)]
    pub name: String,
    #[cbor(key = 2)]
    pub target: CommitId,
    #[cbor(key = 3)]
    pub visibility: ScopeId,
    #[cbor(key = 4)]
    pub write: WriteAudience,
    #[cbor(key = 5)]
    pub flags: RefFlags,
}

impl Ref {
    pub fn validate(&self) -> Result<(), Error> {
        require_version(self.version)
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        encode(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let reference: Self = decode(bytes)?;
        reference.validate()?;
        Ok(reference)
    }
}

impl Op {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        encode(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        decode(bytes)
    }
}

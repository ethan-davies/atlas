use cbor2::Cbor;
use serde::{Deserialize, Serialize};

use crate::encoding::{decode, encode};
use crate::error::Error;
use crate::id::{CommentId, CommitId, PrincipalId, PullRequestId, ScopeId};
use crate::object::{FORMAT_VERSION, NONCE_LEN, SIGNATURE_LEN};

fn require_version(version: u16) -> Result<(), Error> {
    if version == FORMAT_VERSION {
        Ok(())
    } else {
        Err(Error::UnsupportedVersion(version))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PullRequestStatus {
    Open,
    Merged,
    Closed,
}

impl PullRequestStatus {
    pub fn code(self) -> u8 {
        match self {
            Self::Open => 0,
            Self::Merged => 1,
            Self::Closed => 2,
        }
    }

    pub fn from_code(code: u8) -> Result<Self, Error> {
        match code {
            0 => Ok(Self::Open),
            1 => Ok(Self::Merged),
            2 => Ok(Self::Closed),
            other => Err(Error::Decode(format!(
                "unknown pull request status {other}"
            ))),
        }
    }
}

impl Serialize for PullRequestStatus {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.code())
    }
}

impl<'de> Deserialize<'de> for PullRequestStatus {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let code = u8::deserialize(deserializer)?;
        PullRequestStatus::from_code(code).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommentKind {
    Comment,
    Approve,
    RequestChanges,
}

impl CommentKind {
    pub fn code(self) -> u8 {
        match self {
            Self::Comment => 0,
            Self::Approve => 1,
            Self::RequestChanges => 2,
        }
    }

    pub fn from_code(code: u8) -> Result<Self, Error> {
        match code {
            0 => Ok(Self::Comment),
            1 => Ok(Self::Approve),
            2 => Ok(Self::RequestChanges),
            other => Err(Error::Decode(format!("unknown comment kind {other}"))),
        }
    }
}

impl Serialize for CommentKind {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.code())
    }
}

impl<'de> Deserialize<'de> for CommentKind {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let code = u8::deserialize(deserializer)?;
        CommentKind::from_code(code).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct CommentRef {
    #[cbor(key = 0)]
    pub id: CommentId,
    #[cbor(key = 1)]
    pub scope_id: ScopeId,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct PullRequestPlain {
    #[cbor(key = 0)]
    pub version: u16,
    #[cbor(key = 1)]
    pub source: String,
    #[cbor(key = 2)]
    pub source_commit: CommitId,
    #[cbor(key = 3)]
    pub target: String,
    #[cbor(key = 4)]
    pub title: String,
    #[cbor(key = 5)]
    pub description: String,
    #[cbor(key = 6)]
    pub publish_on_merge: bool,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_commit: Option<CommitId>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub comments: Vec<CommentRef>,
}

impl PullRequestPlain {
    pub fn validate(&self) -> Result<(), Error> {
        require_version(self.version)?;
        if self.source.is_empty() || self.target.is_empty() || self.title.is_empty() {
            return Err(Error::Decode("pull request fields are empty".into()));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        encode(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let plain: Self = decode(bytes)?;
        plain.validate()?;
        Ok(plain)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct PullRequestBody {
    #[cbor(key = 0)]
    pub version: u16,
    #[cbor(key = 1)]
    pub id: PullRequestId,
    #[cbor(key = 2)]
    pub scope_id: ScopeId,
    #[cbor(key = 3)]
    pub epoch: u32,
    #[cbor(key = 4)]
    pub author: PrincipalId,
    #[cbor(key = 5)]
    pub time: i64,
    #[cbor(key = 6)]
    pub status: PullRequestStatus,
    #[cbor(key = 7)]
    #[serde(with = "serde_bytes")]
    pub nonce: Vec<u8>,
    #[cbor(key = 8)]
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
    #[cbor(key = 9)]
    pub signer: PrincipalId,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct PullRequest {
    #[cbor(key = 0)]
    pub version: u16,
    #[cbor(key = 1)]
    pub id: PullRequestId,
    #[cbor(key = 2)]
    pub scope_id: ScopeId,
    #[cbor(key = 3)]
    pub epoch: u32,
    #[cbor(key = 4)]
    pub author: PrincipalId,
    #[cbor(key = 5)]
    pub time: i64,
    #[cbor(key = 6)]
    pub status: PullRequestStatus,
    #[cbor(key = 7)]
    #[serde(with = "serde_bytes")]
    pub nonce: Vec<u8>,
    #[cbor(key = 8)]
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
    #[cbor(key = 9)]
    pub signer: PrincipalId,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "serde_bytes")]
    pub signature: Option<Vec<u8>>,
}

impl PullRequest {
    pub fn body_without_signature(&self) -> PullRequestBody {
        PullRequestBody {
            version: self.version,
            id: self.id,
            scope_id: self.scope_id,
            epoch: self.epoch,
            author: self.author,
            time: self.time,
            status: self.status,
            nonce: self.nonce.clone(),
            ciphertext: self.ciphertext.clone(),
            signer: self.signer,
        }
    }

    pub fn validate(&self) -> Result<(), Error> {
        require_version(self.version)?;
        if self.nonce.len() != NONCE_LEN {
            return Err(Error::InvalidNonce);
        }
        if let Some(signature) = &self.signature
            && signature.len() != SIGNATURE_LEN
        {
            return Err(Error::InvalidSignature);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        encode(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let pull: Self = decode(bytes)?;
        pull.validate()?;
        Ok(pull)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct CommentPlain {
    #[cbor(key = 0)]
    pub version: u16,
    #[cbor(key = 1)]
    pub body: String,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<CommentId>,
}

impl CommentPlain {
    pub fn validate(&self) -> Result<(), Error> {
        require_version(self.version)
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        encode(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let plain: Self = decode(bytes)?;
        plain.validate()?;
        Ok(plain)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct PullRequestCommentBody {
    #[cbor(key = 0)]
    pub version: u16,
    #[cbor(key = 1)]
    pub id: CommentId,
    #[cbor(key = 2)]
    pub pull_request: PullRequestId,
    #[cbor(key = 3)]
    pub scope_id: ScopeId,
    #[cbor(key = 4)]
    pub epoch: u32,
    #[cbor(key = 5)]
    pub author: PrincipalId,
    #[cbor(key = 6)]
    pub time: i64,
    #[cbor(key = 7)]
    pub kind: CommentKind,
    #[cbor(key = 8)]
    #[serde(with = "serde_bytes")]
    pub nonce: Vec<u8>,
    #[cbor(key = 9)]
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct PullRequestComment {
    #[cbor(key = 0)]
    pub version: u16,
    #[cbor(key = 1)]
    pub id: CommentId,
    #[cbor(key = 2)]
    pub pull_request: PullRequestId,
    #[cbor(key = 3)]
    pub scope_id: ScopeId,
    #[cbor(key = 4)]
    pub epoch: u32,
    #[cbor(key = 5)]
    pub author: PrincipalId,
    #[cbor(key = 6)]
    pub time: i64,
    #[cbor(key = 7)]
    pub kind: CommentKind,
    #[cbor(key = 8)]
    #[serde(with = "serde_bytes")]
    pub nonce: Vec<u8>,
    #[cbor(key = 9)]
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "serde_bytes")]
    pub signature: Option<Vec<u8>>,
}

impl PullRequestComment {
    pub fn body_without_signature(&self) -> PullRequestCommentBody {
        PullRequestCommentBody {
            version: self.version,
            id: self.id,
            pull_request: self.pull_request,
            scope_id: self.scope_id,
            epoch: self.epoch,
            author: self.author,
            time: self.time,
            kind: self.kind,
            nonce: self.nonce.clone(),
            ciphertext: self.ciphertext.clone(),
        }
    }

    pub fn validate(&self) -> Result<(), Error> {
        require_version(self.version)?;
        if self.nonce.len() != NONCE_LEN {
            return Err(Error::InvalidNonce);
        }
        if let Some(signature) = &self.signature
            && signature.len() != SIGNATURE_LEN
        {
            return Err(Error::InvalidSignature);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        encode(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let comment: Self = decode(bytes)?;
        comment.validate()?;
        Ok(comment)
    }
}

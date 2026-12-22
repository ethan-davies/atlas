use atlas_core::{BlobId, CommitId, Commitment, PrincipalId, ScopeId, decode, encode};
use atlas_crypto::{Signature, SigningSecret, VerifyingKey, sign, verify};
use cbor2::Cbor;
use serde::{Deserialize, Serialize};

use crate::error::Error;

pub const FORMAT_VERSION: u16 = 1;
pub const DOMAIN_ENTRY: &str = "atlas/access-entry/v1";
pub const ZERO_HASH: [u8; 32] = [0u8; 32];

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct PrincipalRecord {
    #[cbor(key = 0)]
    pub id: PrincipalId,
    #[cbor(key = 1)]
    #[serde(with = "serde_bytes")]
    pub verifying_key: Vec<u8>,
    #[cbor(key = 2)]
    #[serde(with = "serde_bytes")]
    pub wrapping_key: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryBody {
    Genesis {
        admins: Vec<PrincipalId>,
        quorum: u32,
        founder: PrincipalRecord,
    },
    AddPrincipal {
        principal: PrincipalRecord,
    },
    CreateGroup {
        name: String,
        members: Vec<PrincipalId>,
    },
    CreateScope {
        scope_id: ScopeId,
        label: String,
        epoch_key: Option<Vec<u8>>,
    },
    RenameScope {
        scope_id: ScopeId,
        label: String,
    },
    Grant {
        scope_id: ScopeId,
        epoch: u32,
        recipient_kind: u8,
        recipient_id: Vec<u8>,
        wrapped_key: Vec<u8>,
    },
    Revoke {
        scope_id: ScopeId,
        recipient_kind: u8,
        recipient_id: Vec<u8>,
    },
    RotateEpoch {
        scope_id: ScopeId,
        epoch: u32,
    },
    Publish {
        scope_id: ScopeId,
        epoch: u32,
        key: Vec<u8>,
    },
    SchedulePublish {
        scope_id: ScopeId,
        time: i64,
        publisher: PrincipalId,
    },
    DeleteScope {
        scope_id: ScopeId,
    },
    SetPolicyRef {
        policy_ref: Vec<u8>,
    },
    SetAdmins {
        admins: Vec<PrincipalId>,
        quorum: u32,
    },
    RescopeLayer {
        commitment: Commitment,
        from_scope: ScopeId,
        to_scope: ScopeId,
        blobs: Vec<BlobId>,
    },
    HistoryCut {
        scope_id: ScopeId,
        commit_id: CommitId,
        mode: u8,
    },
    AddGroupMember {
        name: String,
        member: PrincipalId,
    },
    RemoveGroupMember {
        name: String,
        member: PrincipalId,
    },
}

pub const CUT_FULL: u8 = 0;
pub const CUT_FROM_HERE: u8 = 1;
pub const CUT_SQUASH: u8 = 2;

#[derive(Cbor)]
#[serde(deny_unknown_fields)]
struct BodyWire {
    #[cbor(key = 0)]
    kind: u8,
    #[cbor(key = 1)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    admins: Option<Vec<PrincipalId>>,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    quorum: Option<u32>,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    principal: Option<PrincipalRecord>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    members: Option<Vec<PrincipalId>>,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scope_id: Option<ScopeId>,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "serde_bytes")]
    epoch_key: Option<Vec<u8>>,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    epoch: Option<u32>,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recipient_kind: Option<u8>,
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "serde_bytes")]
    recipient_id: Option<Vec<u8>>,
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "serde_bytes")]
    wrapped_key: Option<Vec<u8>>,
    #[cbor(key = 13)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    time: Option<i64>,
    #[cbor(key = 14)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "serde_bytes")]
    key: Option<Vec<u8>>,
    #[cbor(key = 15)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "serde_bytes")]
    policy_ref: Option<Vec<u8>>,
    #[cbor(key = 16)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    to_scope: Option<ScopeId>,
    #[cbor(key = 17)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitment: Option<Commitment>,
    #[cbor(key = 18)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blobs: Option<Vec<BlobId>>,
    #[cbor(key = 19)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commit_id: Option<CommitId>,
    #[cbor(key = 20)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mode: Option<u8>,
    #[cbor(key = 21)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    member: Option<PrincipalId>,
    #[cbor(key = 22)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    publisher: Option<PrincipalId>,
}

impl From<&EntryBody> for BodyWire {
    fn from(body: &EntryBody) -> Self {
        let mut wire = Self {
            kind: 0,
            admins: None,
            quorum: None,
            principal: None,
            name: None,
            members: None,
            scope_id: None,
            label: None,
            epoch_key: None,
            epoch: None,
            recipient_kind: None,
            recipient_id: None,
            wrapped_key: None,
            time: None,
            key: None,
            policy_ref: None,
            to_scope: None,
            commitment: None,
            blobs: None,
            commit_id: None,
            mode: None,
            member: None,
            publisher: None,
        };
        match body {
            EntryBody::Genesis {
                admins,
                quorum,
                founder,
            } => {
                wire.kind = 0;
                wire.admins = Some(admins.clone());
                wire.quorum = Some(*quorum);
                wire.principal = Some(founder.clone());
            }
            EntryBody::AddPrincipal { principal } => {
                wire.kind = 1;
                wire.principal = Some(principal.clone());
            }
            EntryBody::CreateGroup { name, members } => {
                wire.kind = 2;
                wire.name = Some(name.clone());
                wire.members = Some(members.clone());
            }
            EntryBody::CreateScope {
                scope_id,
                label,
                epoch_key,
            } => {
                wire.kind = 3;
                wire.scope_id = Some(*scope_id);
                wire.label = Some(label.clone());
                wire.epoch_key = epoch_key.clone();
            }
            EntryBody::RenameScope { scope_id, label } => {
                wire.kind = 4;
                wire.scope_id = Some(*scope_id);
                wire.label = Some(label.clone());
            }
            EntryBody::Grant {
                scope_id,
                epoch,
                recipient_kind,
                recipient_id,
                wrapped_key,
            } => {
                wire.kind = 5;
                wire.scope_id = Some(*scope_id);
                wire.epoch = Some(*epoch);
                wire.recipient_kind = Some(*recipient_kind);
                wire.recipient_id = Some(recipient_id.clone());
                wire.wrapped_key = Some(wrapped_key.clone());
            }
            EntryBody::Revoke {
                scope_id,
                recipient_kind,
                recipient_id,
            } => {
                wire.kind = 6;
                wire.scope_id = Some(*scope_id);
                wire.recipient_kind = Some(*recipient_kind);
                wire.recipient_id = Some(recipient_id.clone());
            }
            EntryBody::RotateEpoch { scope_id, epoch } => {
                wire.kind = 7;
                wire.scope_id = Some(*scope_id);
                wire.epoch = Some(*epoch);
            }
            EntryBody::Publish {
                scope_id,
                epoch,
                key,
            } => {
                wire.kind = 8;
                wire.scope_id = Some(*scope_id);
                wire.epoch = Some(*epoch);
                wire.key = Some(key.clone());
            }
            EntryBody::SchedulePublish {
                scope_id,
                time,
                publisher,
            } => {
                wire.kind = 9;
                wire.scope_id = Some(*scope_id);
                wire.time = Some(*time);
                wire.publisher = Some(*publisher);
            }
            EntryBody::DeleteScope { scope_id } => {
                wire.kind = 10;
                wire.scope_id = Some(*scope_id);
            }
            EntryBody::SetPolicyRef { policy_ref } => {
                wire.kind = 11;
                wire.policy_ref = Some(policy_ref.clone());
            }
            EntryBody::SetAdmins { admins, quorum } => {
                wire.kind = 12;
                wire.admins = Some(admins.clone());
                wire.quorum = Some(*quorum);
            }
            EntryBody::RescopeLayer {
                commitment,
                from_scope,
                to_scope,
                blobs,
            } => {
                wire.kind = 13;
                wire.commitment = Some(*commitment);
                wire.scope_id = Some(*from_scope);
                wire.to_scope = Some(*to_scope);
                wire.blobs = Some(blobs.clone());
            }
            EntryBody::HistoryCut {
                scope_id,
                commit_id,
                mode,
            } => {
                wire.kind = 14;
                wire.scope_id = Some(*scope_id);
                wire.commit_id = Some(*commit_id);
                wire.mode = Some(*mode);
            }
            EntryBody::AddGroupMember { name, member } => {
                wire.kind = 15;
                wire.name = Some(name.clone());
                wire.member = Some(*member);
            }
            EntryBody::RemoveGroupMember { name, member } => {
                wire.kind = 16;
                wire.name = Some(name.clone());
                wire.member = Some(*member);
            }
        }
        wire
    }
}

impl TryFrom<BodyWire> for EntryBody {
    type Error = Error;

    fn try_from(wire: BodyWire) -> Result<Self, Self::Error> {
        match wire.kind {
            0 => Ok(Self::Genesis {
                admins: req(wire.admins, "genesis admins")?,
                quorum: req(wire.quorum, "genesis quorum")?,
                founder: req(wire.principal, "genesis founder")?,
            }),
            1 => Ok(Self::AddPrincipal {
                principal: req(wire.principal, "principal")?,
            }),
            2 => Ok(Self::CreateGroup {
                name: req(wire.name, "group name")?,
                members: req(wire.members, "group members")?,
            }),
            3 => Ok(Self::CreateScope {
                scope_id: req(wire.scope_id, "scope id")?,
                label: req(wire.label, "scope label")?,
                epoch_key: wire.epoch_key,
            }),
            4 => Ok(Self::RenameScope {
                scope_id: req(wire.scope_id, "scope id")?,
                label: req(wire.label, "scope label")?,
            }),
            5 => Ok(Self::Grant {
                scope_id: req(wire.scope_id, "scope id")?,
                epoch: req(wire.epoch, "epoch")?,
                recipient_kind: req(wire.recipient_kind, "recipient kind")?,
                recipient_id: req(wire.recipient_id, "recipient id")?,
                wrapped_key: req(wire.wrapped_key, "wrapped key")?,
            }),
            6 => Ok(Self::Revoke {
                scope_id: req(wire.scope_id, "scope id")?,
                recipient_kind: req(wire.recipient_kind, "recipient kind")?,
                recipient_id: req(wire.recipient_id, "recipient id")?,
            }),
            7 => Ok(Self::RotateEpoch {
                scope_id: req(wire.scope_id, "scope id")?,
                epoch: req(wire.epoch, "epoch")?,
            }),
            8 => Ok(Self::Publish {
                scope_id: req(wire.scope_id, "scope id")?,
                epoch: req(wire.epoch, "epoch")?,
                key: req(wire.key, "published key")?,
            }),
            9 => Ok(Self::SchedulePublish {
                scope_id: req(wire.scope_id, "scope id")?,
                time: req(wire.time, "publish time")?,
                publisher: req(wire.publisher, "publisher")?,
            }),
            10 => Ok(Self::DeleteScope {
                scope_id: req(wire.scope_id, "scope id")?,
            }),
            11 => Ok(Self::SetPolicyRef {
                policy_ref: req(wire.policy_ref, "policy ref")?,
            }),
            12 => Ok(Self::SetAdmins {
                admins: req(wire.admins, "admins")?,
                quorum: req(wire.quorum, "quorum")?,
            }),
            13 => Ok(Self::RescopeLayer {
                commitment: req(wire.commitment, "commitment")?,
                from_scope: req(wire.scope_id, "from scope")?,
                to_scope: req(wire.to_scope, "to scope")?,
                blobs: wire.blobs.unwrap_or_default(),
            }),
            14 => {
                let mode = req(wire.mode, "history cut mode")?;
                if mode > CUT_SQUASH {
                    return Err(Error::Invalid(format!("unknown history cut mode {mode}")));
                }
                Ok(Self::HistoryCut {
                    scope_id: req(wire.scope_id, "scope id")?,
                    commit_id: req(wire.commit_id, "commit id")?,
                    mode,
                })
            }
            15 => Ok(Self::AddGroupMember {
                name: req(wire.name, "group name")?,
                member: req(wire.member, "group member")?,
            }),
            16 => Ok(Self::RemoveGroupMember {
                name: req(wire.name, "group name")?,
                member: req(wire.member, "group member")?,
            }),
            other => Err(Error::Invalid(format!("unknown access log kind {other}"))),
        }
    }
}

fn req<T>(value: Option<T>, name: &str) -> Result<T, Error> {
    value.ok_or_else(|| Error::Invalid(format!("missing {name}")))
}

impl Serialize for EntryBody {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        BodyWire::from(self).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for EntryBody {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = BodyWire::deserialize(deserializer)?;
        EntryBody::try_from(wire).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct EntryBodyOnly {
    #[cbor(key = 0)]
    pub version: u16,
    #[cbor(key = 1)]
    pub seq: u64,
    #[cbor(key = 2)]
    #[serde(with = "serde_bytes")]
    pub prev: Vec<u8>,
    #[cbor(key = 3)]
    pub time: i64,
    #[cbor(key = 4)]
    pub author: PrincipalId,
    #[cbor(key = 5)]
    pub body: EntryBody,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct AccessEntry {
    #[cbor(key = 0)]
    pub version: u16,
    #[cbor(key = 1)]
    pub seq: u64,
    #[cbor(key = 2)]
    #[serde(with = "serde_bytes")]
    pub prev: Vec<u8>,
    #[cbor(key = 3)]
    pub time: i64,
    #[cbor(key = 4)]
    pub author: PrincipalId,
    #[cbor(key = 5)]
    pub body: EntryBody,
    #[cbor(key = 6)]
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl AccessEntry {
    pub fn unsigned(
        seq: u64,
        prev: [u8; 32],
        time: i64,
        author: PrincipalId,
        body: EntryBody,
    ) -> Self {
        Self {
            version: FORMAT_VERSION,
            seq,
            prev: prev.to_vec(),
            time,
            author,
            body,
            signature: Vec::new(),
        }
    }

    pub fn hash(&self) -> Result<[u8; 32], Error> {
        let body = EntryBodyOnly {
            version: self.version,
            seq: self.seq,
            prev: self.prev.clone(),
            time: self.time,
            author: self.author,
            body: self.body.clone(),
        };
        let bytes = encode(&body)?;
        Ok(atlas_core::hash(DOMAIN_ENTRY, &bytes).0)
    }

    pub fn sign(&mut self, secret: &SigningSecret) -> Result<[u8; 32], Error> {
        let hash = self.hash()?;
        self.signature = sign(secret, &hash).as_bytes().to_vec();
        Ok(hash)
    }

    pub fn verify_signature(&self, key: &VerifyingKey) -> Result<(), Error> {
        if self.signature.len() != 64 {
            return Err(Error::BadSignature(self.seq));
        }
        let hash = self.hash()?;
        let signature = Signature::try_from_slice(&self.signature)
            .map_err(|_| Error::BadSignature(self.seq))?;
        verify(key, &hash, &signature).map_err(|_| Error::BadSignature(self.seq))
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.version != FORMAT_VERSION {
            return Err(Error::Core(atlas_core::Error::UnsupportedVersion(
                self.version,
            )));
        }
        if self.prev.len() != 32 {
            return Err(Error::Invalid("prev hash must be 32 bytes".into()));
        }
        encode(self).map_err(Error::from)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let entry: Self = decode(bytes)?;
        if entry.version != FORMAT_VERSION {
            return Err(Error::Core(atlas_core::Error::UnsupportedVersion(
                entry.version,
            )));
        }
        if entry.prev.len() != 32 {
            return Err(Error::Invalid("prev hash must be 32 bytes".into()));
        }
        Ok(entry)
    }
}

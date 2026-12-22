use ed25519_dalek::{Signer, SigningKey, Verifier};

use crate::error::Error;
use crate::keys::SigningSecret;

pub const SIGNATURE_LEN: usize = 64;
pub const VERIFYING_KEY_LEN: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature(pub [u8; SIGNATURE_LEN]);

impl Signature {
    pub fn from_bytes(bytes: [u8; SIGNATURE_LEN]) -> Self {
        Self(bytes)
    }

    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, Error> {
        let array: [u8; SIGNATURE_LEN] = bytes.try_into().map_err(|_| Error::InvalidSignature)?;
        Ok(Self(array))
    }

    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyingKey(pub [u8; VERIFYING_KEY_LEN]);

impl VerifyingKey {
    pub fn from_bytes(bytes: [u8; VERIFYING_KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; VERIFYING_KEY_LEN] {
        &self.0
    }
}

pub fn verifying_key(secret: &SigningSecret) -> VerifyingKey {
    let signing = SigningKey::from_bytes(secret.as_bytes());
    VerifyingKey(signing.verifying_key().to_bytes())
}

pub fn sign(secret: &SigningSecret, message: &[u8]) -> Signature {
    let signing = SigningKey::from_bytes(secret.as_bytes());
    Signature(signing.sign(message).to_bytes())
}

pub fn verify(key: &VerifyingKey, message: &[u8], signature: &Signature) -> Result<(), Error> {
    let verifying =
        ed25519_dalek::VerifyingKey::from_bytes(key.as_bytes()).map_err(|_| Error::Verify)?;
    let dalek_sig = ed25519_dalek::Signature::from_bytes(signature.as_bytes());
    verifying
        .verify(message, &dalek_sig)
        .map_err(|_| Error::Verify)
}

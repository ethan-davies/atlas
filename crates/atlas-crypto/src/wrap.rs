use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::{Kem as KemTrait, X25519HkdfSha256};
use hpke::{Deserializable, OpModeR, OpModeS, Serializable, setup_receiver, setup_sender};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::Error;
use crate::keys::SigningSecret;

type Kem = X25519HkdfSha256;
type Aead = ChaCha20Poly1305;
type Kdf = HkdfSha256;

pub const WRAP_INFO: &[u8] = b"atlas/scope-key/v1";
pub const WRAPPING_PUBLIC_LEN: usize = 32;
const ENCAPPED_LEN: usize = 32;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct WrappingSecret([u8; 32]);

impl WrappingSecret {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WrappingPublic(pub [u8; WRAPPING_PUBLIC_LEN]);

impl WrappingPublic {
    pub fn from_bytes(bytes: [u8; WRAPPING_PUBLIC_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; WRAPPING_PUBLIC_LEN] {
        &self.0
    }
}

pub fn wrapping_keys(secret: &SigningSecret) -> Result<(WrappingSecret, WrappingPublic), Error> {
    let signing = ed25519_dalek::SigningKey::from_bytes(secret.as_bytes());
    let wrapping_secret = WrappingSecret::from_bytes(signing.to_scalar_bytes());
    let public = signing.verifying_key().to_montgomery().to_bytes();
    Ok((wrapping_secret, WrappingPublic::from_bytes(public)))
}

pub fn wrapping_public_from_verifying(
    verifying: &crate::sign::VerifyingKey,
) -> Result<WrappingPublic, Error> {
    let key = ed25519_dalek::VerifyingKey::from_bytes(verifying.as_bytes())
        .map_err(|_| Error::InvalidWrappingKey)?;
    if key.is_weak() {
        return Err(Error::InvalidWrappingKey);
    }
    Ok(WrappingPublic::from_bytes(key.to_montgomery().to_bytes()))
}

pub fn wrap_key(recipient: &WrappingPublic, key: &[u8; 32], aad: &[u8]) -> Result<Vec<u8>, Error> {
    let pk = <Kem as KemTrait>::PublicKey::from_bytes(recipient.as_bytes())
        .map_err(|_| Error::InvalidWrappingKey)?;
    let (enc, mut ctx) =
        setup_sender::<Aead, Kdf, Kem>(&OpModeS::Base, &pk, WRAP_INFO).map_err(|_| Error::Wrap)?;
    let ciphertext = ctx.seal(key, aad).map_err(|_| Error::Wrap)?;
    let mut wrapped = Vec::with_capacity(ENCAPPED_LEN + ciphertext.len());
    wrapped.extend_from_slice(enc.to_bytes().as_slice());
    wrapped.extend_from_slice(&ciphertext);
    Ok(wrapped)
}

pub fn unwrap_key(secret: &WrappingSecret, wrapped: &[u8], aad: &[u8]) -> Result<[u8; 32], Error> {
    if wrapped.len() <= ENCAPPED_LEN {
        return Err(Error::Unwrap);
    }
    let sk = <Kem as KemTrait>::PrivateKey::from_bytes(secret.as_bytes())
        .map_err(|_| Error::InvalidWrappingKey)?;
    let enc = <Kem as KemTrait>::EncappedKey::from_bytes(&wrapped[..ENCAPPED_LEN])
        .map_err(|_| Error::Unwrap)?;
    let mut ctx = setup_receiver::<Aead, Kdf, Kem>(&OpModeR::Base, &sk, &enc, WRAP_INFO)
        .map_err(|_| Error::Unwrap)?;
    let plaintext = ctx
        .open(&wrapped[ENCAPPED_LEN..], aad)
        .map_err(|_| Error::Unwrap)?;
    plaintext.try_into().map_err(|_| Error::Unwrap)
}

pub fn wrap_aad(scope_id: &[u8; 16], epoch: u32, recipient: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(16 + 4 + recipient.len());
    aad.extend_from_slice(scope_id);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(recipient);
    aad
}

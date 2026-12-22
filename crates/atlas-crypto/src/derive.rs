use crate::keys::AeadKey;

pub const CONTEXT_LAYER: &str = "atlas/layer-aead/v1";
pub const CONTEXT_BLOB: &str = "atlas/blob-aead/v1";
pub const CONTEXT_BLOB_ID: &str = "atlas/blob-id/v1";
pub const CONTEXT_KEYRING: &str = "atlas/keyring/v1";

pub fn derive_aead(context: &str, material: &[u8]) -> AeadKey {
    AeadKey::from_bytes(blake3::derive_key(context, material))
}

pub fn derive_blob_id_key(epoch_key: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key(CONTEXT_BLOB_ID, epoch_key)
}

pub fn layer_aead(epoch_key: &[u8; 32]) -> AeadKey {
    derive_aead(CONTEXT_LAYER, epoch_key)
}

pub fn blob_aead(epoch_key: &[u8; 32]) -> AeadKey {
    derive_aead(CONTEXT_BLOB, epoch_key)
}

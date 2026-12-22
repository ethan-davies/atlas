use atlas_core::{
    BlobId, FORMAT_VERSION, LayerPlain, LayerSealed, ScopeId, blob_id, layer_commitment,
};
use atlas_crypto::{
    AeadKey, blob_aead, derive_blob_id_key, generate_nonce, layer_aead, open_aad, seal_aad,
};
use atlas_store::ObjectStore;

use crate::error::Error;

pub struct ScopeKeys {
    pub epoch: u32,
    pub epoch_key: [u8; 32],
    pub layer_key: AeadKey,
    pub blob_key: AeadKey,
    pub blob_id_key: [u8; 32],
}

impl ScopeKeys {
    pub fn from_epoch_key(epoch: u32, epoch_key: [u8; 32]) -> Self {
        Self {
            epoch,
            epoch_key,
            layer_key: layer_aead(&epoch_key),
            blob_key: blob_aead(&epoch_key),
            blob_id_key: derive_blob_id_key(&epoch_key),
        }
    }
}

pub fn layer_aad(scope_id: ScopeId, epoch: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(20);
    aad.extend_from_slice(scope_id.as_bytes());
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad
}

pub fn blob_aad(scope_id: ScopeId, blob: BlobId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48);
    aad.extend_from_slice(scope_id.as_bytes());
    aad.extend_from_slice(blob.as_bytes());
    aad
}

pub fn put_blob(
    store: &ObjectStore,
    scope_id: ScopeId,
    keys: &ScopeKeys,
    plaintext: &[u8],
) -> Result<BlobId, Error> {
    let id = blob_id(&keys.blob_id_key, plaintext);
    let nonce = generate_nonce()?;
    let ciphertext = seal_aad(&keys.blob_key, &nonce, &blob_aad(scope_id, id), plaintext)?;
    let mut stored = Vec::with_capacity(nonce.len() + ciphertext.len());
    stored.extend_from_slice(&nonce);
    stored.extend_from_slice(&ciphertext);
    store.put_blob(id, &stored)?;
    Ok(id)
}

pub fn get_blob(
    store: &ObjectStore,
    scope_id: ScopeId,
    keys: &ScopeKeys,
    id: BlobId,
) -> Result<Vec<u8>, Error> {
    let stored = store.get_blob(id)?;
    if stored.len() < 24 {
        return Err(Error::Verify(format!("blob {id} is truncated")));
    }
    let plaintext = open_aad(
        &keys.blob_key,
        &stored[..24],
        &blob_aad(scope_id, id),
        &stored[24..],
    )?;
    if blob_id(&keys.blob_id_key, &plaintext) != id {
        return Err(Error::Verify(format!("blob {id} failed integrity check")));
    }
    Ok(plaintext)
}

pub fn put_layer(
    store: &ObjectStore,
    scope_id: ScopeId,
    keys: &ScopeKeys,
    layer: &LayerPlain,
) -> Result<atlas_core::Commitment, Error> {
    let commitment = layer_commitment(layer)?;
    let nonce = generate_nonce()?;
    let plaintext = layer.encode()?;
    let ciphertext = seal_aad(
        &keys.layer_key,
        &nonce,
        &layer_aad(scope_id, keys.epoch),
        &plaintext,
    )?;
    let sealed = LayerSealed {
        version: FORMAT_VERSION,
        scope_id,
        epoch: keys.epoch,
        nonce: nonce.to_vec(),
        ciphertext,
    };
    store.put_layer(commitment, &sealed)?;
    Ok(commitment)
}

pub fn open_layer(
    store: &ObjectStore,
    keys: &ScopeKeys,
    commitment: atlas_core::Commitment,
) -> Result<LayerPlain, Error> {
    let sealed = store.get_layer(commitment)?;
    if sealed.epoch != keys.epoch {
        return Err(Error::BadCommitment);
    }
    let plaintext = open_aad(
        &keys.layer_key,
        &sealed.nonce,
        &layer_aad(sealed.scope_id, sealed.epoch),
        &sealed.ciphertext,
    )
    .map_err(|_| Error::BadCommitment)?;
    let layer = LayerPlain::decode(&plaintext)?;
    if layer_commitment(&layer)? != commitment {
        return Err(Error::BadCommitment);
    }
    Ok(layer)
}

use std::collections::BTreeMap;

use atlas_core::{
    BlobId, FORMAT_VERSION, LayerPlain, LayerSealed, ScopeId, blob_id, layer_commitment,
};
use atlas_crypto::{
    AeadKey, blob_aead, derive_blob_id_key, generate_nonce, layer_aead, open_aad, seal_aad,
};
use atlas_store::ObjectStore;
use zeroize::Zeroize;

use crate::error::Error;

#[derive(Clone)]
struct EpochMaterial {
    epoch_key: [u8; 32],
    layer_key: AeadKey,
    blob_key: AeadKey,
    blob_id_key: [u8; 32],
}

impl EpochMaterial {
    fn from_epoch_key(epoch_key: [u8; 32]) -> Self {
        Self {
            layer_key: layer_aead(&epoch_key),
            blob_key: blob_aead(&epoch_key),
            blob_id_key: derive_blob_id_key(&epoch_key),
            epoch_key,
        }
    }
}

impl Drop for EpochMaterial {
    fn drop(&mut self) {
        self.epoch_key.zeroize();
        self.blob_id_key.zeroize();
    }
}

#[derive(Clone)]
pub struct ScopeKeys {
    pub epoch: u32,
    pub epoch_key: [u8; 32],
    pub layer_key: AeadKey,
    pub blob_key: AeadKey,
    pub blob_id_key: [u8; 32],
    prior: BTreeMap<u32, EpochMaterial>,
}

impl ScopeKeys {
    pub fn from_epoch_key(epoch: u32, epoch_key: [u8; 32]) -> Self {
        let material = EpochMaterial::from_epoch_key(epoch_key);
        Self {
            epoch,
            epoch_key,
            layer_key: material.layer_key.clone(),
            blob_key: material.blob_key.clone(),
            blob_id_key: material.blob_id_key,
            prior: BTreeMap::new(),
        }
    }

    pub fn insert_epoch(&mut self, epoch: u32, epoch_key: [u8; 32]) {
        if epoch == self.epoch {
            let material = EpochMaterial::from_epoch_key(epoch_key);
            self.epoch_key = epoch_key;
            self.layer_key = material.layer_key.clone();
            self.blob_key = material.blob_key.clone();
            self.blob_id_key = material.blob_id_key;
            return;
        }
        if epoch > self.epoch {
            self.prior.insert(
                self.epoch,
                EpochMaterial {
                    epoch_key: self.epoch_key,
                    layer_key: self.layer_key.clone(),
                    blob_key: self.blob_key.clone(),
                    blob_id_key: self.blob_id_key,
                },
            );
            let material = EpochMaterial::from_epoch_key(epoch_key);
            self.epoch = epoch;
            self.epoch_key = epoch_key;
            self.layer_key = material.layer_key.clone();
            self.blob_key = material.blob_key.clone();
            self.blob_id_key = material.blob_id_key;
            return;
        }
        self.prior
            .insert(epoch, EpochMaterial::from_epoch_key(epoch_key));
    }

    pub fn epochs(&self) -> impl Iterator<Item = u32> + '_ {
        self.prior
            .keys()
            .copied()
            .chain(std::iter::once(self.epoch))
    }

    pub fn epoch_key_for(&self, epoch: u32) -> Option<[u8; 32]> {
        self.material(epoch).map(|material| material.epoch_key)
    }

    fn material(&self, epoch: u32) -> Option<EpochMaterial> {
        if epoch == self.epoch {
            return Some(EpochMaterial {
                epoch_key: self.epoch_key,
                layer_key: self.layer_key.clone(),
                blob_key: self.blob_key.clone(),
                blob_id_key: self.blob_id_key,
            });
        }
        self.prior.get(&epoch).cloned()
    }
}

impl Drop for ScopeKeys {
    fn drop(&mut self) {
        self.epoch_key.zeroize();
        self.blob_id_key.zeroize();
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
    put_blob_as(store, scope_id, keys, id, plaintext)?;
    Ok(id)
}

pub fn put_blob_as(
    store: &ObjectStore,
    scope_id: ScopeId,
    keys: &ScopeKeys,
    id: BlobId,
    plaintext: &[u8],
) -> Result<(), Error> {
    let nonce = generate_nonce()?;
    let ciphertext = seal_aad(&keys.blob_key, &nonce, &blob_aad(scope_id, id), plaintext)?;
    let mut stored = Vec::with_capacity(nonce.len() + ciphertext.len());
    stored.extend_from_slice(&nonce);
    stored.extend_from_slice(&ciphertext);
    store.replace_blob(id, &stored)?;
    Ok(())
}

pub fn read_blob(
    store: &ObjectStore,
    access: &atlas_accesslog::AccessState,
    keys: &BTreeMap<ScopeId, ScopeKeys>,
    scope_id: ScopeId,
    id: BlobId,
) -> Result<Vec<u8>, Error> {
    let owner = access.blob_scope(id, scope_id);
    let scope_keys = keys
        .get(&owner)
        .ok_or_else(|| Error::ScopeUnreadable(owner.to_string()))?;
    if access.rekeyed_blobs.contains_key(&id) {
        get_blob_rekeyed(store, owner, scope_keys, id)
    } else {
        get_blob(store, owner, scope_keys, id)
    }
}

pub fn get_blob(
    store: &ObjectStore,
    scope_id: ScopeId,
    keys: &ScopeKeys,
    id: BlobId,
) -> Result<Vec<u8>, Error> {
    get_blob_checked(store, scope_id, keys, id, true)
}

pub fn get_blob_rekeyed(
    store: &ObjectStore,
    scope_id: ScopeId,
    keys: &ScopeKeys,
    id: BlobId,
) -> Result<Vec<u8>, Error> {
    get_blob_checked(store, scope_id, keys, id, false)
}

fn get_blob_checked(
    store: &ObjectStore,
    scope_id: ScopeId,
    keys: &ScopeKeys,
    id: BlobId,
    check_id: bool,
) -> Result<Vec<u8>, Error> {
    let stored = store.get_blob(id)?;
    if stored.len() < 24 {
        return Err(Error::Verify(format!("blob {id} is truncated")));
    }
    for epoch in keys.epochs() {
        let Some(material) = keys.material(epoch) else {
            continue;
        };
        let Ok(plaintext) = open_aad(
            &material.blob_key,
            &stored[..24],
            &blob_aad(scope_id, id),
            &stored[24..],
        ) else {
            continue;
        };
        if !check_id || blob_id(&material.blob_id_key, &plaintext) == id {
            return Ok(plaintext);
        }
    }
    Err(Error::Verify(format!("blob {id} failed integrity check")))
}

pub fn put_layer(
    store: &ObjectStore,
    scope_id: ScopeId,
    keys: &ScopeKeys,
    layer: &LayerPlain,
) -> Result<atlas_core::Commitment, Error> {
    let commitment = layer_commitment(layer)?;
    seal_layer(store, scope_id, keys, commitment, layer, false)?;
    Ok(commitment)
}

pub fn reseal_layer(
    store: &ObjectStore,
    scope_id: ScopeId,
    keys: &ScopeKeys,
    commitment: atlas_core::Commitment,
    layer: &LayerPlain,
) -> Result<(), Error> {
    if layer_commitment(layer)? != commitment {
        return Err(Error::BadCommitment);
    }
    seal_layer(store, scope_id, keys, commitment, layer, true)
}

fn seal_layer(
    store: &ObjectStore,
    scope_id: ScopeId,
    keys: &ScopeKeys,
    commitment: atlas_core::Commitment,
    layer: &LayerPlain,
    replace: bool,
) -> Result<(), Error> {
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
    if replace {
        store.replace_layer(commitment, &sealed)?;
    } else {
        store.put_layer(commitment, &sealed)?;
    }
    Ok(())
}

pub fn open_layer(
    store: &ObjectStore,
    keys: &ScopeKeys,
    commitment: atlas_core::Commitment,
) -> Result<LayerPlain, Error> {
    let sealed = store.get_layer(commitment)?;
    open_sealed(keys, &sealed, commitment)
}

pub fn open_sealed(
    keys: &ScopeKeys,
    sealed: &LayerSealed,
    commitment: atlas_core::Commitment,
) -> Result<LayerPlain, Error> {
    let material = keys.material(sealed.epoch).ok_or(Error::BadCommitment)?;
    let plaintext = open_aad(
        &material.layer_key,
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

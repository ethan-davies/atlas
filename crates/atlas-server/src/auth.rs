use atlas_core::PrincipalId;
use atlas_crypto::{Signature, VerifyingKey, verify};

use crate::error::Error;
use crate::repo::HostedRepo;

pub fn verifying_key_for(
    repo: &HostedRepo,
    principal: PrincipalId,
    request_key: &[u8],
) -> Result<VerifyingKey, Error> {
    if HostedRepo::exists(&repo.root) {
        let state = repo.access_state()?;
        if let Ok(key) = state.verifying_key(principal) {
            return Ok(key);
        }
    }
    verifying_key_from_request(request_key, principal)
}

pub fn verifying_key_from_request(
    bytes: &[u8],
    principal: PrincipalId,
) -> Result<VerifyingKey, Error> {
    let array: [u8; 32] = bytes.try_into().map_err(|_| Error::Unauthorized)?;
    if atlas_core::principal_id(&array) != principal {
        return Err(Error::Unauthorized);
    }
    Ok(VerifyingKey::from_bytes(array))
}

pub fn verify_challenge(key: &VerifyingKey, nonce: &[u8], signature: &[u8]) -> Result<(), Error> {
    let signature = Signature::try_from_slice(signature).map_err(|_| Error::Unauthorized)?;
    verify(key, nonce, &signature).map_err(|_| Error::Unauthorized)
}

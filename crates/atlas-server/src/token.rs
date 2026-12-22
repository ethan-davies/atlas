use atlas_accesslog::AccessState;
use atlas_crypto::VerifyingKey;
use atlas_proto::CapabilityToken;

use crate::config::unix_time;
use crate::error::Error;

pub fn verify_token(
    token: &CapabilityToken,
    state: &AccessState,
    revoked: bool,
) -> Result<VerifyingKey, Error> {
    if revoked {
        return Err(Error::Unauthorized);
    }
    let key = state
        .verifying_key(token.delegator)
        .map_err(|_| Error::Unauthorized)?;
    token
        .verify(&key, unix_time())
        .map_err(|_| Error::Unauthorized)?;
    Ok(key)
}

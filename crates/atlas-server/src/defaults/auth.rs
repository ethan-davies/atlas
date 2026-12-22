use atlas_core::PrincipalId;

use crate::error::Error;
use crate::ext::AuthProvider;

pub struct ChallengeAuth;

impl AuthProvider for ChallengeAuth {
    fn map_identity(&self, external: &str) -> Result<PrincipalId, Error> {
        let bytes = hex::decode(external).map_err(|_| Error::Unauthorized)?;
        PrincipalId::try_from_slice(&bytes).map_err(|_| Error::Unauthorized)
    }
}

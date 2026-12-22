use atlas_core::PrincipalId;

use crate::error::Error;

pub trait AuthProvider: Send + Sync {
    fn map_identity(&self, external: &str) -> Result<PrincipalId, Error>;
}

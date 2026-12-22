use atlas_core::PrincipalId;

use crate::error::Error;

pub trait QuotaProvider: Send + Sync {
    fn check(&self, principal: PrincipalId) -> Result<(), Error>;
}

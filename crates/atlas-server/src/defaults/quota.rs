use atlas_core::PrincipalId;

use crate::error::Error;
use crate::ext::QuotaProvider;
use crate::ratelimit::RateLimiter;

pub struct RateQuota {
    limiter: RateLimiter,
}

impl RateQuota {
    pub fn new(limiter: RateLimiter) -> Self {
        Self { limiter }
    }
}

impl QuotaProvider for RateQuota {
    fn check(&self, principal: PrincipalId) -> Result<(), Error> {
        self.limiter.check(principal)
    }
}

use atlas_core::PrincipalId;

use crate::ext::{HookDecision, PolicyHook};

pub struct AllowAll;

impl PolicyHook for AllowAll {
    fn pre_receive(&self, _repo: &str, _principal: PrincipalId) -> HookDecision {
        HookDecision::Allow
    }

    fn post_receive(&self, _repo: &str, _principal: PrincipalId) {}

    fn pre_publish(&self, _repo: &str, _principal: PrincipalId) -> HookDecision {
        HookDecision::Allow
    }
}

use atlas_core::PrincipalId;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HookDecision {
    Allow,
    Deny(String),
}

pub trait PolicyHook: Send + Sync {
    fn pre_receive(&self, repo: &str, principal: PrincipalId) -> HookDecision;
    fn post_receive(&self, repo: &str, principal: PrincipalId);
    fn pre_publish(&self, repo: &str, principal: PrincipalId) -> HookDecision;
}

use serde::Serialize;

#[derive(Serialize)]
pub struct Report {
    pub seed: u64,
    pub files: usize,
    pub commits: usize,
    pub scopes: usize,
    pub generate_ms: u128,
    pub commit_ms: u128,
    pub status_ms: u128,
    pub log_ms: u128,
    pub verify_ms: u128,
    pub checkout_ms: u128,
}

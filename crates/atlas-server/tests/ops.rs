use atlas_server::ratelimit::RateLimiter;
use atlas_server::webhook::sign_payload;

#[test]
fn rate_limit_trips_after_budget() {
    let limiter = RateLimiter::new(2, 60);
    let principal = atlas_core::PrincipalId::from_bytes([1u8; 32]);
    assert!(limiter.check(principal).is_ok());
    assert!(limiter.check(principal).is_ok());
    assert!(limiter.check(principal).is_err());
}

#[test]
fn webhook_signatures_are_stable() {
    let signature = sign_payload(&hex::encode([7u8; 16]), b"{\"kind\":\"ref.updated\"}").unwrap();
    assert_eq!(signature.len(), 64);
}

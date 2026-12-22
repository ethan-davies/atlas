use atlas_policy::Policy;

#[test]
fn default_policy_classifies_unmatched_as_restricted() {
    let policy = Policy::builtin().unwrap();
    let classified = policy.classify("README.md").unwrap();
    assert_eq!(classified.scope, "restricted");
}

#[test]
fn guard_rules_catch_env_and_keys() {
    let policy = Policy::builtin().unwrap();
    assert_eq!(policy.classify(".env").unwrap().scope, "restricted");
    assert_eq!(
        policy.classify("config/.env.prod").unwrap().scope,
        "restricted"
    );
    assert_eq!(
        policy.classify("certs/server.pem").unwrap().scope,
        "restricted"
    );
    assert!(policy.classify(".env").unwrap().guard);
}

#[test]
fn most_specific_rule_wins() {
    let policy = Policy::parse(
        br#"
[[rule]]
match = "src/**"
scope = "public"

[[rule]]
match = "src/secret.rs"
scope = "team"

[defaults]
unmatched = "restricted"
"#,
    )
    .unwrap();
    assert_eq!(policy.classify("src/lib.rs").unwrap().scope, "public");
    assert_eq!(policy.classify("src/secret.rs").unwrap().scope, "team");
}

#[test]
fn user_rule_can_override_guard() {
    let policy = Policy::parse(
        br#"
[[rule]]
match = ".env.example"
scope = "public"
"#,
    )
    .unwrap();
    assert_eq!(policy.classify(".env.example").unwrap().scope, "public");
    assert_eq!(policy.classify(".env").unwrap().scope, "restricted");
}

#[test]
fn refuse_unmatched_fails_closed() {
    let policy = Policy::parse(
        br#"
[defaults]
unmatched = "refuse"
"#,
    )
    .unwrap();
    assert!(policy.classify("README.md").is_err());
}

#[test]
fn identical_match_different_scopes_is_rejected() {
    let err = Policy::parse(
        br#"
[[rule]]
match = "src/**"
scope = "public"

[[rule]]
match = "src/**"
scope = "team"
"#,
    )
    .unwrap_err();
    assert!(err.to_string().contains("src/**") || err.to_string().contains("duplicate"));
}

#[test]
fn explain_reports_guard() {
    let policy = Policy::builtin().unwrap();
    let text = policy.explain(".env").unwrap();
    assert!(text.contains("restricted"));
    assert!(text.contains("guard"));
}

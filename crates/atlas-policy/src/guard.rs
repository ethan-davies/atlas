use crate::parse::Rule;

pub fn guard_rules() -> Vec<Rule> {
    [
        (".env*", "restricted"),
        ("*.pem", "restricted"),
        ("*.key", "restricted"),
        ("id_rsa", "restricted"),
        ("id_rsa.*", "restricted"),
        ("id_ed25519", "restricted"),
        ("id_ed25519.*", "restricted"),
        ("*.p12", "restricted"),
        ("*.pfx", "restricted"),
        ("credentials", "restricted"),
        ("credentials.*", "restricted"),
        (".npmrc", "restricted"),
        (".pypirc", "restricted"),
        ("*.secret", "restricted"),
        ("atlas.policy.toml", "meta"),
    ]
    .into_iter()
    .map(|(pattern, scope)| Rule {
        pattern: pattern.into(),
        scope: scope.into(),
        guard: true,
    })
    .collect()
}

use serde::Deserialize;

use crate::error::Error;
use crate::glob::Pattern;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub pattern: String,
    pub scope: String,
    pub guard: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unmatched {
    Restricted,
    Refuse,
}

#[derive(Clone, Debug)]
pub struct Policy {
    pub rules: Vec<CompiledRule>,
    pub unmatched: Unmatched,
    pub source: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct CompiledRule {
    pub rule: Rule,
    pub pattern: Pattern,
}

#[derive(Deserialize)]
struct PolicyFile {
    #[serde(default)]
    rule: Vec<RuleFile>,
    #[serde(default)]
    defaults: DefaultsFile,
}

#[derive(Deserialize)]
struct RuleFile {
    #[serde(rename = "match")]
    pattern: String,
    scope: String,
}

#[derive(Default, Deserialize)]
struct DefaultsFile {
    unmatched: Option<String>,
}

impl Policy {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let text = std::str::from_utf8(bytes).map_err(|err| Error::Parse(err.to_string()))?;
        let file: PolicyFile = toml::from_str(text).map_err(|err| Error::Parse(err.to_string()))?;
        let unmatched = match file.defaults.unmatched.as_deref().unwrap_or("restricted") {
            "restricted" => Unmatched::Restricted,
            "refuse" => Unmatched::Refuse,
            other => {
                return Err(Error::Parse(format!("unknown unmatched policy {other}")));
            }
        };

        let mut rules = Vec::new();
        let mut seen = Vec::new();
        for rule in file.rule {
            if rule.pattern.is_empty() || rule.scope.is_empty() {
                return Err(Error::Parse(
                    "rule match and scope must be non-empty".into(),
                ));
            }
            if seen.iter().any(|pattern| pattern == &rule.pattern) {
                return Err(Error::DuplicateMatch(rule.pattern));
            }
            seen.push(rule.pattern.clone());
            rules.push(Rule {
                pattern: rule.pattern,
                scope: rule.scope,
                guard: false,
            });
        }
        for guard in crate::guard::guard_rules() {
            if !rules.iter().any(|rule| rule.pattern == guard.pattern) {
                rules.push(guard);
            }
        }

        let mut compiled = Vec::new();
        for rule in rules {
            compiled.push(CompiledRule {
                pattern: Pattern::parse(&rule.pattern)?,
                rule,
            });
        }
        detect_parse_ties(&compiled)?;
        Ok(Self {
            rules: compiled,
            unmatched,
            source: bytes.to_vec(),
        })
    }

    pub fn default_source() -> &'static [u8] {
        br#"# Atlas path classification. Most specific match wins.

[[rule]]
match = "atlas.policy.toml"
scope = "meta"

[defaults]
unmatched = "restricted"
"#
    }

    pub fn builtin() -> Result<Self, Error> {
        Self::parse(Self::default_source())
    }
}

fn detect_parse_ties(rules: &[CompiledRule]) -> Result<(), Error> {
    for (i, left) in rules.iter().enumerate() {
        for right in rules.iter().skip(i + 1) {
            if left.rule.scope == right.rule.scope {
                continue;
            }
            if left.pattern.specificity() == right.pattern.specificity()
                && patterns_overlap(&left.rule.pattern, &right.rule.pattern)
            {
                return Err(Error::Tie {
                    first: left.rule.pattern.clone(),
                    second: right.rule.pattern.clone(),
                    path: left.rule.pattern.clone(),
                });
            }
        }
    }
    Ok(())
}

fn patterns_overlap(left: &str, right: &str) -> bool {
    left == right
        || (!left.contains('*')
            && !left.contains('?')
            && Pattern::parse(right).is_ok_and(|p| p.matches(left)))
        || (!right.contains('*')
            && !right.contains('?')
            && Pattern::parse(left).is_ok_and(|p| p.matches(right)))
}

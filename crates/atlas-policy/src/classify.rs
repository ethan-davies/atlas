use crate::error::Error;
use crate::glob::more_specific;
use crate::parse::{CompiledRule, Policy, Unmatched};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Classification {
    pub path: String,
    pub scope: String,
    pub rule: Option<String>,
    pub guard: bool,
}

impl Policy {
    pub fn classify(&self, path: &str) -> Result<Classification, Error> {
        let mut matched: Vec<&CompiledRule> = self
            .rules
            .iter()
            .filter(|rule| rule.pattern.matches(path))
            .collect();
        if matched.is_empty() {
            return match self.unmatched {
                Unmatched::Restricted => Ok(Classification {
                    path: path.into(),
                    scope: "restricted".into(),
                    rule: None,
                    guard: false,
                }),
                Unmatched::Refuse => Err(Error::Unclassified(path.into())),
            };
        }
        matched.sort_by(|a, b| more_specific(b.pattern.specificity(), a.pattern.specificity()));
        let best = matched[0];
        if let Some(tie) = matched.iter().skip(1).find(|rule| {
            rule.pattern.specificity() == best.pattern.specificity()
                && rule.rule.scope != best.rule.scope
        }) {
            return Err(Error::Tie {
                first: best.rule.pattern.clone(),
                second: tie.rule.pattern.clone(),
                path: path.into(),
            });
        }
        Ok(Classification {
            path: path.into(),
            scope: best.rule.scope.clone(),
            rule: Some(best.rule.pattern.clone()),
            guard: best.rule.guard,
        })
    }

    pub fn explain(&self, path: &str) -> Result<String, Error> {
        let classified = self.classify(path)?;
        Ok(match classified.rule {
            Some(rule) if classified.guard => {
                format!("{path} -> {} (guard {rule})", classified.scope)
            }
            Some(rule) => format!("{path} -> {} (rule {rule})", classified.scope),
            None => format!("{path} -> {} (default)", classified.scope),
        })
    }
}

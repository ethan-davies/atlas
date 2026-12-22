use globset::{GlobBuilder, GlobMatcher};

use crate::error::Error;

#[derive(Clone, Debug)]
pub struct Pattern {
    pub source: String,
    matcher: GlobMatcher,
    basename_matcher: Option<GlobMatcher>,
    specificity: Specificity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Specificity {
    pub literals: u32,
    pub segments: u32,
    pub wildcards: u32,
}

impl Pattern {
    pub fn parse(source: &str) -> Result<Self, Error> {
        if source.is_empty() {
            return Err(Error::InvalidGlob {
                pattern: source.into(),
                reason: "pattern is empty".into(),
            });
        }
        let matcher = compile(source)?;
        let basename_matcher = if source.contains('/') {
            None
        } else {
            Some(compile(source)?)
        };
        Ok(Self {
            source: source.to_string(),
            matcher,
            basename_matcher,
            specificity: specificity(source),
        })
    }

    pub fn matches(&self, path: &str) -> bool {
        if self.matcher.is_match(path) {
            return true;
        }
        if let Some(basename) = path.rsplit('/').next()
            && let Some(matcher) = &self.basename_matcher
        {
            return matcher.is_match(basename);
        }
        false
    }

    pub fn specificity(&self) -> Specificity {
        self.specificity
    }
}

fn compile(source: &str) -> Result<GlobMatcher, Error> {
    GlobBuilder::new(source)
        .literal_separator(true)
        .backslash_escape(false)
        .build()
        .map(|glob| glob.compile_matcher())
        .map_err(|err| Error::InvalidGlob {
            pattern: source.into(),
            reason: err.to_string(),
        })
}

fn specificity(pattern: &str) -> Specificity {
    let mut literals = 0u32;
    let mut wildcards = 0u32;
    let mut chars = pattern.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '*' => {
                wildcards += 1;
                if chars.peek() == Some(&'*') {
                    chars.next();
                }
            }
            '?' => wildcards += 1,
            _ => literals += 1,
        }
    }
    Specificity {
        literals,
        segments: pattern.split('/').filter(|part| !part.is_empty()).count() as u32,
        wildcards,
    }
}

pub fn more_specific(left: Specificity, right: Specificity) -> std::cmp::Ordering {
    left.literals
        .cmp(&right.literals)
        .then(left.segments.cmp(&right.segments))
        .then(right.wildcards.cmp(&left.wildcards))
}

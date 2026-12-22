use std::env;

use atlas_core::Provenance;
use atlas_repo::{OpenOptions, Repository};

pub struct SessionOpts {
    pub json: bool,
    pub capability: Option<String>,
    pub agent: Option<String>,
    pub model: Option<String>,
    pub session: Option<String>,
    pub tool_calls_digest: Option<String>,
}

pub fn open_repo(opts: &SessionOpts) -> Result<Repository, String> {
    let cwd = env::current_dir().map_err(|err| err.to_string())?;
    let root = Repository::discover(&cwd).map_err(|err| err.to_string())?;
    open_at(opts, &root)
}

pub fn open_at(opts: &SessionOpts, root: &std::path::Path) -> Result<Repository, String> {
    let token = match opts
        .capability
        .clone()
        .or_else(|| env::var("ATLAS_TOKEN").ok())
    {
        Some(spec) => Some(crate::token::load_token(&spec)?),
        None => None,
    };
    Repository::open_with(
        root,
        OpenOptions {
            token,
            provenance: provenance_from(opts),
        },
    )
    .map_err(|err| err.to_string())
}

fn provenance_from(opts: &SessionOpts) -> Option<Provenance> {
    let agent = opts
        .agent
        .clone()
        .or_else(|| env::var("ATLAS_AGENT").ok())
        .unwrap_or_default();
    let model = opts
        .model
        .clone()
        .or_else(|| env::var("ATLAS_MODEL").ok())
        .unwrap_or_default();
    let session = opts
        .session
        .clone()
        .or_else(|| env::var("ATLAS_SESSION").ok())
        .unwrap_or_default();
    let digest = opts
        .tool_calls_digest
        .clone()
        .or_else(|| env::var("ATLAS_TOOL_CALLS_DIGEST").ok());
    let tool_calls_digest = digest.and_then(|hex| hex::decode(hex).ok());
    if agent.is_empty() && model.is_empty() && session.is_empty() && tool_calls_digest.is_none() {
        None
    } else {
        Some(Provenance {
            agent,
            model,
            session,
            tool_calls_digest,
        })
    }
}

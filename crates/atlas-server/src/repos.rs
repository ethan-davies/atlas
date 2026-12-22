use atlas_api::*;

use crate::error::Error;
use crate::etag::etag;
use crate::ext::ObjectStore;
use crate::repo::HostedRepo;
use crate::session::Session;

pub fn create(
    objects: &dyn ObjectStore,
    session: &Session,
    request: &CreateRepositoryRequest,
) -> Result<CreateRepositoryResponse, Error> {
    if !session.can_write() {
        return Err(Error::NotFound);
    }
    let repo = objects.create_repo(&request.name)?;
    let state = repo.write_access(&request.access_log)?;
    if !state.is_admin(session.principal) && !state.principals.contains_key(&session.principal) {
        return Err(Error::NotFound);
    }
    if !request.policy.is_empty() {
        repo.write_policy(&request.policy)?;
    }
    Ok(CreateRepositoryResponse {
        name: request.name.clone(),
    })
}

pub fn list(
    objects: &dyn ObjectStore,
    session: &Session,
    etag_key: &[u8; 32],
    request: &ListRepositoriesRequest,
) -> Result<ListRepositoriesResponse, Error> {
    let mut records = Vec::new();
    for name in objects.list_repos()? {
        let repo = objects.open_repo(&name)?;
        if !HostedRepo::exists(&repo.root) {
            continue;
        }
        let Ok(state) = repo.access_state() else {
            continue;
        };
        if !state.principals.contains_key(&session.principal)
            && !state
                .scope_by_label("public")
                .ok()
                .is_some_and(|scope| scope.is_published())
        {
            continue;
        }
        records.push(RepositoryRecord {
            etag: etag(etag_key, session.principal, &name, name.as_bytes()),
            name,
        });
    }
    let cursor = request.cursor.parse().unwrap_or(0usize);
    let limit = if request.limit == 0 {
        50
    } else {
        request.limit as usize
    };
    let end = (cursor + limit).min(records.len());
    let page = records[cursor.min(records.len())..end].to_vec();
    let next = if end < records.len() {
        end.to_string()
    } else {
        String::new()
    };
    Ok(ListRepositoriesResponse {
        repositories: page,
        next_cursor: next,
    })
}

pub fn get(
    repo: &HostedRepo,
    session: &Session,
    etag_key: &[u8; 32],
) -> Result<GetRepositoryResponse, Error> {
    if !HostedRepo::exists(&repo.root) {
        return Err(Error::NotFound);
    }
    let state = repo.access_state()?;
    Ok(GetRepositoryResponse {
        name: repo.name.clone(),
        etag: etag(
            etag_key,
            session.principal,
            &repo.name,
            repo.name.as_bytes(),
        ),
        policy_ref: state
            .policy_ref
            .map(|bytes| bytes.to_vec())
            .unwrap_or_default(),
    })
}

use atlas_accesslog::AccessState;
use atlas_api::{
    CommentPullRequestRequest, CreatePullRequestRequest, GetPullRequestResponse,
    ListPullRequestsResponse, MergePullRequestRequest, MergePullRequestResponse, PullRecord,
    ReviewPullRequestRequest,
};
use atlas_core::{CommentKind, PullRequest, PullRequestComment, PullRequestId, PullRequestStatus};
use atlas_repo::pr::{approved, comments_for, verify_comment, verify_pull};

use crate::access::can_read_scope;
use crate::error::Error;
use crate::identity::ServerIdentity;
use crate::publish::publish_scope;
use crate::repo::HostedRepo;
use crate::session::Session;

pub fn list_response(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
) -> Result<ListPullRequestsResponse, Error> {
    Ok(ListPullRequestsResponse {
        pulls: visible_pulls(repo, state, session)?,
    })
}

pub fn visible_pulls(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
) -> Result<Vec<PullRecord>, Error> {
    if !session.can_read() {
        return Err(Error::Unauthorized);
    }
    let mut records = Vec::new();
    for pull in repo.list_pulls()? {
        if !can_read_scope(state, session, pull.scope_id) {
            continue;
        }
        records.push(record_for(repo, state, session, &pull)?);
    }
    Ok(records)
}

pub fn get_pull(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    id: &[u8],
) -> Result<GetPullRequestResponse, Error> {
    if !session.can_read() {
        return Err(Error::NotFound);
    }
    let id = PullRequestId::try_from_slice(id).map_err(|_| Error::NotFound)?;
    let pull = repo.get_pull(id).map_err(|_| Error::NotFound)?;
    if !can_read_scope(state, session, pull.scope_id) {
        return Err(Error::NotFound);
    }
    let record = record_for(repo, state, session, &pull)?;
    Ok(GetPullRequestResponse {
        pull: record.pull,
        comments: record.comments,
    })
}

pub fn create_pull(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    request: &CreatePullRequestRequest,
) -> Result<PullRequestId, Error> {
    if !session.can_write() {
        return Err(Error::Unauthorized);
    }
    let pull = PullRequest::decode(&request.pull)?;
    verify_pull(state, &pull).map_err(|_| Error::Unauthorized)?;
    if pull.signer != session.principal || pull.author != session.principal {
        return Err(Error::Unauthorized);
    }
    if pull.status != PullRequestStatus::Open {
        return Err(Error::Message("pull request must start open".into()));
    }
    if !can_read_scope(state, session, pull.scope_id) {
        return Err(Error::Unauthorized);
    }
    if repo.store.has_pull(pull.id)? {
        return Err(Error::Message("pull request already exists".into()));
    }
    repo.store.put_pull(&pull)?;
    Ok(pull.id)
}

pub fn comment_pull(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    request: &CommentPullRequestRequest,
) -> Result<atlas_core::CommentId, Error> {
    store_comment(repo, state, session, &request.comment, true)
}

pub fn review_pull(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    request: &ReviewPullRequestRequest,
) -> Result<atlas_core::CommentId, Error> {
    store_comment(repo, state, session, &request.comment, false)
}

pub fn merge_pull(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    identity: &ServerIdentity,
    request: &MergePullRequestRequest,
) -> Result<MergePullRequestResponse, Error> {
    if !session.can_write() {
        return Err(Error::Unauthorized);
    }
    let pull = PullRequest::decode(&request.pull)?;
    verify_pull(state, &pull).map_err(|_| Error::Unauthorized)?;
    if pull.signer != session.principal {
        return Err(Error::Unauthorized);
    }
    let current = repo.get_pull(pull.id).map_err(|_| Error::NotFound)?;
    if !can_read_scope(state, session, current.scope_id) {
        return Err(Error::NotFound);
    }
    if current.status != PullRequestStatus::Open {
        return Err(Error::Message("pull request is not open".into()));
    }
    if pull.status != PullRequestStatus::Merged {
        return Err(Error::Message("merged pull request required".into()));
    }
    if current.scope_id != pull.scope_id || current.author != pull.author {
        return Err(Error::Unauthorized);
    }
    repo.store.put_pull(&pull)?;
    let mut access_log = repo.access_bytes()?;
    if request.publish {
        if !state.is_admin(session.principal) && !state.has_grant(pull.scope_id, session.principal)
        {
            return Err(Error::Unauthorized);
        }
        access_log = publish_scope(repo, identity, pull.scope_id)?;
    }
    Ok(MergePullRequestResponse { access_log })
}

pub struct FetchedPulls {
    pub pulls: Vec<Vec<u8>>,
    pub comments: Vec<Vec<u8>>,
}

pub fn fetch_pulls(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
) -> Result<FetchedPulls, Error> {
    let mut pulls = Vec::new();
    let mut comments = Vec::new();
    for pull in repo.list_pulls()? {
        if !can_read_scope(state, session, pull.scope_id) {
            continue;
        }
        pulls.push(pull.encode()?);
        for comment in comments_for(&repo.store, pull.id)? {
            if can_read_scope(state, session, comment.scope_id) {
                comments.push(comment.encode()?);
            }
        }
    }
    Ok(FetchedPulls { pulls, comments })
}

pub fn accept_pushed_pulls(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    pulls: &[Vec<u8>],
    comments: &[Vec<u8>],
) -> Result<(), Error> {
    for bytes in pulls {
        let pull = PullRequest::decode(bytes)?;
        verify_pull(state, &pull).map_err(|_| Error::Unauthorized)?;
        if pull.signer != session.principal {
            if repo.store.has_pull(pull.id)? {
                let current = repo.store.get_pull(pull.id)?;
                if current.encode()? == pull.encode()? {
                    continue;
                }
            }
            return Err(Error::Unauthorized);
        }
        if !can_read_scope(state, session, pull.scope_id) {
            return Err(Error::Unauthorized);
        }
        if repo.store.has_pull(pull.id)? {
            let current = repo.store.get_pull(pull.id)?;
            if current.author != pull.author || current.scope_id != pull.scope_id {
                return Err(Error::Unauthorized);
            }
        } else if pull.author != session.principal {
            return Err(Error::Unauthorized);
        }
        repo.store.put_pull(&pull)?;
    }
    for bytes in comments {
        let comment = PullRequestComment::decode(bytes)?;
        verify_comment(state, &comment).map_err(|_| Error::Unauthorized)?;
        if repo.store.has_comment(comment.id)? {
            continue;
        }
        if comment.author != session.principal {
            return Err(Error::Unauthorized);
        }
        let pull = repo
            .store
            .get_pull(comment.pull_request)
            .map_err(|_| Error::NotFound)?;
        if !can_read_scope(state, session, pull.scope_id)
            || !can_read_scope(state, session, comment.scope_id)
        {
            return Err(Error::Unauthorized);
        }
        repo.store.put_comment(&comment)?;
    }
    Ok(())
}

pub fn merged_review_allows(repo: &HostedRepo) -> Result<bool, Error> {
    for pull in repo.list_pulls()? {
        if pull.status != PullRequestStatus::Merged {
            continue;
        }
        if approved(&comments_for(&repo.store, pull.id)?, pull.author) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn store_comment(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    bytes: &[u8],
    comment_only: bool,
) -> Result<atlas_core::CommentId, Error> {
    if !session.can_write() {
        return Err(Error::Unauthorized);
    }
    let comment = PullRequestComment::decode(bytes)?;
    verify_comment(state, &comment).map_err(|_| Error::Unauthorized)?;
    if comment.author != session.principal {
        return Err(Error::Unauthorized);
    }
    if comment_only && comment.kind != CommentKind::Comment {
        return Err(Error::Message("comment kind mismatch".into()));
    }
    if !comment_only && comment.kind == CommentKind::Comment {
        return Err(Error::Message(
            "review requires approve or request changes".into(),
        ));
    }
    let pull = repo
        .get_pull(comment.pull_request)
        .map_err(|_| Error::NotFound)?;
    if pull.status != PullRequestStatus::Open {
        return Err(Error::Message("pull request is not open".into()));
    }
    if !can_read_scope(state, session, pull.scope_id)
        || !can_read_scope(state, session, comment.scope_id)
    {
        return Err(Error::NotFound);
    }
    repo.store.put_comment(&comment)?;
    Ok(comment.id)
}

fn record_for(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    pull: &PullRequest,
) -> Result<PullRecord, Error> {
    verify_pull(state, pull).map_err(|_| Error::NotFound)?;
    let mut comments = Vec::new();
    for comment in comments_for(&repo.store, pull.id)? {
        if can_read_scope(state, session, comment.scope_id) {
            comments.push(comment.encode()?);
        }
    }
    Ok(PullRecord {
        pull: pull.encode()?,
        comments,
    })
}

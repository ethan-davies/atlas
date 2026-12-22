use atlas_core::{
    CommentKind, CommentPlain, FORMAT_VERSION, PullRequest, PullRequestId, PullRequestPlain,
    PullRequestStatus,
};

use super::Repository;
use crate::access::resolve_scope;
use crate::error::Error;
use crate::pr::{
    approved, comments_for, new_comment, open_comment, open_pull, seal_comment, seal_pull,
    verify_comment, verify_pull,
};
use crate::rand::{random_comment_id, random_pull_id, unix_time};

#[derive(Clone, Debug)]
pub struct PullRequestInfo {
    pub id: PullRequestId,
    pub scope: String,
    pub author: atlas_core::PrincipalId,
    pub status: PullRequestStatus,
    pub source: String,
    pub target: String,
    pub title: String,
    pub description: String,
    pub publish_on_merge: bool,
    pub merge_commit: Option<atlas_core::CommitId>,
    pub comments: Vec<PullCommentInfo>,
}

#[derive(Clone, Debug)]
pub struct PullCommentInfo {
    pub id: atlas_core::CommentId,
    pub author: atlas_core::PrincipalId,
    pub kind: CommentKind,
    pub scope: String,
    pub body: String,
    pub time: i64,
}

pub struct PullCreate<'a> {
    pub source: &'a str,
    pub target: &'a str,
    pub title: &'a str,
    pub description: &'a str,
    pub scope: Option<&'a str>,
    pub publish_on_merge: bool,
}

impl Repository {
    pub fn pull_create(&mut self, input: PullCreate<'_>) -> Result<PullRequestId, Error> {
        if input.title.is_empty() {
            return Err(Error::Message("pull request title is empty".into()));
        }
        let source_commit = self.resolve_commit(input.source)?;
        if !self.has_branch(input.target)? {
            return Err(Error::BranchNotFound(input.target.into()));
        }
        let scope_id = match input.scope {
            Some(scope) => resolve_scope(&self.access.state, scope)?,
            None => self.ref_visibility(input.target)?,
        };
        if !self
            .access
            .state
            .can_read_scope(scope_id, self.keys_principal.id)
        {
            return Err(Error::ScopeUnreadable(scope_id.to_string()));
        }
        let keys = self
            .scope_keys
            .get(&scope_id)
            .ok_or_else(|| Error::ScopeUnreadable(scope_id.to_string()))?
            .clone();
        let id = random_pull_id()?;
        let pull = PullRequest {
            version: FORMAT_VERSION,
            id,
            scope_id,
            epoch: keys.epoch,
            author: self.keys_principal.id,
            time: unix_time(),
            status: PullRequestStatus::Open,
            nonce: vec![0u8; 24],
            ciphertext: Vec::new(),
            signer: self.keys_principal.id,
            signature: None,
        };
        let plain = PullRequestPlain {
            version: FORMAT_VERSION,
            source: input.source.into(),
            source_commit,
            target: input.target.into(),
            title: input.title.into(),
            description: input.description.into(),
            publish_on_merge: input.publish_on_merge,
            merge_commit: None,
            comments: Vec::new(),
        };
        let sealed = seal_pull(&keys, pull, &plain, &self.keys_principal.secret)?;
        self.store.put_pull(&sealed)?;
        self.record_op("pr create")?;
        Ok(id)
    }

    pub fn pull_list(&self) -> Result<Vec<PullRequestInfo>, Error> {
        let mut pulls = Vec::new();
        for id in self.store.list_pulls()? {
            if let Ok(info) = self.pull_show(&id.to_string()) {
                pulls.push(info);
            }
        }
        Ok(pulls)
    }

    pub fn pull_show(&self, spec: &str) -> Result<PullRequestInfo, Error> {
        let pull = self.load_pull(spec)?;
        self.pull_info(&pull)
    }

    pub fn pull_comment(
        &mut self,
        spec: &str,
        body: &str,
        scope: Option<&str>,
    ) -> Result<atlas_core::CommentId, Error> {
        self.pull_review_inner(spec, body, scope, CommentKind::Comment)
    }

    pub fn pull_review(
        &mut self,
        spec: &str,
        approve: bool,
        body: &str,
        scope: Option<&str>,
    ) -> Result<atlas_core::CommentId, Error> {
        let kind = if approve {
            CommentKind::Approve
        } else {
            CommentKind::RequestChanges
        };
        self.pull_review_inner(spec, body, scope, kind)
    }

    pub fn pull_merge(&mut self, spec: &str, publish: bool) -> Result<atlas_core::CommitId, Error> {
        let mut pull = self.load_pull(spec)?;
        if pull.status != PullRequestStatus::Open {
            return Err(Error::Message("pull request is not open".into()));
        }
        let plain = open_pull(&self.scope_keys, &pull)?;
        if self.ref_flags(&plain.target)?.require_review
            && !approved(&comments_for(&self.store, pull.id)?, pull.author)
        {
            return Err(Error::Message("pull request requires review".into()));
        }
        if self.head_branch()? != plain.target {
            self.checkout(&plain.target)?;
        }
        let merge_commit = self.merge(&plain.source)?;
        if !self.status()?.conflicts.is_empty() {
            return Err(Error::Conflict(plain.target.clone()));
        }
        pull.status = PullRequestStatus::Merged;
        pull.signer = self.keys_principal.id;
        let mut next = plain;
        next.merge_commit = Some(merge_commit);
        let keys = self
            .scope_keys
            .get(&pull.scope_id)
            .ok_or_else(|| Error::ScopeUnreadable(pull.scope_id.to_string()))?
            .clone();
        let sealed = seal_pull(&keys, pull.clone(), &next, &self.keys_principal.secret)?;
        self.store.put_pull(&sealed)?;
        if publish || next.publish_on_merge {
            let label = self.access.state.scope(pull.scope_id)?.label.clone();
            self.publish_scope(&label, "full")?;
        }
        self.record_op("pr merge")?;
        Ok(merge_commit)
    }

    pub fn pull_bytes(&self, spec: &str) -> Result<Vec<u8>, Error> {
        self.load_pull(spec)?.encode().map_err(Error::from)
    }

    pub fn pull_comment_bytes(&self, spec: &str) -> Result<Vec<Vec<u8>>, Error> {
        let pull = self.load_pull(spec)?;
        let mut comments = Vec::new();
        for comment in comments_for(&self.store, pull.id)? {
            comments.push(comment.encode()?);
        }
        Ok(comments)
    }

    pub fn resolve_pull(&self, spec: &str) -> Result<PullRequestId, Error> {
        if let Ok(bytes) = hex::decode(spec)
            && bytes.len() == 16
        {
            let id = PullRequestId::try_from_slice(&bytes)?;
            if self.store.has_pull(id)? {
                return Ok(id);
            }
        }
        let mut matches = Vec::new();
        for id in self.store.list_pulls()? {
            if id.to_string().starts_with(spec) {
                matches.push(id);
            }
        }
        match matches.as_slice() {
            [id] => Ok(*id),
            [] => Err(Error::Message(format!("pull request {spec} not found"))),
            _ => Err(Error::Message(format!("ambiguous pull request {spec}"))),
        }
    }

    fn pull_review_inner(
        &mut self,
        spec: &str,
        body: &str,
        scope: Option<&str>,
        kind: CommentKind,
    ) -> Result<atlas_core::CommentId, Error> {
        let pull = self.load_pull(spec)?;
        if pull.status != PullRequestStatus::Open {
            return Err(Error::Message("pull request is not open".into()));
        }
        let scope_id = match scope {
            Some(scope) => resolve_scope(&self.access.state, scope)?,
            None => pull.scope_id,
        };
        if !self
            .access
            .state
            .can_read_scope(scope_id, self.keys_principal.id)
        {
            return Err(Error::ScopeUnreadable(scope_id.to_string()));
        }
        let keys = self
            .scope_keys
            .get(&scope_id)
            .ok_or_else(|| Error::ScopeUnreadable(scope_id.to_string()))?
            .clone();
        let id = random_comment_id()?;
        let comment = new_comment(
            id,
            pull.id,
            scope_id,
            self.keys_principal.id,
            unix_time(),
            kind,
        );
        let plain = CommentPlain {
            version: FORMAT_VERSION,
            body: body.into(),
            in_reply_to: None,
        };
        let sealed = seal_comment(&keys, comment, &plain, &self.keys_principal.secret)?;
        self.store.put_comment(&sealed)?;
        self.record_op("pr comment")?;
        Ok(id)
    }

    fn load_pull(&self, spec: &str) -> Result<PullRequest, Error> {
        let id = self.resolve_pull(spec)?;
        let pull = self.store.get_pull(id)?;
        verify_pull(&self.access.state, &pull)?;
        if !self
            .access
            .state
            .can_read_scope(pull.scope_id, self.keys_principal.id)
        {
            return Err(Error::Message(format!("pull request {spec} not found")));
        }
        Ok(pull)
    }

    fn pull_info(&self, pull: &PullRequest) -> Result<PullRequestInfo, Error> {
        let plain = open_pull(&self.scope_keys, pull)?;
        let mut comments = Vec::new();
        for comment in comments_for(&self.store, pull.id)? {
            verify_comment(&self.access.state, &comment)?;
            if !self
                .access
                .state
                .can_read_scope(comment.scope_id, self.keys_principal.id)
            {
                continue;
            }
            let Ok(body) = open_comment(&self.scope_keys, &comment) else {
                continue;
            };
            comments.push(PullCommentInfo {
                id: comment.id,
                author: comment.author,
                kind: comment.kind,
                scope: self
                    .access
                    .state
                    .scope(comment.scope_id)
                    .map(|scope| scope.label.clone())
                    .unwrap_or_else(|_| comment.scope_id.to_string()),
                body: body.body,
                time: comment.time,
            });
        }
        Ok(PullRequestInfo {
            id: pull.id,
            scope: self
                .access
                .state
                .scope(pull.scope_id)
                .map(|scope| scope.label.clone())
                .unwrap_or_else(|_| pull.scope_id.to_string()),
            author: pull.author,
            status: pull.status,
            source: plain.source,
            target: plain.target,
            title: plain.title,
            description: plain.description,
            publish_on_merge: plain.publish_on_merge,
            merge_commit: plain.merge_commit,
            comments,
        })
    }
}

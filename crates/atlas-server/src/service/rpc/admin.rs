use std::path::PathBuf;

use atlas_api::*;
use tonic::{Request, Response, Status};

use crate::backup::backup_dir;
use crate::error::Error;

use crate::service::AtlasService;

impl AtlasService {
    pub(crate) async fn audit_log(
        &self,
        request: Request<AuditLogRequest>,
    ) -> Result<Response<AuditLogResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        if !state.is_admin(session.principal) {
            return Err(Self::map(Error::Unauthorized));
        }
        let cursor = request.cursor.parse().unwrap_or(0);
        let limit = if request.limit == 0 {
            50
        } else {
            request.limit as usize
        };
        let (entries, next) = self.audit.read(cursor, limit).map_err(Self::map)?;
        Ok(Response::new(AuditLogResponse {
            entries: entries
                .into_iter()
                .map(|entry| AuditEntry {
                    time: entry.time,
                    principal_id: entry
                        .principal
                        .and_then(|id| hex::decode(id).ok())
                        .unwrap_or_default(),
                    action: entry.action,
                    detail: entry.detail,
                })
                .collect(),
            next_cursor: next.map(|value| value.to_string()).unwrap_or_default(),
        }))
    }

    pub(crate) async fn backup(
        &self,
        request: Request<BackupRequest>,
    ) -> Result<Response<BackupResponse>, Status> {
        let request = request.into_inner();
        let session = self.sessions.get(&request.session).map_err(Self::map)?;
        if !self.principal_is_admin(session.principal)? {
            return Err(Self::map(Error::Unauthorized));
        }
        let destination = if request.destination.is_empty() {
            self.config.data_dir.join("backup")
        } else {
            PathBuf::from(request.destination)
        };
        backup_dir(&self.config.data_dir, &destination).map_err(Self::map)?;
        self.audit
            .append(
                Some(session.principal),
                "backup",
                &destination.display().to_string(),
            )
            .map_err(Self::map)?;
        Ok(Response::new(BackupResponse {
            path: destination.display().to_string(),
        }))
    }
}

use std::path::Path;
use std::sync::Arc;

use crate::config::unix_time;
use crate::error::Error;
use crate::events::EventBus;
use crate::identity::ServerIdentity;
use crate::publish::publish_scope;
use crate::repo::HostedRepo;

pub async fn run_due(
    data_dir: &Path,
    identity: &ServerIdentity,
    events: &EventBus,
) -> Result<(), Error> {
    let repos = data_dir.join("repos");
    if !repos.exists() {
        return Ok(());
    }
    for entry in std::fs::read_dir(&repos)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let repo = HostedRepo::open(&entry.path(), &name)?;
        if !HostedRepo::exists(&entry.path()) {
            continue;
        }
        let state = repo.access_state()?;
        let now = unix_time();
        for schedule in &state.schedules {
            if schedule.publisher == identity.record.id && now >= schedule.time {
                publish_scope(&repo, identity, schedule.scope_id)?;
                events.emit(
                    &name,
                    "publish.executed",
                    schedule.scope_id.as_bytes().to_vec(),
                );
                events.emit(
                    &name,
                    "scope.published",
                    schedule.scope_id.as_bytes().to_vec(),
                );
            }
        }
    }
    Ok(())
}

pub fn spawn(data_dir: std::path::PathBuf, identity: Arc<ServerIdentity>, events: EventBus) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            interval.tick().await;
            let _ = run_due(&data_dir, &identity, &events).await;
        }
    });
}

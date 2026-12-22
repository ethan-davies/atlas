use std::path::PathBuf;

use atlas_git::{ImportMapping, ImportOptions};
use atlas_repo::Repository;
use clap::Subcommand;
use serde_json::json;

#[derive(Subcommand)]
pub enum GitCommand {
    Import {
        source: String,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long)]
        map: Option<PathBuf>,
    },
    Export {
        dir: String,
        #[arg(long, default_value = "public")]
        view: String,
    },
}

pub fn run(repo: &mut Repository, command: GitCommand, json_mode: bool) -> Result<(), String> {
    match command {
        GitCommand::Import { source, scope, map } => {
            if scope.is_some() && map.is_some() {
                return Err("use either --scope or --map".into());
            }
            let mapping = if let Some(path) = map {
                repo.write_policy(&std::fs::read(&path).map_err(|err| err.to_string())?)
                    .map_err(|err| err.to_string())?;
                ImportMapping::Policy
            } else {
                ImportMapping::Scope(scope.unwrap_or_else(|| "public".into()))
            };
            let report = atlas_git::import(repo, &source, &ImportOptions { mapping })
                .map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({
                    "ok": true,
                    "command": "git.import",
                    "commits": report.commits,
                    "branches": report.branches,
                    "tags": report.tags,
                }),
                || {
                    println!(
                        "imported {} commits, {} branches, {} tags",
                        report.commits, report.branches, report.tags
                    );
                },
            );
            Ok(())
        }
        GitCommand::Export { dir, view } => {
            let view = atlas_git::parse_export_view(repo, &view).map_err(|err| err.to_string())?;
            let report = atlas_git::export(repo, PathBuf::from(dir).as_path(), &view)
                .map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({
                    "ok": true,
                    "command": "git.export",
                    "commits": report.commits,
                    "refs": report.refs,
                }),
                || println!("exported {} commits, {} refs", report.commits, report.refs),
            );
            Ok(())
        }
    }
}

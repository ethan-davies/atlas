use std::path::PathBuf;

use atlas_repo::{Repository, WorkspaceAdd};
use clap::Subcommand;
use serde_json::json;

#[derive(Subcommand)]
pub enum WorkspaceCommand {
    Add {
        name: String,
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long = "sparse")]
        sparse: Vec<String>,
        #[arg(long)]
        no_checkout: bool,
        #[arg(long = "bind-token")]
        token: Option<String>,
    },
    List,
    Remove {
        name: String,
    },
}

pub fn run(
    repo: &mut Repository,
    command: WorkspaceCommand,
    json_mode: bool,
) -> Result<(), String> {
    match command {
        WorkspaceCommand::Add {
            name,
            path,
            branch,
            sparse,
            no_checkout,
            token,
        } => {
            let token_bytes = match token {
                Some(spec) => Some(crate::token::load_token(&spec)?),
                None => None,
            };
            let info = repo
                .workspace_add(WorkspaceAdd {
                    name: &name,
                    path: path.as_deref(),
                    branch: branch.as_deref(),
                    sparse: &sparse,
                    checkout: !no_checkout,
                    token: token_bytes.as_deref(),
                })
                .map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({
                    "ok": true,
                    "command": "workspace.add",
                    "name": info.name,
                    "path": info.path,
                    "branch": info.branch,
                    "sparse": info.sparse,
                    "checkout": info.checkout,
                }),
                || println!("added workspace {} at {}", info.name, info.path),
            );
            Ok(())
        }
        WorkspaceCommand::List => {
            let workspaces = repo.workspace_list().map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({
                    "ok": true,
                    "command": "workspace.list",
                    "workspaces": workspaces.iter().map(|item| json!({
                        "name": item.name,
                        "path": item.path,
                        "branch": item.branch,
                        "sparse": item.sparse,
                        "checkout": item.checkout,
                        "current": item.current,
                    })).collect::<Vec<_>>(),
                }),
                || {
                    for item in &workspaces {
                        let marker = if item.current { "*" } else { " " };
                        println!("{marker} {} {} {}", item.name, item.branch, item.path);
                    }
                },
            );
            Ok(())
        }
        WorkspaceCommand::Remove { name } => {
            repo.workspace_remove(&name)
                .map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({"ok": true, "command": "workspace.remove", "name": name}),
                || println!("removed workspace {name}"),
            );
            Ok(())
        }
    }
}

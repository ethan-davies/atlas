use atlas_repo::Repository;
use clap::Subcommand;
use serde_json::json;

#[derive(Subcommand)]
pub enum RemoteCommand {
    Add { name: String, url: String },
    List,
}

pub fn run(repo: &mut Repository, command: RemoteCommand, json_mode: bool) -> Result<(), String> {
    match command {
        RemoteCommand::Add { name, url } => {
            repo.remote_add(&name, &url)
                .map_err(|err| err.to_string())?;
            crate::output::ok(json_mode, "remote.add", format!("added remote {name}"));
            Ok(())
        }
        RemoteCommand::List => {
            let remotes = repo.remote_list().map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({
                    "ok": true,
                    "command": "remote.list",
                    "remotes": remotes.iter().map(|remote| json!({
                        "name": remote.name,
                        "url": remote.url,
                    })).collect::<Vec<_>>(),
                }),
                || {
                    for remote in &remotes {
                        println!("{} {}", remote.name, remote.url);
                    }
                },
            );
            Ok(())
        }
    }
}

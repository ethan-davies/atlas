use atlas_repo::Repository;
use clap::Subcommand;
use serde_json::json;

#[derive(Subcommand)]
pub enum PrincipalCommand {
    Add {
        #[arg(long)]
        key: Option<String>,
    },
    Export,
    Import {
        #[arg(long)]
        ssh: String,
    },
    List,
}

pub fn run(
    repo: &mut Repository,
    command: PrincipalCommand,
    json_mode: bool,
) -> Result<(), String> {
    match command {
        PrincipalCommand::Add { key } => {
            let id = match key {
                Some(key) => repo
                    .add_principal_key(&key)
                    .map_err(|err| err.to_string())?,
                None => repo.add_principal().map_err(|err| err.to_string())?,
            };
            crate::output::emit(
                json_mode,
                json!({"ok": true, "command": "principal.add", "id": id.to_string()}),
                || println!("{id}"),
            );
            Ok(())
        }
        PrincipalCommand::Export => {
            let exported = repo.export_principal().map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({"ok": true, "command": "principal.export", "principal": exported.trim()}),
                || {
                    print!("{exported}");
                    println!();
                },
            );
            Ok(())
        }
        PrincipalCommand::Import { ssh } => {
            let id = repo
                .import_ssh_identity(&ssh)
                .map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({"ok": true, "command": "principal.import", "id": id.to_string()}),
                || println!("{id}"),
            );
            Ok(())
        }
        PrincipalCommand::List => {
            let principals = repo.principals().map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({
                    "ok": true,
                    "command": "principal.list",
                    "principals": principals.iter().map(|principal| json!({
                        "id": principal.id.to_string(),
                        "active": principal.active,
                    })).collect::<Vec<_>>(),
                }),
                || {
                    for principal in &principals {
                        let marker = if principal.active { "*" } else { " " };
                        println!("{marker} {}", principal.id);
                    }
                },
            );
            Ok(())
        }
    }
}

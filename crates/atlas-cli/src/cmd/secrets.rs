use atlas_repo::Repository;
use clap::Subcommand;
use serde_json::json;

#[derive(Subcommand)]
pub enum SecretsCommand {
    Set {
        name: String,
        value: String,
        #[arg(long)]
        scope: Option<String>,
    },
    Get {
        name: String,
    },
    List,
    Render {
        template: String,
        #[arg(short, long)]
        output: Option<String>,
    },
}

pub fn run(repo: &mut Repository, command: SecretsCommand, json_mode: bool) -> Result<(), String> {
    match command {
        SecretsCommand::Set { name, value, scope } => {
            repo.secret_set(&name, &value, scope.as_deref())
                .map_err(|err| err.to_string())?;
            crate::output::ok(json_mode, "secrets.set", format!("stored secret {name}"));
            Ok(())
        }
        SecretsCommand::Get { name } => {
            let value = repo.secret_get(&name).map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({"ok": true, "command": "secrets.get", "name": name, "value": value}),
                || println!("{value}"),
            );
            Ok(())
        }
        SecretsCommand::List => {
            let names = repo.secret_list().map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({"ok": true, "command": "secrets.list", "secrets": names}),
                || {
                    for name in &names {
                        println!("{name}");
                    }
                },
            );
            Ok(())
        }
        SecretsCommand::Render { template, output } => {
            let rendered = repo
                .secret_render(&template, output.as_deref())
                .map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({
                    "ok": true,
                    "command": "secrets.render",
                    "output": output,
                    "rendered": if output.is_some() { None } else { Some(rendered.clone()) },
                }),
                || {
                    if output.is_none() {
                        print!("{rendered}");
                    }
                },
            );
            Ok(())
        }
    }
}

pub fn run_command(repo: &Repository, secrets: &str, command: &[String]) -> Result<i32, String> {
    repo.run_with_secrets(secrets, command)
        .map_err(|err| err.to_string())
}

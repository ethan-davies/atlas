use atlas_repo::{Repository, TokenCreate};
use clap::Subcommand;
use serde_json::json;

#[derive(Subcommand)]
pub enum TokenCommand {
    Create {
        #[arg(long)]
        scopes: Option<String>,
        #[arg(long)]
        refs: Option<String>,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        read: bool,
        #[arg(long)]
        write: bool,
        #[arg(long)]
        secrets: bool,
        #[arg(long, default_value_t = 0)]
        expiry: i64,
        #[arg(long)]
        session: Option<String>,
    },
    List,
    Revoke {
        id: String,
    },
}

pub fn run(repo: &Repository, command: TokenCommand, json_mode: bool) -> Result<(), String> {
    match command {
        TokenCommand::Create {
            scopes,
            refs,
            read,
            write,
            secrets,
            expiry,
            session,
        } => {
            let scopes = split_list(scopes);
            let ref_patterns = split_list(refs);
            let bytes = repo
                .token_create(TokenCreate {
                    scopes: &scopes,
                    ref_patterns: &ref_patterns,
                    read,
                    write,
                    secrets,
                    expiry,
                    session: session.as_deref(),
                })
                .map_err(|err| err.to_string())?;
            let id = Repository::token_id(&bytes).map_err(|err| err.to_string())?;
            let encoded = hex::encode(&bytes);
            crate::output::emit(
                json_mode,
                json!({
                    "ok": true,
                    "command": "token.create",
                    "id": id,
                    "token": encoded,
                }),
                || {
                    println!("{id}");
                    println!("{encoded}");
                },
            );
            Ok(())
        }
        TokenCommand::List => {
            let tokens = repo.token_list().map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({
                    "ok": true,
                    "command": "token.list",
                    "tokens": tokens.iter().map(|token| json!({
                        "id": token.id,
                        "scopes": token.scopes,
                        "ref_patterns": token.ref_patterns,
                        "read": token.read,
                        "write": token.write,
                        "secrets": token.secrets,
                        "expiry": token.expiry,
                        "session": token.session,
                        "revoked": token.revoked,
                    })).collect::<Vec<_>>(),
                }),
                || {
                    for token in &tokens {
                        let state = if token.revoked { "revoked" } else { "active" };
                        println!("{} {state} {}", token.id, token.session);
                    }
                },
            );
            Ok(())
        }
        TokenCommand::Revoke { id } => {
            repo.token_revoke(&id).map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({"ok": true, "command": "token.revoke", "id": id}),
                || println!("revoked {id}"),
            );
            Ok(())
        }
    }
}

fn split_list(value: Option<String>) -> Vec<String> {
    value
        .unwrap_or_default()
        .split(',')
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

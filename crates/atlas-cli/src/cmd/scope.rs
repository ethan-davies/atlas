use atlas_repo::Repository;
use clap::Subcommand;
use serde_json::json;

#[derive(Subcommand)]
pub enum ScopeCommand {
    List,
    Create {
        label: String,
    },
    Rename {
        scope: String,
        label: String,
    },
    Grant {
        scope: String,
        #[arg(long)]
        principal: Option<String>,
        #[arg(long)]
        group: Option<String>,
    },
    Revoke {
        scope: String,
        #[arg(long)]
        principal: Option<String>,
        #[arg(long)]
        group: Option<String>,
    },
    Rotate {
        scope: String,
    },
    Publish {
        scope: String,
        #[arg(long, default_value = "full")]
        cut: String,
    },
    Schedule {
        scope: String,
        #[arg(long)]
        at: i64,
        #[arg(long)]
        publisher: String,
    },
    Rescope {
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        layer: Option<String>,
        #[arg(long)]
        to: String,
    },
    Merge {
        left: String,
        right: String,
    },
    Split {
        scope: String,
        #[arg(long)]
        prefix: String,
        #[arg(long)]
        into: String,
    },
    Delete {
        scope: String,
        #[arg(long)]
        force: bool,
    },
}

pub fn run(repo: &mut Repository, command: ScopeCommand, json_mode: bool) -> Result<(), String> {
    match command {
        ScopeCommand::List => {
            let scopes = repo.scopes().map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({
                    "ok": true,
                    "command": "scope.list",
                    "scopes": scopes.iter().map(|scope| json!({
                        "label": scope.label,
                        "id": scope.id.to_string(),
                    })).collect::<Vec<_>>(),
                }),
                || {
                    for scope in &scopes {
                        println!("{} {}", scope.label, scope.id);
                    }
                },
            );
            Ok(())
        }
        ScopeCommand::Create { label } => {
            let id = repo.create_scope(&label).map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({"ok": true, "command": "scope.create", "label": label, "id": id.to_string()}),
                || println!("created scope {label} {id}"),
            );
            Ok(())
        }
        ScopeCommand::Rename { scope, label } => {
            repo.rename_scope(&scope, &label)
                .map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({"ok": true, "command": "scope.rename", "scope": scope, "label": label}),
                || println!("renamed {scope} to {label}"),
            );
            Ok(())
        }
        ScopeCommand::Grant {
            scope,
            principal,
            group,
        } => {
            match (principal, group) {
                (Some(principal), None) => {
                    repo.grant_scope(&scope, &principal)
                        .map_err(|err| err.to_string())?;
                    crate::output::ok(
                        json_mode,
                        "scope.grant",
                        format!("granted {scope} to {principal}"),
                    );
                }
                (None, Some(group)) => {
                    repo.grant_scope_group(&scope, &group)
                        .map_err(|err| err.to_string())?;
                    crate::output::ok(
                        json_mode,
                        "scope.grant",
                        format!("granted {scope} to group {group}"),
                    );
                }
                _ => return Err("grant requires --principal or --group".into()),
            }
            Ok(())
        }
        ScopeCommand::Revoke {
            scope,
            principal,
            group,
        } => {
            match (principal, group) {
                (Some(principal), None) => {
                    repo.revoke_scope(&scope, &principal)
                        .map_err(|err| err.to_string())?;
                    crate::output::ok(
                        json_mode,
                        "scope.revoke",
                        format!("revoked {scope} from {principal}"),
                    );
                }
                (None, Some(group)) => {
                    repo.revoke_scope_group(&scope, &group)
                        .map_err(|err| err.to_string())?;
                    crate::output::ok(
                        json_mode,
                        "scope.revoke",
                        format!("revoked {scope} from group {group}"),
                    );
                }
                _ => return Err("revoke requires --principal or --group".into()),
            }
            Ok(())
        }
        ScopeCommand::Rotate { scope } => {
            repo.rotate_scope(&scope).map_err(|err| err.to_string())?;
            crate::output::ok(json_mode, "scope.rotate", format!("rotated {scope}"));
            Ok(())
        }
        ScopeCommand::Publish { scope, cut } => {
            repo.publish_scope(&scope, &cut)
                .map_err(|err| err.to_string())?;
            crate::output::ok(json_mode, "scope.publish", format!("published {scope}"));
            Ok(())
        }
        ScopeCommand::Schedule {
            scope,
            at,
            publisher,
        } => {
            repo.schedule_publish(&scope, at, &publisher)
                .map_err(|err| err.to_string())?;
            crate::output::ok(
                json_mode,
                "scope.schedule",
                format!("scheduled publish of {scope} at {at}"),
            );
            Ok(())
        }
        ScopeCommand::Rescope { from, layer, to } => {
            if let Some(layer) = layer {
                repo.rescope_layer(&layer, &to)
                    .map_err(|err| err.to_string())?;
            } else if let Some(from) = from {
                repo.rescope_scope(&from, &to)
                    .map_err(|err| err.to_string())?;
            } else {
                return Err("rescope requires --from or --layer".into());
            }
            crate::output::ok(json_mode, "scope.rescope", format!("rescoped to {to}"));
            Ok(())
        }
        ScopeCommand::Merge { left, right } => {
            repo.merge_scopes(&left, &right)
                .map_err(|err| err.to_string())?;
            crate::output::ok(
                json_mode,
                "scope.merge",
                format!("merged scopes {left} and {right}"),
            );
            Ok(())
        }
        ScopeCommand::Split {
            scope,
            prefix,
            into,
        } => {
            repo.split_scope(&scope, &prefix, &into)
                .map_err(|err| err.to_string())?;
            crate::output::ok(
                json_mode,
                "scope.split",
                format!("split {scope} into {into}"),
            );
            Ok(())
        }
        ScopeCommand::Delete { scope, force } => {
            repo.delete_scope(&scope, force)
                .map_err(|err| err.to_string())?;
            crate::output::ok(json_mode, "scope.delete", format!("deleted scope {scope}"));
            Ok(())
        }
    }
}

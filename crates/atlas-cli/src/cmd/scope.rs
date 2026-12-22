use atlas_repo::Repository;
use clap::Subcommand;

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

pub fn run(repo: &mut Repository, command: ScopeCommand) -> Result<(), String> {
    match command {
        ScopeCommand::List => {
            for scope in repo.scopes().map_err(|err| err.to_string())? {
                println!("{} {}", scope.label, scope.id);
            }
            Ok(())
        }
        ScopeCommand::Create { label } => {
            let id = repo.create_scope(&label).map_err(|err| err.to_string())?;
            println!("created scope {label} {id}");
            Ok(())
        }
        ScopeCommand::Rename { scope, label } => {
            repo.rename_scope(&scope, &label)
                .map_err(|err| err.to_string())?;
            println!("renamed {scope} to {label}");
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
                    println!("granted {scope} to {principal}");
                }
                (None, Some(group)) => {
                    repo.grant_scope_group(&scope, &group)
                        .map_err(|err| err.to_string())?;
                    println!("granted {scope} to group {group}");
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
                    println!("revoked {scope} from {principal}");
                }
                (None, Some(group)) => {
                    repo.revoke_scope_group(&scope, &group)
                        .map_err(|err| err.to_string())?;
                    println!("revoked {scope} from group {group}");
                }
                _ => return Err("revoke requires --principal or --group".into()),
            }
            Ok(())
        }
        ScopeCommand::Rotate { scope } => {
            repo.rotate_scope(&scope).map_err(|err| err.to_string())?;
            println!("rotated {scope}");
            Ok(())
        }
        ScopeCommand::Publish { scope, cut } => {
            repo.publish_scope(&scope, &cut)
                .map_err(|err| err.to_string())?;
            println!("published {scope}");
            Ok(())
        }
        ScopeCommand::Schedule {
            scope,
            at,
            publisher,
        } => {
            repo.schedule_publish(&scope, at, &publisher)
                .map_err(|err| err.to_string())?;
            println!("scheduled publish of {scope} at {at}");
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
            println!("rescoped to {to}");
            Ok(())
        }
        ScopeCommand::Merge { left, right } => {
            repo.merge_scopes(&left, &right)
                .map_err(|err| err.to_string())?;
            println!("merged scopes {left} and {right}");
            Ok(())
        }
        ScopeCommand::Split {
            scope,
            prefix,
            into,
        } => {
            repo.split_scope(&scope, &prefix, &into)
                .map_err(|err| err.to_string())?;
            println!("split {scope} into {into}");
            Ok(())
        }
        ScopeCommand::Delete { scope, force } => {
            repo.delete_scope(&scope, force)
                .map_err(|err| err.to_string())?;
            println!("deleted scope {scope}");
            Ok(())
        }
    }
}

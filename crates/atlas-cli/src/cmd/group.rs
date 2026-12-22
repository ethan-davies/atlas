use atlas_repo::Repository;
use clap::Subcommand;
use serde_json::json;

#[derive(Subcommand)]
pub enum GroupCommand {
    Create { name: String, members: Vec<String> },
    Add { name: String, principal: String },
    Remove { name: String, principal: String },
    List,
}

pub fn run(repo: &mut Repository, command: GroupCommand, json_mode: bool) -> Result<(), String> {
    match command {
        GroupCommand::Create { name, members } => {
            repo.create_group(&name, &members)
                .map_err(|err| err.to_string())?;
            crate::output::ok(json_mode, "group.create", format!("created group {name}"));
            Ok(())
        }
        GroupCommand::Add { name, principal } => {
            repo.add_group_member(&name, &principal)
                .map_err(|err| err.to_string())?;
            crate::output::ok(
                json_mode,
                "group.add",
                format!("added {principal} to {name}"),
            );
            Ok(())
        }
        GroupCommand::Remove { name, principal } => {
            repo.remove_group_member(&name, &principal)
                .map_err(|err| err.to_string())?;
            crate::output::ok(
                json_mode,
                "group.remove",
                format!("removed {principal} from {name}"),
            );
            Ok(())
        }
        GroupCommand::List => {
            let groups = repo.groups().map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({
                    "ok": true,
                    "command": "group.list",
                    "groups": groups.iter().map(|group| json!({
                        "name": group.name,
                        "members": group.members.iter().map(ToString::to_string).collect::<Vec<_>>(),
                    })).collect::<Vec<_>>(),
                }),
                || {
                    for group in &groups {
                        println!("{} {}", group.name, group.members.len());
                    }
                },
            );
            Ok(())
        }
    }
}

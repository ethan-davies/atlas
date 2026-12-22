use atlas_repo::Repository;
use clap::Subcommand;

#[derive(Subcommand)]
pub enum GroupCommand {
    Create { name: String, members: Vec<String> },
    Add { name: String, principal: String },
    Remove { name: String, principal: String },
    List,
}

pub fn run(repo: &mut Repository, command: GroupCommand) -> Result<(), String> {
    match command {
        GroupCommand::Create { name, members } => {
            repo.create_group(&name, &members)
                .map_err(|err| err.to_string())?;
            println!("created group {name}");
            Ok(())
        }
        GroupCommand::Add { name, principal } => {
            repo.add_group_member(&name, &principal)
                .map_err(|err| err.to_string())?;
            println!("added {principal} to {name}");
            Ok(())
        }
        GroupCommand::Remove { name, principal } => {
            repo.remove_group_member(&name, &principal)
                .map_err(|err| err.to_string())?;
            println!("removed {principal} from {name}");
            Ok(())
        }
        GroupCommand::List => {
            for group in repo.groups().map_err(|err| err.to_string())? {
                println!("{} {}", group.name, group.members.len());
            }
            Ok(())
        }
    }
}

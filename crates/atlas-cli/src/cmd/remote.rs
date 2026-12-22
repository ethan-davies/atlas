use atlas_repo::Repository;
use clap::Subcommand;

#[derive(Subcommand)]
pub enum RemoteCommand {
    Add { name: String, url: String },
    List,
}

pub fn run(repo: &mut Repository, command: RemoteCommand) -> Result<(), String> {
    match command {
        RemoteCommand::Add { name, url } => {
            repo.remote_add(&name, &url)
                .map_err(|err| err.to_string())?;
            println!("added remote {name}");
            Ok(())
        }
        RemoteCommand::List => {
            for remote in repo.remote_list().map_err(|err| err.to_string())? {
                println!("{} {}", remote.name, remote.url);
            }
            Ok(())
        }
    }
}

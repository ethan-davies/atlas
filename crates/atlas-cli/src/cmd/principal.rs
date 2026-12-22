use atlas_repo::Repository;
use clap::Subcommand;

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

pub fn run(repo: &mut Repository, command: PrincipalCommand) -> Result<(), String> {
    match command {
        PrincipalCommand::Add { key } => {
            let id = match key {
                Some(key) => repo
                    .add_principal_key(&key)
                    .map_err(|err| err.to_string())?,
                None => repo.add_principal().map_err(|err| err.to_string())?,
            };
            println!("{id}");
            Ok(())
        }
        PrincipalCommand::Export => {
            print!(
                "{}",
                repo.export_principal().map_err(|err| err.to_string())?
            );
            println!();
            Ok(())
        }
        PrincipalCommand::Import { ssh } => {
            let id = repo
                .import_ssh_identity(&ssh)
                .map_err(|err| err.to_string())?;
            println!("{id}");
            Ok(())
        }
        PrincipalCommand::List => {
            for principal in repo.principals().map_err(|err| err.to_string())? {
                let marker = if principal.active { "*" } else { " " };
                println!("{marker} {}", principal.id);
            }
            Ok(())
        }
    }
}

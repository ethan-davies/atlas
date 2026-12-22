use atlas_repo::Repository;
use clap::Subcommand;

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

pub fn run(repo: &mut Repository, command: SecretsCommand) -> Result<(), String> {
    match command {
        SecretsCommand::Set { name, value, scope } => {
            repo.secret_set(&name, &value, scope.as_deref())
                .map_err(|err| err.to_string())?;
            println!("stored secret {name}");
            Ok(())
        }
        SecretsCommand::Get { name } => {
            println!("{}", repo.secret_get(&name).map_err(|err| err.to_string())?);
            Ok(())
        }
        SecretsCommand::List => {
            for name in repo.secret_list().map_err(|err| err.to_string())? {
                println!("{name}");
            }
            Ok(())
        }
        SecretsCommand::Render { template, output } => {
            let rendered = repo
                .secret_render(&template, output.as_deref())
                .map_err(|err| err.to_string())?;
            if output.is_none() {
                print!("{rendered}");
            }
            Ok(())
        }
    }
}

pub fn run_command(repo: &Repository, secrets: &str, command: &[String]) -> Result<i32, String> {
    repo.run_with_secrets(secrets, command)
        .map_err(|err| err.to_string())
}

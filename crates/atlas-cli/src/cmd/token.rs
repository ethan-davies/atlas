use atlas_repo::Repository;
use clap::Subcommand;

#[derive(Subcommand)]
pub enum TokenCommand {
    Create {
        #[arg(long)]
        scopes: Option<String>,
        #[arg(long, default_value_t = true)]
        read: bool,
        #[arg(long)]
        write: bool,
        #[arg(long, default_value_t = 0)]
        expiry: i64,
    },
    Revoke {
        id: String,
    },
}

pub fn run(repo: &Repository, command: TokenCommand) -> Result<(), String> {
    match command {
        TokenCommand::Create {
            scopes,
            read,
            write,
            expiry,
        } => {
            let scopes = scopes
                .unwrap_or_default()
                .split(',')
                .filter(|item| !item.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>();
            let bytes = repo
                .token_create(&scopes, read, write, expiry)
                .map_err(|err| err.to_string())?;
            let id = Repository::token_id(&bytes).map_err(|err| err.to_string())?;
            println!("{id}");
            println!("{}", hex::encode(bytes));
            Ok(())
        }
        TokenCommand::Revoke { id } => {
            repo.token_revoke(&id).map_err(|err| err.to_string())?;
            println!("revoked {id}");
            Ok(())
        }
    }
}

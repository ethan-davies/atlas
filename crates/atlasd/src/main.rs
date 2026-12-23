use std::path::PathBuf;

use atlas_server::config::ServerConfig;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "atlasd", about = "Atlas server")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Serve {
        #[arg(long, default_value = "atlasd-data")]
        data: PathBuf,
        #[arg(long, default_value = "127.0.0.1:7420")]
        listen: String,
        #[arg(long, default_value = "127.0.0.1:7421")]
        http: String,
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        #[arg(long)]
        tls_key: Option<PathBuf>,
    },
    Admin {
        #[arg(long, default_value = "atlasd-data")]
        data: PathBuf,
        #[command(subcommand)]
        command: AdminCommand,
    },
    Backup {
        #[arg(long, default_value = "atlasd-data")]
        data: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    Migrate {
        #[arg(long, default_value = "atlasd-data")]
        data: PathBuf,
    },
}

#[derive(Subcommand)]
enum AdminCommand {
    Principal,
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    match Cli::parse().command {
        Command::Serve {
            data,
            listen,
            http,
            tls_cert,
            tls_key,
        } => {
            let mut config =
                ServerConfig::load(&data.join("config.toml")).map_err(|err| err.to_string())?;
            config.data_dir = data;
            config.listen = listen;
            config.http_listen = http;
            if tls_cert.is_some() {
                config.tls_cert = tls_cert;
            }
            if tls_key.is_some() {
                config.tls_key = tls_key;
            }
            atlas_server::serve(config)
                .await
                .map_err(|err| err.to_string())
        }
        Command::Admin { data, command } => match command {
            AdminCommand::Principal => {
                let identity = atlas_server::identity::ServerIdentity::load_or_create(
                    &data.join("server.key"),
                )
                .map_err(|err| err.to_string())?;
                println!("{}", identity.record.id);
                println!("{}", hex_encode(&identity.record.verifying_key));
                println!("{}", hex_encode(&identity.record.wrapping_key));
                Ok(())
            }
        },
        Command::Backup { data, out } => {
            let config = ServerConfig {
                data_dir: data,
                ..ServerConfig::default()
            };
            atlas_server::backup(&config, &out).map_err(|err| err.to_string())
        }
        Command::Migrate { data } => {
            let version = atlas_server::migrate(&data).map_err(|err| err.to_string())?;
            println!("server format {version}");
            Ok(())
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

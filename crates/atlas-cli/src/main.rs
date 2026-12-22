use std::env;
use std::process::ExitCode;

use atlas_repo::{ChangeKind, Repository};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "atlas", about = "Atlas version control")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Init,
    Status,
    Log,
    Diff {
        commit: Option<String>,
    },
    Commit {
        #[arg(short, long)]
        message: String,
    },
    Branch {
        name: Option<String>,
    },
    Checkout {
        branch: String,
    },
    Undo,
    Op {
        #[command(subcommand)]
        command: OpCommand,
    },
}

#[derive(Subcommand)]
enum OpCommand {
    Log,
    Restore { id: i64 },
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    match cli.command {
        Command::Init => {
            let root = env::current_dir().map_err(|err| err.to_string())?;
            Repository::init(&root).map_err(|err| err.to_string())?;
            println!("initialized empty atlas repository");
            Ok(())
        }
        Command::Status => {
            let mut repo = open_repo()?;
            let status = repo.status().map_err(|err| err.to_string())?;
            println!("On branch {}", status.branch);
            match status.head {
                Some(id) => println!("HEAD {id}"),
                None => println!("No commits yet"),
            }
            if status.changes.is_empty() {
                println!("nothing to commit, working tree clean");
            } else {
                for change in status.changes {
                    let kind = match change.kind {
                        ChangeKind::Added => "added",
                        ChangeKind::Deleted => "deleted",
                        ChangeKind::Modified => "modified",
                    };
                    println!("{kind}: {}", change.path);
                }
            }
            Ok(())
        }
        Command::Log => {
            let mut repo = open_repo()?;
            let entries = repo.log().map_err(|err| err.to_string())?;
            if entries.is_empty() {
                println!("no commits yet");
            }
            for entry in entries {
                println!("commit {}", entry.id);
                println!("Date: {}", entry.time);
                println!();
                println!("    {}", entry.message);
                println!();
            }
            Ok(())
        }
        Command::Diff { commit } => {
            let mut repo = open_repo()?;
            let diff = repo
                .diff(commit.as_deref())
                .map_err(|err| err.to_string())?;
            print!("{diff}");
            Ok(())
        }
        Command::Commit { message } => {
            let mut repo = open_repo()?;
            let id = repo.commit(&message).map_err(|err| err.to_string())?;
            println!("committed {id}");
            Ok(())
        }
        Command::Branch { name } => {
            let mut repo = open_repo()?;
            if let Some(name) = name {
                repo.create_branch(&name).map_err(|err| err.to_string())?;
                println!("created branch {name}");
            } else {
                for branch in repo.branches().map_err(|err| err.to_string())? {
                    let marker = if branch.current { "*" } else { " " };
                    match branch.target {
                        Some(id) => println!("{marker} {} {id}", branch.name),
                        None => println!("{marker} {}", branch.name),
                    }
                }
            }
            Ok(())
        }
        Command::Checkout { branch } => {
            let mut repo = open_repo()?;
            repo.checkout(&branch).map_err(|err| err.to_string())?;
            println!("switched to branch {branch}");
            Ok(())
        }
        Command::Undo => {
            let mut repo = open_repo()?;
            let id = repo.undo().map_err(|err| err.to_string())?;
            println!("restored operation {id}");
            Ok(())
        }
        Command::Op { command } => {
            let mut repo = open_repo()?;
            match command {
                OpCommand::Log => {
                    for op in repo.op_log().map_err(|err| err.to_string())? {
                        let marker = if op.current { "*" } else { " " };
                        println!("{marker} {} {}", op.id, op.command);
                    }
                    Ok(())
                }
                OpCommand::Restore { id } => {
                    let restored = repo.op_restore(id).map_err(|err| err.to_string())?;
                    println!("restored operation {restored}");
                    Ok(())
                }
            }
        }
    }
}

fn open_repo() -> Result<Repository, String> {
    let cwd = env::current_dir().map_err(|err| err.to_string())?;
    let root = Repository::discover(&cwd).map_err(|err| err.to_string())?;
    Repository::open(&root).map_err(|err| err.to_string())
}

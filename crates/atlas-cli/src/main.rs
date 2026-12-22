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
        #[arg(long)]
        scope: Option<String>,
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
    Verify {
        #[arg(long)]
        deep: bool,
    },
    Scope {
        #[command(subcommand)]
        command: ScopeCommand,
    },
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    Principal {
        #[command(subcommand)]
        command: PrincipalCommand,
    },
    View {
        #[arg(long = "as")]
        principal: String,
        #[command(subcommand)]
        command: ViewCommand,
    },
}

#[derive(Subcommand)]
enum OpCommand {
    Log,
    Restore { id: i64 },
}

#[derive(Subcommand)]
enum ScopeCommand {
    List,
    Create {
        label: String,
    },
    Grant {
        scope: String,
        #[arg(long)]
        principal: String,
    },
}

#[derive(Subcommand)]
enum PolicyCommand {
    Check,
    Explain { path: String },
}

#[derive(Subcommand)]
enum PrincipalCommand {
    Add,
    List,
}

#[derive(Subcommand)]
enum ViewCommand {
    Status,
    Log,
    Diff { commit: Option<String> },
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
        Command::Status => print_status(&mut open_repo()?),
        Command::Log => print_log(&mut open_repo()?),
        Command::Diff { commit } => print_diff(&mut open_repo()?, commit.as_deref()),
        Command::Commit { message, scope } => {
            let mut repo = open_repo()?;
            let id = repo
                .commit_with_scope(&message, scope.as_deref())
                .map_err(|err| err.to_string())?;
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
        Command::Verify { deep } => {
            let repo = open_repo()?;
            let report = repo.verify(deep).map_err(|err| err.to_string())?;
            println!(
                "verified {} commits, opened {} layers",
                report.commits, report.layers_opened
            );
            Ok(())
        }
        Command::Scope { command } => {
            let mut repo = open_repo()?;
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
                ScopeCommand::Grant { scope, principal } => {
                    repo.grant_scope(&scope, &principal)
                        .map_err(|err| err.to_string())?;
                    println!("granted {scope} to {principal}");
                    Ok(())
                }
            }
        }
        Command::Policy { command } => {
            let repo = open_repo()?;
            match command {
                PolicyCommand::Check => {
                    repo.policy_check().map_err(|err| err.to_string())?;
                    println!("policy ok");
                    Ok(())
                }
                PolicyCommand::Explain { path } => {
                    println!(
                        "{}",
                        repo.policy_explain(&path).map_err(|err| err.to_string())?
                    );
                    Ok(())
                }
            }
        }
        Command::Principal { command } => {
            let mut repo = open_repo()?;
            match command {
                PrincipalCommand::Add => {
                    let id = repo.add_principal().map_err(|err| err.to_string())?;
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
        Command::View { principal, command } => {
            let mut repo = open_repo()?;
            repo.use_principal(&principal)
                .map_err(|err| err.to_string())?;
            match command {
                ViewCommand::Status => print_status(&mut repo),
                ViewCommand::Log => print_log(&mut repo),
                ViewCommand::Diff { commit } => print_diff(&mut repo, commit.as_deref()),
            }
        }
    }
}

fn print_status(repo: &mut Repository) -> Result<(), String> {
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

fn print_log(repo: &mut Repository) -> Result<(), String> {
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

fn print_diff(repo: &mut Repository, commit: Option<&str>) -> Result<(), String> {
    let diff = repo.diff(commit).map_err(|err| err.to_string())?;
    print!("{diff}");
    Ok(())
}

fn open_repo() -> Result<Repository, String> {
    let cwd = env::current_dir().map_err(|err| err.to_string())?;
    let root = Repository::discover(&cwd).map_err(|err| err.to_string())?;
    Repository::open(&root).map_err(|err| err.to_string())
}

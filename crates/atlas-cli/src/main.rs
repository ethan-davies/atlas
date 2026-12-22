mod cmd;
mod print;

use std::env;
use std::process::ExitCode;

use atlas_repo::Repository;
use clap::{Parser, Subcommand};
use cmd::git::GitCommand;
use cmd::group::GroupCommand;
use cmd::pr::PullCommand;
use cmd::principal::PrincipalCommand;
use cmd::remote::RemoteCommand;
use cmd::scope::ScopeCommand;
use cmd::secrets::SecretsCommand;
use cmd::token::TokenCommand;
use print::{print_bisect, print_blame, print_diff, print_log, print_status};

#[derive(Parser)]
#[command(name = "atlas", about = "Atlas version control")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Init,
    Clone {
        url: String,
        dir: Option<String>,
        #[arg(long)]
        identity: Option<String>,
    },
    Status,
    Log {
        path: Option<String>,
    },
    Diff {
        commit: Option<String>,
    },
    Commit {
        #[arg(short, long)]
        message: String,
        #[arg(long)]
        scope: Option<String>,
    },
    Amend {
        #[arg(short, long)]
        message: Option<String>,
    },
    Mv {
        from: String,
        to: String,
    },
    Branch {
        name: Option<String>,
        #[arg(long)]
        visibility: Option<String>,
        #[arg(long)]
        protect: bool,
        #[arg(long)]
        fast_forward_only: bool,
    },
    Checkout {
        branch: String,
    },
    Merge {
        other: String,
    },
    Rebase {
        upstream: String,
    },
    Resolve {
        path: Option<String>,
    },
    Blame {
        path: String,
    },
    Bisect {
        #[command(subcommand)]
        command: BisectCommand,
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
    Group {
        #[command(subcommand)]
        command: GroupCommand,
    },
    Remote {
        #[command(subcommand)]
        command: RemoteCommand,
    },
    Fetch {
        remote: Option<String>,
    },
    Push {
        remote: Option<String>,
    },
    Secrets {
        #[command(subcommand)]
        command: SecretsCommand,
    },
    Run {
        #[arg(long)]
        secrets: String,
        #[arg(last = true)]
        command: Vec<String>,
    },
    View {
        #[arg(long = "as")]
        principal: String,
        #[command(subcommand)]
        command: ViewCommand,
    },
    Git {
        #[command(subcommand)]
        command: GitCommand,
    },
    Token {
        #[command(subcommand)]
        command: TokenCommand,
    },
    Pr {
        #[command(subcommand)]
        command: PullCommand,
    },
}

#[derive(Subcommand)]
enum BisectCommand {
    Start,
    Bad { commit: Option<String> },
    Good { commit: Option<String> },
    Reset,
}

#[derive(Subcommand)]
enum OpCommand {
    Log,
    Restore { id: i64 },
}

#[derive(Subcommand)]
enum PolicyCommand {
    Check,
    Explain { path: String },
}

#[derive(Subcommand)]
enum ViewCommand {
    Status,
    Log { path: Option<String> },
    Diff { commit: Option<String> },
    Blame { path: String },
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
        Command::Clone { url, dir, identity } => {
            let dest = match dir {
                Some(dir) => std::path::PathBuf::from(dir),
                None => env::current_dir().map_err(|err| err.to_string())?,
            };
            let (_repo, principal) = Repository::clone_repo(&url, &dest, identity.as_deref())
                .map_err(|err| err.to_string())?;
            println!("cloned into {}", dest.display());
            println!("principal {principal}");
            Ok(())
        }
        Command::Status => print_status(&mut open_repo()?),
        Command::Log { path } => print_log(&mut open_repo()?, path.as_deref()),
        Command::Diff { commit } => print_diff(&mut open_repo()?, commit.as_deref()),
        Command::Commit { message, scope } => {
            let mut repo = open_repo()?;
            let id = repo
                .commit_with_scope(&message, scope.as_deref())
                .map_err(|err| err.to_string())?;
            println!("committed {id}");
            Ok(())
        }
        Command::Amend { message } => {
            let mut repo = open_repo()?;
            let id = repo
                .amend(message.as_deref())
                .map_err(|err| err.to_string())?;
            println!("amended {id}");
            Ok(())
        }
        Command::Mv { from, to } => {
            let mut repo = open_repo()?;
            repo.mv(&from, &to).map_err(|err| err.to_string())?;
            println!("renamed {from} -> {to}");
            Ok(())
        }
        Command::Branch {
            name,
            visibility,
            protect,
            fast_forward_only,
        } => {
            let mut repo = open_repo()?;
            if let Some(name) = name {
                if repo.has_branch(&name).map_err(|err| err.to_string())? {
                    repo.set_branch_meta(&name, visibility.as_deref(), protect, fast_forward_only)
                        .map_err(|err| err.to_string())?;
                    println!("updated branch {name}");
                } else {
                    repo.create_branch(&name).map_err(|err| err.to_string())?;
                    if visibility.is_some() || protect || fast_forward_only {
                        repo.set_branch_meta(
                            &name,
                            visibility.as_deref(),
                            protect,
                            fast_forward_only,
                        )
                        .map_err(|err| err.to_string())?;
                    }
                    println!("created branch {name}");
                }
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
        Command::Merge { other } => {
            let mut repo = open_repo()?;
            let id = repo.merge(&other).map_err(|err| err.to_string())?;
            println!("merged {other} as {id}");
            Ok(())
        }
        Command::Rebase { upstream } => {
            let mut repo = open_repo()?;
            let id = repo.rebase(&upstream).map_err(|err| err.to_string())?;
            println!("rebased onto {upstream} as {id}");
            Ok(())
        }
        Command::Resolve { path } => {
            let mut repo = open_repo()?;
            let conflicts = repo
                .resolve(path.as_deref())
                .map_err(|err| err.to_string())?;
            if path.is_none() {
                if conflicts.is_empty() {
                    println!("no conflicts");
                } else {
                    for conflict in conflicts {
                        println!("{conflict}");
                    }
                }
            } else {
                println!("resolved");
            }
            Ok(())
        }
        Command::Blame { path } => {
            let mut repo = open_repo()?;
            let lines = repo.blame(&path).map_err(|err| err.to_string())?;
            print_blame(&lines);
            Ok(())
        }
        Command::Bisect { command } => {
            let mut repo = open_repo()?;
            match command {
                BisectCommand::Start => {
                    print_bisect(&repo.bisect_start().map_err(|err| err.to_string())?);
                }
                BisectCommand::Bad { commit } => {
                    print_bisect(
                        &repo
                            .bisect_bad(commit.as_deref())
                            .map_err(|err| err.to_string())?,
                    );
                }
                BisectCommand::Good { commit } => {
                    print_bisect(
                        &repo
                            .bisect_good(commit.as_deref())
                            .map_err(|err| err.to_string())?,
                    );
                }
                BisectCommand::Reset => {
                    repo.bisect_reset().map_err(|err| err.to_string())?;
                    println!("bisect reset");
                }
            }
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
            cmd::scope::run(&mut repo, command)
        }
        Command::Secrets { command } => {
            let mut repo = open_repo()?;
            cmd::secrets::run(&mut repo, command)
        }
        Command::Run { secrets, command } => {
            let repo = open_repo()?;
            let code = cmd::secrets::run_command(&repo, &secrets, &command)?;
            if code == 0 {
                Ok(())
            } else {
                Err(format!("command exited with status {code}"))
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
            cmd::principal::run(&mut repo, command)
        }
        Command::Group { command } => {
            let mut repo = open_repo()?;
            cmd::group::run(&mut repo, command)
        }
        Command::Remote { command } => {
            let mut repo = open_repo()?;
            cmd::remote::run(&mut repo, command)
        }
        Command::Fetch { remote } => {
            let mut repo = open_repo()?;
            repo.fetch(remote.as_deref())
                .map_err(|err| err.to_string())?;
            println!("fetched");
            Ok(())
        }
        Command::Push { remote } => {
            let mut repo = open_repo()?;
            repo.push(remote.as_deref())
                .map_err(|err| err.to_string())?;
            println!("pushed");
            Ok(())
        }
        Command::Token { command } => {
            let repo = open_repo()?;
            cmd::token::run(&repo, command)
        }
        Command::Pr { command } => {
            let mut repo = open_repo()?;
            cmd::pr::run(&mut repo, command)
        }
        Command::Git { command } => {
            let cwd = env::current_dir().map_err(|err| err.to_string())?;
            let mut repo = match &command {
                GitCommand::Import { .. } => match Repository::discover(&cwd) {
                    Ok(root) => Repository::open(&root).map_err(|err| err.to_string())?,
                    Err(_) => Repository::init(&cwd).map_err(|err| err.to_string())?,
                },
                GitCommand::Export { .. } => open_repo()?,
            };
            cmd::git::run(&mut repo, command)
        }
        Command::View { principal, command } => {
            let mut repo = open_repo()?;
            repo.use_principal(&principal)
                .map_err(|err| err.to_string())?;
            match command {
                ViewCommand::Status => print_status(&mut repo),
                ViewCommand::Log { path } => print_log(&mut repo, path.as_deref()),
                ViewCommand::Diff { commit } => print_diff(&mut repo, commit.as_deref()),
                ViewCommand::Blame { path } => {
                    let lines = repo.blame(&path).map_err(|err| err.to_string())?;
                    print_blame(&lines);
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

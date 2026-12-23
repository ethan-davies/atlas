use clap::{Parser, Subcommand};

use crate::cmd::git::GitCommand;
use crate::cmd::group::GroupCommand;
use crate::cmd::pr::PullCommand;
use crate::cmd::principal::PrincipalCommand;
use crate::cmd::remote::RemoteCommand;
use crate::cmd::scope::ScopeCommand;
use crate::cmd::secrets::SecretsCommand;
use crate::cmd::token::TokenCommand;
use crate::cmd::workspace::WorkspaceCommand;

#[derive(Parser)]
#[command(name = "atlas", about = "Atlas version control")]
pub struct Cli {
    #[arg(long, global = true)]
    pub json: bool,
    #[arg(long = "capability", global = true)]
    pub capability: Option<String>,
    #[arg(long, global = true)]
    pub agent: Option<String>,
    #[arg(long, global = true)]
    pub model: Option<String>,
    #[arg(long, global = true)]
    pub session: Option<String>,
    #[arg(long = "tool-calls-digest", global = true)]
    pub tool_calls_digest: Option<String>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    Init,
    Migrate,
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
    Workspace {
        #[command(subcommand)]
        command: WorkspaceCommand,
    },
}

#[derive(Subcommand)]
pub enum BisectCommand {
    Start,
    Bad { commit: Option<String> },
    Good { commit: Option<String> },
    Reset,
}

#[derive(Subcommand)]
pub enum OpCommand {
    Log,
    Restore { id: i64 },
}

#[derive(Subcommand)]
pub enum PolicyCommand {
    Check,
    Explain { path: String },
}

#[derive(Subcommand)]
pub enum ViewCommand {
    Status,
    Log { path: Option<String> },
    Diff { commit: Option<String> },
    Blame { path: String },
}

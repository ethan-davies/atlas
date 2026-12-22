use atlas_repo::{PullCreate, Repository};
use clap::Subcommand;
use serde_json::json;

#[derive(Subcommand)]
pub enum PullCommand {
    Create {
        #[arg(long)]
        source: String,
        #[arg(long, default_value = "main")]
        target: String,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long)]
        publish_on_merge: bool,
    },
    List,
    Show {
        id: String,
    },
    Comment {
        id: String,
        #[arg(short, long)]
        message: String,
        #[arg(long)]
        scope: Option<String>,
    },
    Review {
        id: String,
        #[arg(long)]
        approve: bool,
        #[arg(long)]
        request_changes: bool,
        #[arg(short, long, default_value = "")]
        message: String,
        #[arg(long)]
        scope: Option<String>,
    },
    Merge {
        id: String,
        #[arg(long)]
        publish: bool,
    },
}

pub fn run(repo: &mut Repository, command: PullCommand, json_mode: bool) -> Result<(), String> {
    match command {
        PullCommand::Create {
            source,
            target,
            title,
            description,
            scope,
            publish_on_merge,
        } => {
            let id = repo
                .pull_create(PullCreate {
                    source: &source,
                    target: &target,
                    title: &title,
                    description: &description,
                    scope: scope.as_deref(),
                    publish_on_merge,
                })
                .map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({"ok": true, "command": "pr.create", "id": id.to_string()}),
                || println!("created pull request {id}"),
            );
            Ok(())
        }
        PullCommand::List => {
            let pulls = repo.pull_list().map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({
                    "ok": true,
                    "command": "pr.list",
                    "pulls": pulls.iter().map(|pull| json!({
                        "id": pull.id.to_string(),
                        "status": status_name(pull.status),
                        "source": pull.source,
                        "target": pull.target,
                        "title": pull.title,
                    })).collect::<Vec<_>>(),
                }),
                || {
                    for pull in &pulls {
                        println!(
                            "{} {} {} -> {} {}",
                            pull.id,
                            status_name(pull.status),
                            pull.source,
                            pull.target,
                            pull.title
                        );
                    }
                },
            );
            Ok(())
        }
        PullCommand::Show { id } => {
            let pull = repo.pull_show(&id).map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({
                    "ok": true,
                    "command": "pr.show",
                    "id": pull.id.to_string(),
                    "status": status_name(pull.status),
                    "title": pull.title,
                    "scope": pull.scope,
                    "source": pull.source,
                    "target": pull.target,
                    "description": pull.description,
                    "comments": pull.comments.iter().map(|comment| json!({
                        "id": comment.id.to_string(),
                        "kind": kind_name(comment.kind),
                        "body": comment.body,
                    })).collect::<Vec<_>>(),
                }),
                || {
                    println!("{} {}", pull.id, status_name(pull.status));
                    println!("title {}", pull.title);
                    println!("scope {}", pull.scope);
                    println!("source {} -> {}", pull.source, pull.target);
                    if !pull.description.is_empty() {
                        println!("{}", pull.description);
                    }
                    for comment in &pull.comments {
                        println!(
                            "{} {} {}",
                            comment.id,
                            kind_name(comment.kind),
                            comment.body
                        );
                    }
                },
            );
            Ok(())
        }
        PullCommand::Comment { id, message, scope } => {
            let comment = repo
                .pull_comment(&id, &message, scope.as_deref())
                .map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({"ok": true, "command": "pr.comment", "id": comment.to_string()}),
                || println!("commented {comment}"),
            );
            Ok(())
        }
        PullCommand::Review {
            id,
            approve,
            request_changes,
            message,
            scope,
        } => {
            if approve == request_changes {
                return Err("review requires --approve or --request-changes".into());
            }
            let comment = repo
                .pull_review(&id, approve, &message, scope.as_deref())
                .map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({"ok": true, "command": "pr.review", "id": comment.to_string()}),
                || println!("reviewed {comment}"),
            );
            Ok(())
        }
        PullCommand::Merge { id, publish } => {
            let commit = repo
                .pull_merge(&id, publish)
                .map_err(|err| err.to_string())?;
            crate::output::emit(
                json_mode,
                json!({"ok": true, "command": "pr.merge", "id": id, "commit": commit.to_string()}),
                || println!("merged pull request {id} as {commit}"),
            );
            Ok(())
        }
    }
}

fn status_name(status: atlas_core::PullRequestStatus) -> &'static str {
    match status {
        atlas_core::PullRequestStatus::Open => "open",
        atlas_core::PullRequestStatus::Merged => "merged",
        atlas_core::PullRequestStatus::Closed => "closed",
    }
}

fn kind_name(kind: atlas_core::CommentKind) -> &'static str {
    match kind {
        atlas_core::CommentKind::Comment => "comment",
        atlas_core::CommentKind::Approve => "approve",
        atlas_core::CommentKind::RequestChanges => "request-changes",
    }
}

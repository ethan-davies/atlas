use std::env;

use atlas_repo::Repository;
use clap::Parser;
use serde_json::json;

use crate::cli::{BisectCommand, Cli, Command, OpCommand, PolicyCommand, ViewCommand};
use crate::cmd;
use crate::cmd::git::GitCommand;
use crate::output::{
    bisect_json, blame_json, emit, log_json, ok, print_bisect, print_blame, print_log,
    print_status, status_json,
};
use crate::session::{SessionOpts, open_at, open_repo};

pub fn run() -> Result<(), String> {
    let cli = Cli::parse();
    let opts = SessionOpts {
        json: cli.json,
        capability: cli.capability,
        agent: cli.agent,
        model: cli.model,
        session: cli.session,
        tool_calls_digest: cli.tool_calls_digest,
    };
    let json_mode = opts.json;
    match cli.command {
        Command::Init => {
            let root = env::current_dir().map_err(|err| err.to_string())?;
            Repository::init(&root).map_err(|err| err.to_string())?;
            ok(json_mode, "init", "initialized empty atlas repository");
            Ok(())
        }
        Command::Migrate => {
            let cwd = env::current_dir().map_err(|err| err.to_string())?;
            let root = Repository::discover(&cwd).map_err(|err| err.to_string())?;
            let report = atlas_repo::migrate_repository(&root.join(".atlas"))
                .map_err(|err| err.to_string())?;
            emit(
                json_mode,
                json!({
                    "ok": true,
                    "command": "migrate",
                    "disk_format": report.disk_format,
                    "index_schema": report.index_schema,
                    "wrote_format": report.wrote_format,
                }),
                || {
                    println!(
                        "repository format {}, index schema {}",
                        report.disk_format, report.index_schema
                    );
                },
            );
            Ok(())
        }
        Command::Clone { url, dir, identity } => {
            let dest = match dir {
                Some(dir) => std::path::PathBuf::from(dir),
                None => env::current_dir().map_err(|err| err.to_string())?,
            };
            let (_repo, principal) = Repository::clone_repo(&url, &dest, identity.as_deref())
                .map_err(|err| err.to_string())?;
            emit(
                json_mode,
                json!({
                    "ok": true,
                    "command": "clone",
                    "path": dest.display().to_string(),
                    "principal": principal.to_string(),
                }),
                || {
                    println!("cloned into {}", dest.display());
                    println!("principal {principal}");
                },
            );
            Ok(())
        }
        Command::Status => {
            let mut repo = open_repo(&opts)?;
            let status = repo.status().map_err(|err| err.to_string())?;
            emit(json_mode, status_json(&status), || print_status(&status));
            Ok(())
        }
        Command::Log { path } => {
            let mut repo = open_repo(&opts)?;
            let entries = repo
                .log_path(path.as_deref())
                .map_err(|err| err.to_string())?;
            emit(json_mode, log_json(&entries), || print_log(&entries));
            Ok(())
        }
        Command::Diff { commit } => {
            let mut repo = open_repo(&opts)?;
            let diff = repo
                .diff(commit.as_deref())
                .map_err(|err| err.to_string())?;
            emit(
                json_mode,
                json!({"ok": true, "command": "diff", "diff": diff}),
                || print!("{diff}"),
            );
            Ok(())
        }
        Command::Commit { message, scope } => {
            let mut repo = open_repo(&opts)?;
            let id = repo
                .commit_with_scope(&message, scope.as_deref())
                .map_err(|err| err.to_string())?;
            emit(
                json_mode,
                json!({"ok": true, "command": "commit", "id": id.to_string()}),
                || println!("committed {id}"),
            );
            Ok(())
        }
        Command::Amend { message } => {
            let mut repo = open_repo(&opts)?;
            let id = repo
                .amend(message.as_deref())
                .map_err(|err| err.to_string())?;
            emit(
                json_mode,
                json!({"ok": true, "command": "amend", "id": id.to_string()}),
                || println!("amended {id}"),
            );
            Ok(())
        }
        Command::Mv { from, to } => {
            let mut repo = open_repo(&opts)?;
            repo.mv(&from, &to).map_err(|err| err.to_string())?;
            ok(json_mode, "mv", format!("renamed {from} -> {to}"));
            Ok(())
        }
        Command::Branch {
            name,
            visibility,
            protect,
            fast_forward_only,
        } => {
            let mut repo = open_repo(&opts)?;
            if let Some(name) = name {
                if repo.has_branch(&name).map_err(|err| err.to_string())? {
                    repo.set_branch_meta(&name, visibility.as_deref(), protect, fast_forward_only)
                        .map_err(|err| err.to_string())?;
                    ok(json_mode, "branch", format!("updated branch {name}"));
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
                    ok(json_mode, "branch", format!("created branch {name}"));
                }
            } else {
                let branches = repo.branches().map_err(|err| err.to_string())?;
                emit(
                    json_mode,
                    json!({
                        "ok": true,
                        "command": "branch",
                        "branches": branches.iter().map(|branch| json!({
                            "name": branch.name,
                            "current": branch.current,
                            "target": branch.target.map(|id| id.to_string()),
                        })).collect::<Vec<_>>(),
                    }),
                    || {
                        for branch in &branches {
                            let marker = if branch.current { "*" } else { " " };
                            match branch.target {
                                Some(id) => println!("{marker} {} {id}", branch.name),
                                None => println!("{marker} {}", branch.name),
                            }
                        }
                    },
                );
            }
            Ok(())
        }
        Command::Checkout { branch } => {
            let mut repo = open_repo(&opts)?;
            repo.checkout(&branch).map_err(|err| err.to_string())?;
            ok(
                json_mode,
                "checkout",
                format!("switched to branch {branch}"),
            );
            Ok(())
        }
        Command::Merge { other } => {
            let mut repo = open_repo(&opts)?;
            let id = repo.merge(&other).map_err(|err| err.to_string())?;
            emit(
                json_mode,
                json!({"ok": true, "command": "merge", "id": id.to_string(), "other": other}),
                || println!("merged {other} as {id}"),
            );
            Ok(())
        }
        Command::Rebase { upstream } => {
            let mut repo = open_repo(&opts)?;
            let id = repo.rebase(&upstream).map_err(|err| err.to_string())?;
            emit(
                json_mode,
                json!({"ok": true, "command": "rebase", "id": id.to_string(), "upstream": upstream}),
                || println!("rebased onto {upstream} as {id}"),
            );
            Ok(())
        }
        Command::Resolve { path } => {
            let mut repo = open_repo(&opts)?;
            let conflicts = repo
                .resolve(path.as_deref())
                .map_err(|err| err.to_string())?;
            emit(
                json_mode,
                json!({"ok": true, "command": "resolve", "conflicts": conflicts}),
                || {
                    if path.is_none() {
                        if conflicts.is_empty() {
                            println!("no conflicts");
                        } else {
                            for conflict in &conflicts {
                                println!("{conflict}");
                            }
                        }
                    } else {
                        println!("resolved");
                    }
                },
            );
            Ok(())
        }
        Command::Blame { path } => {
            let mut repo = open_repo(&opts)?;
            let lines = repo.blame(&path).map_err(|err| err.to_string())?;
            emit(json_mode, blame_json(&lines), || print_blame(&lines));
            Ok(())
        }
        Command::Bisect { command } => {
            let mut repo = open_repo(&opts)?;
            match command {
                BisectCommand::Start => {
                    let status = repo.bisect_start().map_err(|err| err.to_string())?;
                    emit(json_mode, bisect_json(&status), || print_bisect(&status));
                }
                BisectCommand::Bad { commit } => {
                    let status = repo
                        .bisect_bad(commit.as_deref())
                        .map_err(|err| err.to_string())?;
                    emit(json_mode, bisect_json(&status), || print_bisect(&status));
                }
                BisectCommand::Good { commit } => {
                    let status = repo
                        .bisect_good(commit.as_deref())
                        .map_err(|err| err.to_string())?;
                    emit(json_mode, bisect_json(&status), || print_bisect(&status));
                }
                BisectCommand::Reset => {
                    repo.bisect_reset().map_err(|err| err.to_string())?;
                    ok(json_mode, "bisect.reset", "bisect reset");
                }
            }
            Ok(())
        }
        Command::Undo => {
            let mut repo = open_repo(&opts)?;
            let id = repo.undo().map_err(|err| err.to_string())?;
            emit(
                json_mode,
                json!({"ok": true, "command": "undo", "id": id}),
                || println!("restored operation {id}"),
            );
            Ok(())
        }
        Command::Op { command } => {
            let mut repo = open_repo(&opts)?;
            match command {
                OpCommand::Log => {
                    let ops = repo.op_log().map_err(|err| err.to_string())?;
                    emit(
                        json_mode,
                        json!({
                            "ok": true,
                            "command": "op.log",
                            "operations": ops.iter().map(|op| json!({
                                "id": op.id,
                                "command": op.command,
                                "current": op.current,
                            })).collect::<Vec<_>>(),
                        }),
                        || {
                            for op in &ops {
                                let marker = if op.current { "*" } else { " " };
                                println!("{marker} {} {}", op.id, op.command);
                            }
                        },
                    );
                    Ok(())
                }
                OpCommand::Restore { id } => {
                    let restored = repo.op_restore(id).map_err(|err| err.to_string())?;
                    emit(
                        json_mode,
                        json!({"ok": true, "command": "op.restore", "id": restored}),
                        || println!("restored operation {restored}"),
                    );
                    Ok(())
                }
            }
        }
        Command::Verify { deep } => {
            let repo = open_repo(&opts)?;
            let report = repo.verify(deep).map_err(|err| err.to_string())?;
            emit(
                json_mode,
                json!({
                    "ok": true,
                    "command": "verify",
                    "commits": report.commits,
                    "layers_opened": report.layers_opened,
                }),
                || {
                    println!(
                        "verified {} commits, opened {} layers",
                        report.commits, report.layers_opened
                    );
                },
            );
            Ok(())
        }
        Command::Scope { command } => {
            let mut repo = open_repo(&opts)?;
            cmd::scope::run(&mut repo, command, json_mode)
        }
        Command::Secrets { command } => {
            let mut repo = open_repo(&opts)?;
            cmd::secrets::run(&mut repo, command, json_mode)
        }
        Command::Run { secrets, command } => {
            let repo = open_repo(&opts)?;
            let code = cmd::secrets::run_command(&repo, &secrets, &command)?;
            if json_mode {
                println!(
                    "{}",
                    json!({"ok": code == 0, "command": "run", "status": code})
                );
            }
            if code == 0 {
                Ok(())
            } else {
                Err(format!("command exited with status {code}"))
            }
        }
        Command::Policy { command } => {
            let repo = open_repo(&opts)?;
            match command {
                PolicyCommand::Check => {
                    repo.policy_check().map_err(|err| err.to_string())?;
                    ok(json_mode, "policy.check", "policy ok");
                    Ok(())
                }
                PolicyCommand::Explain { path } => {
                    let explanation = repo.policy_explain(&path).map_err(|err| err.to_string())?;
                    emit(
                        json_mode,
                        json!({"ok": true, "command": "policy.explain", "path": path, "scope": explanation}),
                        || println!("{explanation}"),
                    );
                    Ok(())
                }
            }
        }
        Command::Principal { command } => {
            let mut repo = open_repo(&opts)?;
            cmd::principal::run(&mut repo, command, json_mode)
        }
        Command::Group { command } => {
            let mut repo = open_repo(&opts)?;
            cmd::group::run(&mut repo, command, json_mode)
        }
        Command::Remote { command } => {
            let mut repo = open_repo(&opts)?;
            cmd::remote::run(&mut repo, command, json_mode)
        }
        Command::Fetch { remote } => {
            let mut repo = open_repo(&opts)?;
            repo.fetch(remote.as_deref())
                .map_err(|err| err.to_string())?;
            ok(json_mode, "fetch", "fetched");
            Ok(())
        }
        Command::Push { remote } => {
            let mut repo = open_repo(&opts)?;
            repo.push(remote.as_deref())
                .map_err(|err| err.to_string())?;
            ok(json_mode, "push", "pushed");
            Ok(())
        }
        Command::Token { command } => {
            let repo = open_repo(&opts)?;
            cmd::token::run(&repo, command, json_mode)
        }
        Command::Pr { command } => {
            let mut repo = open_repo(&opts)?;
            cmd::pr::run(&mut repo, command, json_mode)
        }
        Command::Workspace { command } => {
            let mut repo = open_repo(&opts)?;
            cmd::workspace::run(&mut repo, command, json_mode)
        }
        Command::Git { command } => {
            let cwd = env::current_dir().map_err(|err| err.to_string())?;
            let mut repo = match &command {
                GitCommand::Import { .. } => match Repository::discover(&cwd) {
                    Ok(root) => open_at(&opts, &root)?,
                    Err(_) => Repository::init(&cwd).map_err(|err| err.to_string())?,
                },
                GitCommand::Export { .. } => open_repo(&opts)?,
            };
            cmd::git::run(&mut repo, command, json_mode)
        }
        Command::View { principal, command } => {
            let mut repo = open_repo(&opts)?;
            repo.use_principal(&principal)
                .map_err(|err| err.to_string())?;
            match command {
                ViewCommand::Status => {
                    let status = repo.status().map_err(|err| err.to_string())?;
                    emit(json_mode, status_json(&status), || print_status(&status));
                    Ok(())
                }
                ViewCommand::Log { path } => {
                    let entries = repo
                        .log_path(path.as_deref())
                        .map_err(|err| err.to_string())?;
                    emit(json_mode, log_json(&entries), || print_log(&entries));
                    Ok(())
                }
                ViewCommand::Diff { commit } => {
                    let diff = repo
                        .diff(commit.as_deref())
                        .map_err(|err| err.to_string())?;
                    emit(
                        json_mode,
                        json!({"ok": true, "command": "diff", "diff": diff}),
                        || print!("{diff}"),
                    );
                    Ok(())
                }
                ViewCommand::Blame { path } => {
                    let lines = repo.blame(&path).map_err(|err| err.to_string())?;
                    emit(json_mode, blame_json(&lines), || print_blame(&lines));
                    Ok(())
                }
            }
        }
    }
}

use atlas_repo::{BisectStatus, BlameLine, ChangeKind, LogEntry, Status};
use serde_json::{Value, json};

pub fn ok(json_mode: bool, command: &str, human: impl AsRef<str>) {
    let human = human.as_ref().to_string();
    emit(json_mode, json!({"ok": true, "command": command}), || {
        println!("{human}")
    });
}

pub fn emit(json_mode: bool, value: Value, human: impl FnOnce()) {
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string())
        );
    } else {
        human();
    }
}

pub fn status_json(status: &Status) -> Value {
    json!({
        "ok": true,
        "command": "status",
        "branch": status.branch,
        "head": status.head.map(|id| id.to_string()),
        "conflicts": status.conflicts,
        "changes": status.changes.iter().map(change_json).collect::<Vec<_>>(),
    })
}

pub fn print_status(status: &Status) {
    println!("On branch {}", status.branch);
    match status.head {
        Some(id) => println!("HEAD {id}"),
        None => println!("No commits yet"),
    }
    if !status.conflicts.is_empty() {
        println!("conflicts:");
        for path in &status.conflicts {
            println!("  {path}");
        }
    }
    if status.changes.is_empty() {
        println!("nothing to commit, working tree clean");
    } else {
        for change in &status.changes {
            match &change.kind {
                ChangeKind::Added => println!("added: {}", change.path),
                ChangeKind::Deleted => println!("deleted: {}", change.path),
                ChangeKind::Modified => println!("modified: {}", change.path),
                ChangeKind::Renamed { from } => {
                    println!("renamed: {from} -> {}", change.path)
                }
            }
        }
    }
}

pub fn log_json(entries: &[LogEntry]) -> Value {
    json!({
        "ok": true,
        "command": "log",
        "commits": entries.iter().map(log_entry_json).collect::<Vec<_>>(),
    })
}

pub fn print_log(entries: &[LogEntry]) {
    if entries.is_empty() {
        println!("no commits yet");
    }
    for entry in entries {
        println!("commit {}", entry.id);
        println!("Change: {}", entry.change_id);
        println!("Date: {}", entry.time);
        println!();
        println!("    {}", entry.message);
        println!();
    }
}

pub fn blame_json(lines: &[BlameLine]) -> Value {
    json!({
        "ok": true,
        "command": "blame",
        "lines": lines.iter().map(|line| json!({
            "commit": line.commit.to_string(),
            "change_id": line.change_id.to_string(),
            "line": line.line,
            "text": line.text,
        })).collect::<Vec<_>>(),
    })
}

pub fn print_blame(lines: &[BlameLine]) {
    for line in lines {
        println!("{} {:>4} {}", line.commit, line.line, line.text.trim_end());
    }
}

pub fn bisect_json(status: &BisectStatus) -> Value {
    json!({
        "ok": true,
        "command": "bisect",
        "current": status.current.map(|id| id.to_string()),
        "remaining": status.remaining,
        "warning": status.warning,
    })
}

pub fn print_bisect(status: &BisectStatus) {
    if let Some(warning) = &status.warning {
        eprintln!("warning: {warning}");
    }
    match status.current {
        Some(id) => println!("bisecting at {id} ({} candidates)", status.remaining),
        None => println!("bisect ready"),
    }
}

fn change_json(change: &atlas_repo::PathChange) -> Value {
    match &change.kind {
        ChangeKind::Added => json!({"path": change.path, "kind": "added"}),
        ChangeKind::Deleted => json!({"path": change.path, "kind": "deleted"}),
        ChangeKind::Modified => json!({"path": change.path, "kind": "modified"}),
        ChangeKind::Renamed { from } => {
            json!({"path": change.path, "kind": "renamed", "from": from})
        }
    }
}

fn log_entry_json(entry: &LogEntry) -> Value {
    json!({
        "id": entry.id.to_string(),
        "change_id": entry.change_id.to_string(),
        "time": entry.time,
        "message": entry.message,
        "provenance": entry.provenance.as_ref().map(|item| json!({
            "agent": item.agent,
            "model": item.model,
            "session": item.session,
            "tool_calls_digest": item.tool_calls_digest.as_ref().map(hex::encode),
        })),
    })
}

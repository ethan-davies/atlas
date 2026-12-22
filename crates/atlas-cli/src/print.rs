use atlas_repo::{BisectStatus, BlameLine, ChangeKind, Repository};

pub fn print_status(repo: &mut Repository) -> Result<(), String> {
    let status = repo.status().map_err(|err| err.to_string())?;
    println!("On branch {}", status.branch);
    match status.head {
        Some(id) => println!("HEAD {id}"),
        None => println!("No commits yet"),
    }
    if !status.conflicts.is_empty() {
        println!("conflicts:");
        for path in status.conflicts {
            println!("  {path}");
        }
    }
    if status.changes.is_empty() {
        println!("nothing to commit, working tree clean");
    } else {
        for change in status.changes {
            match change.kind {
                ChangeKind::Added => println!("added: {}", change.path),
                ChangeKind::Deleted => println!("deleted: {}", change.path),
                ChangeKind::Modified => println!("modified: {}", change.path),
                ChangeKind::Renamed { from } => {
                    println!("renamed: {from} -> {}", change.path)
                }
            }
        }
    }
    Ok(())
}

pub fn print_log(repo: &mut Repository, path: Option<&str>) -> Result<(), String> {
    let entries = repo.log_path(path).map_err(|err| err.to_string())?;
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
    Ok(())
}

pub fn print_diff(repo: &mut Repository, commit: Option<&str>) -> Result<(), String> {
    let diff = repo.diff(commit).map_err(|err| err.to_string())?;
    print!("{diff}");
    Ok(())
}

pub fn print_blame(lines: &[BlameLine]) {
    for line in lines {
        println!("{} {:>4} {}", line.commit, line.line, line.text.trim_end());
    }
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

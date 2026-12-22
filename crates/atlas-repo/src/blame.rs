use atlas_core::{ChangeId, CommitId, FileId};

use crate::error::Error;
use crate::history::first_parent_chain;
use crate::repo::Repository;
use crate::view::load_commit;

#[derive(Clone, Debug)]
pub struct BlameLine {
    pub commit: CommitId,
    pub change_id: ChangeId,
    pub line: usize,
    pub text: String,
}

pub fn blame_path(
    repo: &Repository,
    commit: CommitId,
    path: &str,
) -> Result<Vec<BlameLine>, Error> {
    let view = repo.view_tree(commit)?;
    let entry = view
        .entries
        .iter()
        .find(|entry| entry.path == path)
        .ok_or_else(|| Error::Message(format!("path {path} is not in this view")))?;
    let file_id = entry.file_id;

    let mut history = first_parent_chain(&repo.store, &repo.access.state, Some(commit))?;
    history.reverse();

    let mut previous_lines: Vec<String> = Vec::new();
    let mut previous_blame: Vec<(CommitId, ChangeId)> = Vec::new();
    for id in history {
        let current = load_commit(&repo.store, &repo.access.state, id)?;
        let current_view = repo.view_tree(id)?;
        let lines = file_lines(repo, &current_view, file_id)?;
        let mapping = match_lines(&previous_lines, &lines);
        let mut blame = vec![(id, current.change_id); lines.len()];
        for (index, source) in mapping.into_iter().enumerate() {
            if let Some(source) = source {
                blame[index] = previous_blame[source];
            }
        }
        previous_lines = lines;
        previous_blame = blame;
    }

    Ok(previous_lines
        .into_iter()
        .zip(previous_blame)
        .enumerate()
        .map(|(index, (text, (commit, change_id)))| BlameLine {
            commit,
            change_id,
            line: index + 1,
            text,
        })
        .collect())
}

fn file_lines(
    repo: &Repository,
    view: &crate::view::ViewTree,
    file_id: FileId,
) -> Result<Vec<String>, Error> {
    let Some(entry) = view.entries.iter().find(|entry| entry.file_id == file_id) else {
        return Ok(Vec::new());
    };
    let bytes = repo.entry_bytes(view, entry)?;
    Ok(split_lines(&bytes))
}

fn split_lines(bytes: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(bytes)
        .split_inclusive('\n')
        .map(ToOwned::to_owned)
        .collect()
}

fn match_lines(before: &[String], after: &[String]) -> Vec<Option<usize>> {
    let rows = before.len();
    let cols = after.len();
    let mut table = vec![vec![0usize; cols + 1]; rows + 1];
    for i in (0..rows).rev() {
        for j in (0..cols).rev() {
            table[i][j] = if before[i] == after[j] {
                table[i + 1][j + 1] + 1
            } else {
                table[i + 1][j].max(table[i][j + 1])
            };
        }
    }
    let mut mapping = vec![None; cols];
    let mut i = 0usize;
    let mut j = 0usize;
    while i < rows && j < cols {
        if before[i] == after[j] {
            mapping[j] = Some(i);
            i += 1;
            j += 1;
        } else if table[i + 1][j] >= table[i][j + 1] {
            i += 1;
        } else {
            j += 1;
        }
    }
    mapping
}

use imara_diff::{Algorithm, Diff, InternedInput};

use crate::is_binary;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MergeOutcome {
    Clean(Option<Vec<u8>>),
    Conflict,
}

#[derive(Clone, Debug)]
struct Hunk {
    start: usize,
    end: usize,
    replacement: Vec<String>,
}

pub fn merge_bytes(
    base: Option<&[u8]>,
    ours: Option<&[u8]>,
    theirs: Option<&[u8]>,
) -> MergeOutcome {
    if ours == theirs {
        return MergeOutcome::Clean(ours.map(ToOwned::to_owned));
    }
    if ours == base {
        return MergeOutcome::Clean(theirs.map(ToOwned::to_owned));
    }
    if theirs == base {
        return MergeOutcome::Clean(ours.map(ToOwned::to_owned));
    }
    match (base, ours, theirs) {
        (_, Some(left), Some(right))
            if !is_binary(left)
                && !is_binary(right)
                && base.is_none_or(|bytes| !is_binary(bytes)) =>
        {
            match merge_text(
                &base.map(bytes_to_text).unwrap_or_default(),
                &bytes_to_text(left),
                &bytes_to_text(right),
            ) {
                Some(text) => MergeOutcome::Clean(Some(text.into_bytes())),
                None => MergeOutcome::Conflict,
            }
        }
        _ => MergeOutcome::Conflict,
    }
}

pub fn merge_text(base: &str, ours: &str, theirs: &str) -> Option<String> {
    if ours == theirs {
        return Some(ours.to_string());
    }
    if ours == base {
        return Some(theirs.to_string());
    }
    if theirs == base {
        return Some(ours.to_string());
    }

    let base_lines = split_lines(base);
    let ours_hunks = hunks(&base_lines, &split_lines(ours));
    let theirs_hunks = hunks(&base_lines, &split_lines(theirs));
    let merged = apply_hunks(&base_lines, &ours_hunks, &theirs_hunks)?;
    Some(join_lines(&merged, ours, theirs, base))
}

fn hunks(base: &[&str], side: &[&str]) -> Vec<Hunk> {
    let base_text = base.concat();
    let side_text = side.concat();
    let input = InternedInput::new(base_text.as_str(), side_text.as_str());
    let diff = Diff::compute(Algorithm::Histogram, &input);
    diff.hunks()
        .map(|hunk| Hunk {
            start: hunk.before.start as usize,
            end: hunk.before.end as usize,
            replacement: side[hunk.after.start as usize..hunk.after.end as usize]
                .iter()
                .map(|line| (*line).to_string())
                .collect(),
        })
        .collect()
}

fn apply_hunks(base: &[&str], ours: &[Hunk], theirs: &[Hunk]) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut oi = 0usize;
    let mut ti = 0usize;

    loop {
        let ours_ins = ours
            .get(oi)
            .filter(|hunk| hunk.start == pos && hunk.start == hunk.end);
        let theirs_ins = theirs
            .get(ti)
            .filter(|hunk| hunk.start == pos && hunk.start == hunk.end);
        let ours_rep = ours
            .get(oi)
            .filter(|hunk| hunk.start == pos && hunk.end > hunk.start);
        let theirs_rep = theirs
            .get(ti)
            .filter(|hunk| hunk.start == pos && hunk.end > hunk.start);

        if (ours_ins.is_some() && theirs_rep.is_some())
            || (theirs_ins.is_some() && ours_rep.is_some())
        {
            return None;
        }

        match (ours_ins, theirs_ins) {
            (Some(left), Some(right)) => {
                if left.replacement != right.replacement {
                    return None;
                }
                out.extend(left.replacement.clone());
                oi += 1;
                ti += 1;
            }
            (Some(left), None) => {
                out.extend(left.replacement.clone());
                oi += 1;
            }
            (None, Some(right)) => {
                out.extend(right.replacement.clone());
                ti += 1;
            }
            (None, None) => {}
        }

        if pos >= base.len() {
            if oi < ours.len() || ti < theirs.len() {
                return None;
            }
            break;
        }

        let ours_rep = ours
            .get(oi)
            .filter(|hunk| hunk.start == pos && hunk.end > hunk.start);
        let theirs_rep = theirs
            .get(ti)
            .filter(|hunk| hunk.start == pos && hunk.end > hunk.start);

        match (ours_rep, theirs_rep) {
            (None, None) => {
                if ours.get(oi).is_some_and(|hunk| hunk.start < pos)
                    || theirs.get(ti).is_some_and(|hunk| hunk.start < pos)
                {
                    return None;
                }
                out.push(base[pos].to_string());
                pos += 1;
            }
            (Some(left), None) => {
                if theirs.get(ti).is_some_and(|hunk| hunk.start < left.end) {
                    return None;
                }
                out.extend(left.replacement.clone());
                pos = left.end;
                oi += 1;
            }
            (None, Some(right)) => {
                if ours.get(oi).is_some_and(|hunk| hunk.start < right.end) {
                    return None;
                }
                out.extend(right.replacement.clone());
                pos = right.end;
                ti += 1;
            }
            (Some(left), Some(right)) => {
                if left.end != right.end || left.replacement != right.replacement {
                    return None;
                }
                out.extend(left.replacement.clone());
                pos = left.end;
                oi += 1;
                ti += 1;
            }
        }
    }
    Some(out)
}

fn split_lines(text: &str) -> Vec<&str> {
    if text.is_empty() {
        Vec::new()
    } else {
        text.split_inclusive('\n').collect()
    }
}

fn join_lines(lines: &[String], ours: &str, theirs: &str, base: &str) -> String {
    let mut out = lines.concat();
    let prefer_newline = ours.ends_with('\n') || theirs.ends_with('\n') || base.ends_with('\n');
    if prefer_newline && !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !prefer_newline {
        while out.ends_with('\n') {
            out.pop();
        }
    }
    out
}

fn bytes_to_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

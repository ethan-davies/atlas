mod generate;
mod measure;
mod report;

use std::env;
use std::time::Instant;

use atlas_repo::Repository;
use tempfile::tempdir;

use crate::generate::Fixture;
use crate::report::Report;

fn main() {
    if let Err(err) = run() {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let fixture = Fixture::from_args(env::args().skip(1))?;
    let dir = tempdir().map_err(|err| err.to_string())?;
    let root = dir.path();
    let mut repo = Repository::init(root).map_err(|err| err.to_string())?;

    let generate_started = Instant::now();
    fixture.write(root)?;
    let generate_ms = generate_started.elapsed().as_millis();

    let commit_started = Instant::now();
    repo.commit_with_scope("benchmark import", None)
        .map_err(|err| err.to_string())?;
    let commit_ms = commit_started.elapsed().as_millis();

    for index in 1..fixture.commits {
        fixture.touch(root, index)?;
        repo.commit_with_scope(&format!("benchmark change {index}"), None)
            .map_err(|err| err.to_string())?;
    }

    let status_ms = measure::time_ms(|| repo.status().map(|_| ()))?;
    let log_ms = measure::time_ms(|| repo.log_path(None).map(|_| ()))?;
    let verify_ms = measure::time_ms(|| repo.verify(false).map(|_| ()))?;

    repo.checkout("main").map_err(|err| err.to_string())?;
    let checkout_ms = measure::time_ms(|| repo.checkout("main"))?;

    let report = Report {
        seed: fixture.seed,
        files: fixture.files,
        commits: fixture.commits,
        scopes: fixture.scopes,
        generate_ms,
        commit_ms,
        status_ms,
        log_ms,
        verify_ms,
        checkout_ms,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|err| err.to_string())?
    );
    Ok(())
}

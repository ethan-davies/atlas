use std::fs;
use std::path::Path;

use crate::error::Error;

pub fn backup_dir(source: &Path, destination: &Path) -> Result<(), Error> {
    copy_dir(source, destination)
}

fn copy_dir(source: &Path, destination: &Path) -> Result<(), Error> {
    fs::create_dir_all(destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let from = entry.path();
        let to = destination.join(entry.file_name());
        if from.is_dir() {
            copy_dir(&from, &to)?;
        } else {
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

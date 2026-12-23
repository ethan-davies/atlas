use std::fs;
use std::path::Path;

use atlas_core::{DISK_FORMAT, FORMAT_FILE, format_bytes, parse_format};

use crate::error::Error;

pub fn write_disk_format(dir: &Path) -> Result<(), Error> {
    fs::create_dir_all(dir)?;
    fs::write(dir.join(FORMAT_FILE), format_bytes(DISK_FORMAT))?;
    Ok(())
}

pub fn read_disk_format(dir: &Path) -> Result<Option<u16>, Error> {
    let path = dir.join(FORMAT_FILE);
    if !path.exists() {
        return Ok(None);
    }
    let version = parse_format(&fs::read(path)?)?;
    Ok(Some(version))
}

pub fn ensure_disk_format(dir: &Path) -> Result<u16, Error> {
    match read_disk_format(dir)? {
        Some(version) if version == DISK_FORMAT => Ok(version),
        Some(version) if version > DISK_FORMAT => Err(Error::Index(format!(
            "unsupported on-disk format {version}"
        ))),
        Some(_) | None => {
            write_disk_format(dir)?;
            Ok(DISK_FORMAT)
        }
    }
}

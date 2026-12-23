use std::fs;
use std::path::Path;

use atlas_core::{DISK_FORMAT, INDEX_SCHEMA};
use atlas_store::{Index, ensure_disk_format, read_disk_format};

use crate::error::Error;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrateReport {
    pub disk_format: u16,
    pub index_schema: u16,
    pub wrote_format: bool,
}

pub fn migrate_repository(atlas_dir: &Path) -> Result<MigrateReport, Error> {
    if !atlas_dir.is_dir() {
        return Err(Error::NotARepository);
    }
    let previous = read_disk_format(atlas_dir)?;
    if let Some(version) = previous
        && version > DISK_FORMAT
    {
        return Err(Error::Message(format!(
            "unsupported on-disk format {version}"
        )));
    }
    let wrote_format = previous.is_none();
    let disk_format =
        ensure_disk_format(atlas_dir).map_err(|err| Error::Message(err.to_string()))?;

    let index_path = atlas_dir.join("index.sqlite");
    let index_schema = if index_path.exists() {
        let index = Index::open(&index_path)?;
        index
            .get_meta("schema_version")?
            .and_then(|value| value.parse().ok())
            .unwrap_or(INDEX_SCHEMA)
    } else {
        INDEX_SCHEMA
    };

    Ok(MigrateReport {
        disk_format,
        index_schema,
        wrote_format,
    })
}

pub fn ensure_repository_format(atlas_dir: &Path) -> Result<(), Error> {
    migrate_repository(atlas_dir).map(|_| ())
}

pub fn migrate_server(data_dir: &Path) -> Result<MigrateReport, Error> {
    fs::create_dir_all(data_dir)?;
    let previous = read_disk_format(data_dir)?;
    if let Some(version) = previous
        && version > DISK_FORMAT
    {
        return Err(Error::Message(format!(
            "unsupported on-disk format {version}"
        )));
    }
    let wrote_format = previous.is_none();
    let disk_format =
        ensure_disk_format(data_dir).map_err(|err| Error::Message(err.to_string()))?;
    Ok(MigrateReport {
        disk_format,
        index_schema: INDEX_SCHEMA,
        wrote_format,
    })
}

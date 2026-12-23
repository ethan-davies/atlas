use std::collections::BTreeMap;
use std::path::Path;

use atlas_core::CommitId;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::error::Error;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoState {
    pub head_branch: String,
    pub refs: BTreeMap<String, Option<String>>,
    pub pending_commit: Option<String>,
    pub pending_change_id: Option<String>,
    pub pending_renames: Option<String>,
    pub wc_tree: Option<String>,
    pub wc_scopes: Option<String>,
    pub wc_conflicts: Option<String>,
    pub principal_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Operation {
    pub id: i64,
    pub created_at: i64,
    pub command: String,
    pub state: RepoState,
}

pub struct Index {
    conn: Connection,
}

impl Index {
    pub fn open(path: &Path) -> Result<Self, Error> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "
            PRAGMA foreign_keys = ON;
            PRAGMA journal_mode = WAL;
            PRAGMA busy_timeout = 5000;
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS refs (
                name TEXT PRIMARY KEY,
                target TEXT
            );
            CREATE TABLE IF NOT EXISTS oplog (
                id INTEGER PRIMARY KEY,
                created_at INTEGER NOT NULL,
                command TEXT NOT NULL,
                state TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS oplog_cursor (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                current_op INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS view_cache (
                principal TEXT NOT NULL,
                commit_id TEXT NOT NULL,
                tree BLOB NOT NULL,
                scopes TEXT NOT NULL,
                conflicts TEXT NOT NULL DEFAULT '[]',
                PRIMARY KEY (principal, commit_id)
            );
            CREATE TABLE IF NOT EXISTS ref_seen (
                remote TEXT NOT NULL,
                name TEXT NOT NULL,
                seq INTEGER NOT NULL,
                tip TEXT NOT NULL,
                access_tip TEXT NOT NULL,
                PRIMARY KEY (remote, name)
            );
            CREATE TABLE IF NOT EXISTS ref_meta (
                name TEXT PRIMARY KEY,
                visibility TEXT NOT NULL,
                write_scopes TEXT NOT NULL,
                write_principals TEXT NOT NULL,
                flags INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS git_import (
                git_sha TEXT PRIMARY KEY,
                commit_id TEXT NOT NULL UNIQUE,
                tree_sha TEXT NOT NULL,
                commit_bytes BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS git_export (
                view_key TEXT NOT NULL,
                commit_id TEXT NOT NULL,
                git_sha TEXT NOT NULL,
                PRIMARY KEY (view_key, commit_id)
            );
            ",
        )?;
        let index = Self { conn };
        index.ensure_column("view_cache", "conflicts", "TEXT NOT NULL DEFAULT '[]'")?;
        index.ensure_schema()?;
        Ok(index)
    }

    fn ensure_schema(&self) -> Result<(), Error> {
        match self.get_meta("schema_version")? {
            Some(value) => {
                let version: u16 = value
                    .parse()
                    .map_err(|_| Error::Index(format!("invalid index schema version {value}")))?;
                if version > atlas_core::INDEX_SCHEMA {
                    return Err(Error::Index(format!("unsupported index schema {version}")));
                }
                if version < atlas_core::INDEX_SCHEMA {
                    self.set_meta("schema_version", &atlas_core::INDEX_SCHEMA.to_string())?;
                }
                Ok(())
            }
            None => {
                self.set_meta("schema_version", &atlas_core::INDEX_SCHEMA.to_string())?;
                Ok(())
            }
        }
    }

    fn ensure_column(&self, table: &str, column: &str, decl: &str) -> Result<(), Error> {
        let mut stmt = self.conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let names = stmt.query_map([], |row| row.get::<_, String>(1))?;
        for name in names {
            if name? == column {
                return Ok(());
            }
        }
        self.conn.execute(
            &format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"),
            [],
        )?;
        Ok(())
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO meta(key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn get_meta(&self, key: &str) -> Result<Option<String>, Error> {
        let value = self
            .conn
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?;
        Ok(value)
    }

    pub fn set_ref(&self, name: &str, target: Option<CommitId>) -> Result<(), Error> {
        let target = target.map(|id| id.to_string());
        self.conn.execute(
            "INSERT INTO refs(name, target) VALUES (?1, ?2)
             ON CONFLICT(name) DO UPDATE SET target = excluded.target",
            params![name, target],
        )?;
        Ok(())
    }

    pub fn get_ref(&self, name: &str) -> Result<Option<Option<CommitId>>, Error> {
        let row: Option<Option<String>> = self
            .conn
            .query_row(
                "SELECT target FROM refs WHERE name = ?1",
                params![name],
                |row| row.get(0),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some(None) => Ok(Some(None)),
            Some(Some(hex)) => Ok(Some(Some(parse_commit_id(&hex)?))),
        }
    }

    pub fn list_refs(&self) -> Result<BTreeMap<String, Option<CommitId>>, Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT name, target FROM refs ORDER BY name")?;
        let rows = stmt.query_map([], |row| {
            let name: String = row.get(0)?;
            let target: Option<String> = row.get(1)?;
            Ok((name, target))
        })?;
        let mut refs = BTreeMap::new();
        for row in rows {
            let (name, target) = row?;
            let target = match target {
                Some(hex) => Some(parse_commit_id(&hex)?),
                None => None,
            };
            refs.insert(name, target);
        }
        Ok(refs)
    }

    pub fn delete_ref(&self, name: &str) -> Result<(), Error> {
        self.conn
            .execute("DELETE FROM refs WHERE name = ?1", params![name])?;
        Ok(())
    }

    pub fn replace_refs(&self, refs: &BTreeMap<String, Option<CommitId>>) -> Result<(), Error> {
        self.conn.execute("DELETE FROM refs", [])?;
        for (name, target) in refs {
            self.set_ref(name, *target)?;
        }
        Ok(())
    }

    pub fn append_op(
        &self,
        created_at: i64,
        command: &str,
        state: &RepoState,
    ) -> Result<i64, Error> {
        let cursor = self.cursor()?;
        if cursor > 0 {
            self.conn
                .execute("DELETE FROM oplog WHERE id > ?1", params![cursor])?;
        }
        let encoded = serde_json::to_string(state)?;
        self.conn.execute(
            "INSERT INTO oplog(created_at, command, state) VALUES (?1, ?2, ?3)",
            params![created_at, command, encoded],
        )?;
        let id = self.conn.last_insert_rowid();
        self.set_cursor(id)?;
        Ok(id)
    }

    pub fn list_ops(&self) -> Result<Vec<Operation>, Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, created_at, command, state FROM oplog ORDER BY id")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        let mut ops = Vec::new();
        for row in rows {
            let (id, created_at, command, state) = row?;
            ops.push(Operation {
                id,
                created_at,
                command,
                state: serde_json::from_str(&state)?,
            });
        }
        Ok(ops)
    }

    pub fn get_op(&self, id: i64) -> Result<Operation, Error> {
        let row = self
            .conn
            .query_row(
                "SELECT id, created_at, command, state FROM oplog WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| Error::Index(format!("operation {id} not found")))?;
        Ok(Operation {
            id: row.0,
            created_at: row.1,
            command: row.2,
            state: serde_json::from_str(&row.3)?,
        })
    }

    pub fn cursor(&self) -> Result<i64, Error> {
        let value = self
            .conn
            .query_row(
                "SELECT current_op FROM oplog_cursor WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        Ok(value.unwrap_or(0))
    }

    pub fn set_cursor(&self, id: i64) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO oplog_cursor(id, current_op) VALUES (1, ?1)
             ON CONFLICT(id) DO UPDATE SET current_op = excluded.current_op",
            params![id],
        )?;
        Ok(())
    }

    pub fn put_view_cache(
        &self,
        principal: &str,
        commit_id: &str,
        tree: &[u8],
        scopes: &str,
        conflicts: &str,
    ) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO view_cache(principal, commit_id, tree, scopes, conflicts) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(principal, commit_id) DO UPDATE SET tree = excluded.tree, scopes = excluded.scopes, conflicts = excluded.conflicts",
            params![principal, commit_id, tree, scopes, conflicts],
        )?;
        Ok(())
    }

    pub fn get_view_cache(
        &self,
        principal: &str,
        commit_id: &str,
    ) -> Result<Option<(Vec<u8>, String, String)>, Error> {
        let row = self
            .conn
            .query_row(
                "SELECT tree, scopes, conflicts FROM view_cache WHERE principal = ?1 AND commit_id = ?2",
                params![principal, commit_id],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn clear_view_cache(&self) -> Result<(), Error> {
        self.conn.execute("DELETE FROM view_cache", [])?;
        Ok(())
    }

    pub fn set_ref_seen(
        &self,
        remote: &str,
        name: &str,
        seq: u64,
        tip: &str,
        access_tip: &str,
    ) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO ref_seen(remote, name, seq, tip, access_tip) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(remote, name) DO UPDATE SET seq = excluded.seq, tip = excluded.tip, access_tip = excluded.access_tip",
            params![remote, name, seq as i64, tip, access_tip],
        )?;
        Ok(())
    }

    pub fn get_ref_seen(
        &self,
        remote: &str,
        name: &str,
    ) -> Result<Option<(u64, String, String)>, Error> {
        let row = self
            .conn
            .query_row(
                "SELECT seq, tip, access_tip FROM ref_seen WHERE remote = ?1 AND name = ?2",
                params![remote, name],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)? as u64,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn set_ref_meta(
        &self,
        name: &str,
        visibility: &str,
        write_scopes: &str,
        write_principals: &str,
        flags: u32,
    ) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO ref_meta(name, visibility, write_scopes, write_principals, flags)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(name) DO UPDATE SET visibility = excluded.visibility,
               write_scopes = excluded.write_scopes, write_principals = excluded.write_principals,
               flags = excluded.flags",
            params![name, visibility, write_scopes, write_principals, flags],
        )?;
        Ok(())
    }

    pub fn get_ref_meta(&self, name: &str) -> Result<Option<(String, String, String, u32)>, Error> {
        let row = self
            .conn
            .query_row(
                "SELECT visibility, write_scopes, write_principals, flags FROM ref_meta WHERE name = ?1",
                params![name],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)? as u32,
                    ))
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn put_git_import(
        &self,
        git_sha: &str,
        commit_id: &str,
        tree_sha: &str,
        commit_bytes: &[u8],
    ) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO git_import(git_sha, commit_id, tree_sha, commit_bytes)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(git_sha) DO UPDATE SET commit_id = excluded.commit_id,
               tree_sha = excluded.tree_sha, commit_bytes = excluded.commit_bytes",
            params![git_sha, commit_id, tree_sha, commit_bytes],
        )?;
        Ok(())
    }

    pub fn git_commit_for_sha(&self, git_sha: &str) -> Result<Option<CommitId>, Error> {
        let value: Option<String> = self
            .conn
            .query_row(
                "SELECT commit_id FROM git_import WHERE git_sha = ?1",
                params![git_sha],
                |row| row.get(0),
            )
            .optional()?;
        match value {
            Some(hex) => Ok(Some(parse_commit_id(&hex)?)),
            None => Ok(None),
        }
    }

    pub fn git_import_for_commit(
        &self,
        commit_id: &str,
    ) -> Result<Option<(String, String, Vec<u8>)>, Error> {
        let row = self
            .conn
            .query_row(
                "SELECT git_sha, tree_sha, commit_bytes FROM git_import WHERE commit_id = ?1",
                params![commit_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn git_sha_for_commit(&self, commit_id: &str) -> Result<Option<String>, Error> {
        let value = self
            .conn
            .query_row(
                "SELECT git_sha FROM git_import WHERE commit_id = ?1",
                params![commit_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(value)
    }

    pub fn has_git_import(&self) -> Result<bool, Error> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM git_import", [], |row| row.get(0))?;
        Ok(count > 0)
    }

    pub fn put_git_export(
        &self,
        view_key: &str,
        commit_id: &str,
        git_sha: &str,
    ) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO git_export(view_key, commit_id, git_sha) VALUES (?1, ?2, ?3)
             ON CONFLICT(view_key, commit_id) DO UPDATE SET git_sha = excluded.git_sha",
            params![view_key, commit_id, git_sha],
        )?;
        Ok(())
    }

    pub fn git_export_sha(&self, view_key: &str, commit_id: &str) -> Result<Option<String>, Error> {
        let value = self
            .conn
            .query_row(
                "SELECT git_sha FROM git_export WHERE view_key = ?1 AND commit_id = ?2",
                params![view_key, commit_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(value)
    }

    pub fn git_export_commit(
        &self,
        view_key: &str,
        git_sha: &str,
    ) -> Result<Option<CommitId>, Error> {
        let value: Option<String> = self
            .conn
            .query_row(
                "SELECT commit_id FROM git_export WHERE view_key = ?1 AND git_sha = ?2",
                params![view_key, git_sha],
                |row| row.get(0),
            )
            .optional()?;
        match value {
            Some(hex) => Ok(Some(parse_commit_id(&hex)?)),
            None => Ok(None),
        }
    }

    pub fn delete_meta(&self, key: &str) -> Result<(), Error> {
        self.conn
            .execute("DELETE FROM meta WHERE key = ?1", params![key])?;
        Ok(())
    }

    pub fn snapshot_state(&self) -> Result<RepoState, Error> {
        let head_branch = self
            .get_meta("head_branch")?
            .ok_or_else(|| Error::Index("missing head_branch".into()))?;
        let pending_commit = self.get_meta("pending_commit")?;
        let pending_change_id = self.get_meta("pending_change_id")?;
        let pending_renames = self.get_meta("pending_renames")?;
        let wc_tree = self.get_meta("wc_tree")?;
        let wc_scopes = self.get_meta("wc_scopes")?;
        let wc_conflicts = self.get_meta("wc_conflicts")?;
        let principal_id = self.get_meta("principal_id")?;
        let mut refs = BTreeMap::new();
        for (name, target) in self.list_refs()? {
            refs.insert(name, target.map(|id| id.to_string()));
        }
        Ok(RepoState {
            head_branch,
            refs,
            pending_commit,
            pending_change_id,
            pending_renames,
            wc_tree,
            wc_scopes,
            wc_conflicts,
            principal_id,
        })
    }

    pub fn restore_state(&self, state: &RepoState) -> Result<(), Error> {
        self.set_meta("head_branch", &state.head_branch)?;
        restore_optional_meta(self, "pending_commit", state.pending_commit.as_deref())?;
        restore_optional_meta(
            self,
            "pending_change_id",
            state.pending_change_id.as_deref(),
        )?;
        restore_optional_meta(self, "pending_renames", state.pending_renames.as_deref())?;
        restore_optional_meta(self, "wc_tree", state.wc_tree.as_deref())?;
        restore_optional_meta(self, "wc_scopes", state.wc_scopes.as_deref())?;
        restore_optional_meta(self, "wc_conflicts", state.wc_conflicts.as_deref())?;
        restore_optional_meta(self, "principal_id", state.principal_id.as_deref())?;
        let mut refs = BTreeMap::new();
        for (name, target) in &state.refs {
            let parsed = match target {
                Some(hex) => Some(parse_commit_id(hex)?),
                None => None,
            };
            refs.insert(name.clone(), parsed);
        }
        self.replace_refs(&refs)?;
        Ok(())
    }
}

fn restore_optional_meta(index: &Index, key: &str, value: Option<&str>) -> Result<(), Error> {
    match value {
        Some(value) => index.set_meta(key, value),
        None => index.delete_meta(key),
    }
}

fn parse_commit_id(hex: &str) -> Result<CommitId, Error> {
    let bytes = hex::decode(hex).map_err(|_| Error::Index(format!("invalid commit id {hex}")))?;
    CommitId::try_from_slice(&bytes).map_err(Error::from)
}

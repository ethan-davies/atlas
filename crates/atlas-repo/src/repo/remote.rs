use std::fs;
use std::path::Path;

use atlas_accesslog::{decode_log, encode_log, read_log, verify_and_replay};
use atlas_core::{CommitId, Ref};
use atlas_crypto::SigningSecret;
use atlas_remote::{FolderStore, RemoteStore, RemoteUrl, open_remote, parse_remote_url};
use atlas_store::{Index, ObjectStore};

use super::{ATLAS_DIR, DEFAULT_BRANCH, POLICY_FILE, RemoteInfo, Repository};
use crate::access::AccessLog;
use crate::config::{RemoteConfig, new_config};
use crate::error::Error;
use crate::keyring::Keyring;
use crate::reflog::{enforce_ref_update, read_reflog, signer_can_write, verify_ref_log};
use crate::sync::{
    download_objects, download_ref_log, load_policy_bytes, store_policy, upload_objects,
    upload_ref, write_downloaded_reflog,
};
use crate::view::ViewTree;

impl Repository {
    pub fn remote_add(&mut self, name: &str, url: &str) -> Result<(), Error> {
        if !super::server::is_server_remote(url) {
            parse_remote_url(url).map_err(|err| Error::Message(err.to_string()))?;
        }
        self.config
            .remotes
            .insert(name.into(), RemoteConfig { url: url.into() });
        self.config.save(&self.atlas_dir().join("config.toml"))?;
        self.record_op("remote add")?;
        Ok(())
    }

    pub fn remote_list(&self) -> Result<Vec<RemoteInfo>, Error> {
        Ok(self
            .config
            .remotes
            .iter()
            .map(|(name, remote)| RemoteInfo {
                name: name.clone(),
                url: remote.url.clone(),
            })
            .collect())
    }

    pub fn fetch(&mut self, remote: Option<&str>) -> Result<(), Error> {
        self.require_read()?;
        let name = self.remote_name(remote)?;
        let url = self.remote_url(&name)?;
        fetch_into(self, &name, &url)?;
        self.record_op("fetch")?;
        Ok(())
    }

    pub fn push(&mut self, remote: Option<&str>) -> Result<(), Error> {
        self.require_write()?;
        let name = self.remote_name(remote)?;
        let url = self.remote_url(&name)?;
        push_from(self, &name, &url)?;
        self.record_op("push")?;
        Ok(())
    }

    pub fn clone_repo(
        url: &str,
        dest: &Path,
        identity: Option<&str>,
    ) -> Result<(Self, atlas_core::PrincipalId), Error> {
        if dest.join(ATLAS_DIR).exists() {
            return Err(Error::AlreadyExists);
        }
        fs::create_dir_all(dest)?;
        let atlas_dir = dest.join(ATLAS_DIR);
        fs::create_dir_all(atlas_dir.join("keyring"))?;
        atlas_store::write_disk_format(&atlas_dir)?;
        let store = ObjectStore::open(&atlas_dir)?;
        let index = Index::open(&atlas_dir.join("index.sqlite"))?;
        let keyring = Keyring::create(&atlas_dir.join("keyring"))?;
        let secret = match identity {
            Some(path) => atlas_crypto::parse_openssh_ed25519_private(&fs::read(path)?)?,
            None => SigningSecret::generate()?,
        };
        let principal = keyring.store_principal(&secret)?;
        let mut config = new_config(principal.id);
        config
            .remotes
            .insert("origin".into(), RemoteConfig { url: url.into() });
        config.save(&atlas_dir.join("config.toml"))?;
        index.set_meta("head_branch", DEFAULT_BRANCH)?;
        index.set_meta("principal_id", &principal.id.to_string())?;
        index.set_ref(DEFAULT_BRANCH, None)?;
        let empty_tree = store.put_tree(&[])?;
        index.set_meta("wc_tree", &hex::encode(empty_tree))?;
        index.set_meta("wc_scopes", "{}")?;

        if super::server::is_server_remote(url) {
            super::server::clone_server(
                url,
                dest,
                &store,
                &index,
                principal.id,
                &principal.secret,
                &principal.wrapping_secret,
            )?;
        } else {
            let remote = open_remote(url).map_err(|err| Error::Message(err.to_string()))?;
            check_remote_format(remote.as_ref())?;
            apply_remote_snapshot(
                dest,
                &store,
                &index,
                remote.as_ref(),
                "origin",
                principal.id,
                &principal.wrapping_secret,
            )?;
        }
        let mut repo = Repository::open(dest)?;
        if repo.index.get_ref(DEFAULT_BRANCH)?.flatten().is_some() {
            repo.checkout(DEFAULT_BRANCH)?;
        }
        Ok((repo, principal.id))
    }

    fn remote_name(&self, remote: Option<&str>) -> Result<String, Error> {
        if let Some(name) = remote {
            return Ok(name.into());
        }
        if self.config.remotes.contains_key("origin") {
            return Ok("origin".into());
        }
        if self.config.remotes.len() == 1 {
            return Ok(self.config.remotes.keys().next().unwrap().clone());
        }
        Err(Error::Message("remote name is required".into()))
    }

    fn remote_url(&self, name: &str) -> Result<String, Error> {
        self.config
            .remotes
            .get(name)
            .map(|remote| remote.url.clone())
            .ok_or_else(|| Error::Message(format!("unknown remote {name}")))
    }
}

fn fetch_into(repo: &mut Repository, remote_name: &str, url: &str) -> Result<(), Error> {
    if super::server::is_server_remote(url) {
        return super::server::fetch_server(repo, remote_name, url);
    }
    let remote = open_remote(url).map_err(|err| Error::Message(err.to_string()))?;
    check_remote_format(remote.as_ref())?;
    apply_remote_snapshot(
        &repo.shared_root,
        &repo.store,
        repo.db(),
        remote.as_ref(),
        remote_name,
        repo.keys_principal.id,
        &repo.keys_principal.wrapping_secret,
    )?;
    repo.access = AccessLog::open(&repo.atlas_dir().join("access.log"))?;
    let policy_bytes = load_policy_bytes(
        &repo.atlas_dir(),
        atlas_core::Commitment::from_bytes(
            repo.access
                .state
                .policy_ref
                .ok_or_else(|| Error::Message("missing policy ref".into()))?,
        ),
    )?;
    repo.policy = atlas_policy::Policy::parse(&policy_bytes)?;
    fs::write(repo.atlas_dir().join(POLICY_FILE), &policy_bytes)?;
    repo.reload_scope_keys()?;
    repo.index.clear_view_cache()?;
    let current = repo.current_view()?;
    let target = match repo.head_commit()? {
        Some(commit) => repo.view_tree(commit)?,
        None => ViewTree::default(),
    };
    repo.materialize_view(&current, &target)?;
    repo.start_pending(&target)?;
    Ok(())
}

fn apply_remote_snapshot(
    root: &Path,
    store: &ObjectStore,
    index: &Index,
    remote: &dyn RemoteStore,
    remote_name: &str,
    principal: atlas_core::PrincipalId,
    wrapping: &atlas_crypto::WrappingSecret,
) -> Result<(), Error> {
    let atlas_dir = root.join(ATLAS_DIR);
    let remote_log = remote.get("access.log")?;
    let entries = decode_log(&remote_log)?;
    let state = verify_and_replay(&entries)?;
    check_access_rollback(index, remote_name, &entries, state.tip)?;
    fs::write(atlas_dir.join("access.log"), &remote_log)?;

    let policy_ref = state
        .policy_ref
        .ok_or_else(|| Error::Message("remote is missing policy ref".into()))?;
    let policy_bytes = remote.get(&format!("policy/{}", hex::encode(policy_ref)))?;
    if atlas_core::policy_ref(&policy_bytes).as_bytes() != &policy_ref {
        return Err(Error::Verify(
            "remote policy does not match policy ref".into(),
        ));
    }
    store_policy(&atlas_dir, &policy_bytes)?;
    fs::write(atlas_dir.join(POLICY_FILE), &policy_bytes)?;

    download_objects(store, remote)?;
    if remote.exists("secrets.sealed").unwrap_or(false) {
        let sealed = remote.get("secrets.sealed")?;
        fs::write(atlas_dir.join("secrets.sealed"), sealed)?;
    }

    let mut fetched_refs = Vec::new();
    for key in remote.list("refs/")? {
        let Some(name) = key.strip_prefix("refs/") else {
            continue;
        };
        if name.is_empty() || name.contains('/') {
            continue;
        }
        let reference = Ref::decode(&remote.get(&key)?)?;
        if reference.name != name {
            return Err(Error::Verify(format!("ref name mismatch for {name}")));
        }
        let log = download_ref_log(remote, name)?;
        let previous = match index.get_ref_seen(remote_name, name)? {
            Some((seq, tip, _)) => {
                let bytes = hex::decode(&tip)
                    .map_err(|_| Error::Message("invalid remembered ref tip".into()))?;
                let array: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| Error::Message("invalid remembered ref tip".into()))?;
                Some((seq, array))
            }
            None => None,
        };
        let tip = verify_ref_log(&log, name, &state, store, previous)?;
        for entry in &log {
            if !signer_can_write(&state, &reference.write, entry.signer) {
                return Err(Error::Verify(format!("unauthorized ref update on {name}")));
            }
            enforce_ref_update(store, &state, reference.flags, entry.old, entry.new)?;
        }
        let last = log.last().unwrap();
        if last.new != Some(reference.target) {
            return Err(Error::Verify(format!(
                "ref {name} does not match its log tip"
            )));
        }
        write_downloaded_reflog(&atlas_dir, name, &log)?;
        index.set_ref_meta(
            name,
            &reference.visibility.to_string(),
            &reference
                .write
                .scopes
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(","),
            &reference
                .write
                .principals
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(","),
            reference.flags.bits(),
        )?;
        fetched_refs.push((name.to_string(), reference.target, last.seq, tip));
    }

    let access_tip = hex::encode(state.tip);
    for (name, target, seq, tip) in fetched_refs {
        let local = index.get_ref(&name)?.flatten();
        if should_fast_forward(store, &state, local, target)? {
            index.set_ref(&name, Some(target))?;
        }
        index.set_ref_seen(remote_name, &name, seq, &hex::encode(tip), &access_tip)?;
    }
    index.set_meta(&format!("access_seen:{remote_name}"), &access_tip)?;
    let _ = (principal, wrapping);
    Ok(())
}

fn push_from(repo: &mut Repository, remote_name: &str, url: &str) -> Result<(), Error> {
    if super::server::is_server_remote(url) {
        return super::server::push_server(repo, url);
    }
    let remote = open_remote(url).map_err(|err| Error::Message(err.to_string()))?;
    check_remote_format(remote.as_ref())?;
    let _lock = match parse_remote_url(url).map_err(|err| Error::Message(err.to_string()))? {
        RemoteUrl::Folder(path) => Some(
            FolderStore::open(&path)
                .and_then(|store| store.lock())
                .map_err(|err| Error::Message(err.to_string()))?,
        ),
        _ => None,
    };

    if remote.exists("access.log").unwrap_or(false) {
        let remote_log = remote.get("access.log")?;
        let remote_entries = decode_log(&remote_log)?;
        let local_entries = read_log(&repo.atlas_dir().join("access.log"))?;
        if local_entries.len() < remote_entries.len() {
            return Err(Error::Message("fetch before push".into()));
        }
        if local_entries[..remote_entries.len()]
            .iter()
            .zip(remote_entries.iter())
            .any(|(left, right)| left != right)
        {
            return Err(Error::Verify("access log diverged from remote".into()));
        }
    }

    let atlas_dir = repo.atlas_dir();
    let policy_ref = repo
        .access
        .state
        .policy_ref
        .ok_or_else(|| Error::Message("missing policy ref".into()))?;
    let policy_bytes =
        load_policy_bytes(&atlas_dir, atlas_core::Commitment::from_bytes(policy_ref))?;
    store_policy(&atlas_dir, &policy_bytes)?;
    remote.put(
        &format!("policy/{}", hex::encode(policy_ref)),
        &policy_bytes,
    )?;
    remote.put(
        "access.log",
        &encode_log(&read_log(&atlas_dir.join("access.log"))?)?,
    )?;
    upload_objects(&repo.store, remote.as_ref())?;
    let secrets = atlas_dir.join("secrets.sealed");
    if secrets.exists() {
        remote.put("secrets.sealed", &fs::read(secrets)?)?;
    }

    for (name, target) in repo.refs().list_refs()? {
        let Some(target) = target else {
            continue;
        };
        repo.ensure_ref_meta(&name)?;
        if remote.exists(&format!("reflogs/{name}")).unwrap_or(false) {
            let remote_log = download_ref_log(remote.as_ref(), &name)?;
            let remote_tip = remote_log.last().map(|entry| entry.hash()).transpose()?;
            if let Some((seq, tip, _)) = repo.db().get_ref_seen(remote_name, &name)? {
                let remote_seq = remote_log.last().map(|entry| entry.seq).unwrap_or(0);
                if remote_seq != seq || remote_tip.map(hex::encode).as_deref() != Some(tip.as_str())
                {
                    return Err(Error::Message(format!(
                        "remote ref {name} moved; fetch before push"
                    )));
                }
            } else if remote_log.last().and_then(|entry| entry.new) != Some(target) {
                return Err(Error::Message(format!(
                    "remote ref {name} exists; fetch before push"
                )));
            }
        }
        let local_log = read_reflog(&crate::reflog::reflog_path(&atlas_dir, &name))?;
        if local_log.is_empty() {
            return Err(Error::Message(format!("missing ref log for {name}")));
        }
        upload_ref(
            remote.as_ref(),
            &name,
            target,
            repo.ref_visibility(&name)?,
            repo.ref_write_audience(&name)?,
            repo.ref_flags(&name)?,
            &atlas_dir,
        )?;
        let last = local_log.last().unwrap();
        repo.db().set_ref_seen(
            remote_name,
            &name,
            last.seq,
            &hex::encode(last.hash()?),
            &hex::encode(repo.access.state.tip),
        )?;
    }
    write_remote_format(remote.as_ref())?;
    Ok(())
}

fn check_remote_format(remote: &dyn RemoteStore) -> Result<(), Error> {
    if !remote.exists("FORMAT").unwrap_or(false) {
        return Ok(());
    }
    let bytes = remote.get("FORMAT")?;
    let version =
        atlas_core::parse_format(&bytes).map_err(|err| Error::Message(err.to_string()))?;
    if version != atlas_core::DISK_FORMAT {
        return Err(Error::Message(format!(
            "unsupported remote format {version}"
        )));
    }
    Ok(())
}

fn write_remote_format(remote: &dyn RemoteStore) -> Result<(), Error> {
    remote.put("FORMAT", &atlas_core::format_bytes(atlas_core::DISK_FORMAT))?;
    Ok(())
}

pub(crate) fn check_access_rollback(
    index: &Index,
    remote_name: &str,
    entries: &[atlas_accesslog::AccessEntry],
    tip: [u8; 32],
) -> Result<(), Error> {
    let Some(seen) = index.get_meta(&format!("access_seen:{remote_name}"))? else {
        return Ok(());
    };
    if hex::encode(tip) == seen {
        return Ok(());
    }
    let found = entries.iter().any(|entry| {
        entry
            .hash()
            .ok()
            .map(hex::encode)
            .is_some_and(|hash| hash == seen)
    });
    if !found {
        return Err(Error::Verify("access log rollback detected".into()));
    }
    Ok(())
}

fn should_fast_forward(
    store: &ObjectStore,
    access: &atlas_accesslog::AccessState,
    local: Option<CommitId>,
    remote: CommitId,
) -> Result<bool, Error> {
    match local {
        None => Ok(true),
        Some(local) if local == remote => Ok(true),
        Some(local) => crate::history::is_ancestor(store, access, local, remote),
    }
}

impl From<atlas_remote::Error> for Error {
    fn from(err: atlas_remote::Error) -> Self {
        Error::Message(err.to_string())
    }
}

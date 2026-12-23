use std::fs;
use std::path::Path;

use atlas_accesslog::{decode_log, verify_and_replay};
use atlas_api::{BlobRecord, LayerRecord, PushRef, PushRequest};
use atlas_core::{BlobId, Commit, Commitment, LayerSealed, Ref, decode_ref_log};
use atlas_proto::{Client, parse_server_url};
use atlas_store::{Index, ObjectStore};

use super::{ATLAS_DIR, POLICY_FILE, Repository};
use crate::access::{AccessLog, unwrap_scope_keys};
use crate::error::Error;
use crate::reflog::{enforce_ref_update, read_reflog, signer_can_write, verify_ref_log};
use crate::sync::{load_policy_bytes, store_policy, write_downloaded_reflog};
use crate::view::ViewTree;

pub fn is_server_remote(url: &str) -> bool {
    atlas_proto::is_server_url(url)
}

pub(crate) fn fetch_server(
    repo: &mut Repository,
    remote_name: &str,
    url: &str,
) -> Result<(), Error> {
    block_on(fetch_server_async(repo, remote_name, url))
}

pub(crate) fn push_server(repo: &mut Repository, url: &str) -> Result<(), Error> {
    block_on(push_server_async(repo, url))
}

pub(crate) fn clone_server(
    url: &str,
    dest: &Path,
    store: &ObjectStore,
    index: &Index,
    principal: atlas_core::PrincipalId,
    secret: &atlas_crypto::SigningSecret,
    wrapping: &atlas_crypto::WrappingSecret,
) -> Result<(), Error> {
    block_on(clone_server_async(
        url, dest, store, index, principal, secret, wrapping,
    ))
}

async fn connect(
    url: &str,
    principal: atlas_core::PrincipalId,
    secret: &atlas_crypto::SigningSecret,
) -> Result<Client, Error> {
    let parsed = parse_server_url(url).map_err(|err| Error::Message(err.to_string()))?;
    let mut client = Client::connect(parsed)
        .await
        .map_err(|err| Error::Message(err.to_string()))?;
    client
        .authenticate(principal, secret)
        .await
        .map_err(|err| Error::Message(err.to_string()))?;
    Ok(client)
}

async fn fetch_server_async(
    repo: &mut Repository,
    remote_name: &str,
    url: &str,
) -> Result<(), Error> {
    let mut client = connect(url, repo.keys_principal.id, &repo.keys_principal.secret).await?;
    apply_server_snapshot(
        &repo.shared_root,
        &repo.store,
        repo.db(),
        &mut client,
        remote_name,
        repo.keys_principal.id,
        &repo.keys_principal.wrapping_secret,
    )
    .await?;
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

async fn clone_server_async(
    url: &str,
    dest: &Path,
    store: &ObjectStore,
    index: &Index,
    principal: atlas_core::PrincipalId,
    secret: &atlas_crypto::SigningSecret,
    wrapping: &atlas_crypto::WrappingSecret,
) -> Result<(), Error> {
    let mut client = connect(url, principal, secret).await?;
    apply_server_snapshot(
        dest,
        store,
        index,
        &mut client,
        "origin",
        principal,
        wrapping,
    )
    .await?;
    Ok(())
}

async fn apply_server_snapshot(
    root: &Path,
    store: &ObjectStore,
    index: &Index,
    client: &mut Client,
    remote_name: &str,
    principal: atlas_core::PrincipalId,
    wrapping: &atlas_crypto::WrappingSecret,
) -> Result<(), Error> {
    let atlas_dir = root.join(ATLAS_DIR);
    let synced = client
        .sync_access_log()
        .await
        .map_err(|err| Error::Message(err.to_string()))?;
    let entries = decode_log(&synced.access_log)?;
    let state = verify_and_replay(&entries)?;
    crate::repo::remote::check_access_rollback(index, remote_name, &entries, state.tip)?;
    fs::write(atlas_dir.join("access.log"), &synced.access_log)?;
    if !synced.policy.is_empty() {
        store_policy(&atlas_dir, &synced.policy)?;
        fs::write(atlas_dir.join(POLICY_FILE), &synced.policy)?;
    }

    let listed = client
        .list_refs()
        .await
        .map_err(|err| Error::Message(err.to_string()))?;
    let mut wants = Vec::new();
    for item in &listed.refs {
        let reference = Ref::decode(&item.reference)?;
        wants.push(reference.target.as_bytes().to_vec());
    }
    let fetched = client
        .fetch(wants, Vec::new(), Vec::new())
        .await
        .map_err(|err| Error::Message(err.to_string()))?;
    for bytes in &fetched.commits {
        let commit = Commit::decode(bytes)?;
        store.put_commit(&commit)?;
    }
    for layer in &fetched.layers {
        let commitment = Commitment::try_from_slice(&layer.commitment)?;
        let sealed = LayerSealed::decode(&layer.data)?;
        store.replace_layer(commitment, &sealed)?;
    }

    let keys = unwrap_scope_keys(&state, principal, wrapping)?;
    let mut blob_ids = Vec::new();
    for layer in &fetched.layers {
        let commitment = Commitment::try_from_slice(&layer.commitment)?;
        let sealed = store.get_layer(commitment)?;
        let scope_id = state.effective_scope(commitment, sealed.scope_id);
        let Some(scope_keys) = keys.get(&scope_id).or_else(|| keys.get(&sealed.scope_id)) else {
            continue;
        };
        if scope_keys.epoch_key_for(sealed.epoch).is_none() {
            continue;
        }
        let plain = crate::seal::open_layer(store, scope_keys, commitment)?;
        blob_ids.extend(layer_blob_ids(&plain));
    }
    if !blob_ids.is_empty() {
        let blobs = client
            .fetch(Vec::new(), Vec::new(), blob_ids)
            .await
            .map_err(|err| Error::Message(err.to_string()))?;
        for blob in blobs.blobs {
            store.replace_blob(BlobId::try_from_slice(&blob.id)?, &blob.data)?;
        }
    }
    if !fetched.secrets.is_empty() {
        fs::write(atlas_dir.join("secrets.sealed"), fetched.secrets)?;
    }
    for bytes in &fetched.pulls {
        store.put_pull(&atlas_core::PullRequest::decode(bytes)?)?;
    }
    for bytes in &fetched.comments {
        store.put_comment(&atlas_core::PullRequestComment::decode(bytes)?)?;
    }

    let mut fetched_refs = Vec::new();
    for item in listed.refs {
        let reference = Ref::decode(&item.reference)?;
        let log = decode_ref_log(&item.reflog)?;
        let previous = match index.get_ref_seen(remote_name, &item.name)? {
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
        let tip = verify_ref_log(&log, &item.name, &state, store, previous)?;
        for entry in &log {
            if !signer_can_write(&state, &reference.write, entry.signer) {
                return Err(Error::Verify(format!(
                    "unauthorized ref update on {}",
                    item.name
                )));
            }
            enforce_ref_update(store, &state, reference.flags, entry.old, entry.new)?;
        }
        write_downloaded_reflog(&atlas_dir, &item.name, &log)?;
        index.set_ref_meta(
            &item.name,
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
        fetched_refs.push((item.name, reference.target, log.last().unwrap().seq, tip));
    }
    let access_tip = hex::encode(state.tip);
    for (name, target, seq, tip) in fetched_refs {
        index.set_ref(&name, Some(target))?;
        index.set_ref_seen(remote_name, &name, seq, &hex::encode(tip), &access_tip)?;
    }
    index.set_meta(&format!("access_seen:{remote_name}"), &access_tip)?;
    Ok(())
}

async fn push_server_async(repo: &mut Repository, url: &str) -> Result<(), Error> {
    let mut client = connect(url, repo.keys_principal.id, &repo.keys_principal.secret).await?;
    let atlas_dir = repo.atlas_dir();
    let policy_ref = repo
        .access
        .state
        .policy_ref
        .ok_or_else(|| Error::Message("missing policy ref".into()))?;
    let policy_bytes =
        load_policy_bytes(&atlas_dir, atlas_core::Commitment::from_bytes(policy_ref))?;
    let mut commits = Vec::new();
    for id in repo.store.list_commits()? {
        commits.push(repo.store.get_commit(id)?.encode()?);
    }
    let mut layers = Vec::new();
    for id in repo.store.list_layers()? {
        layers.push(LayerRecord {
            commitment: id.as_bytes().to_vec(),
            data: repo.store.get_layer(id)?.encode()?,
        });
    }
    let mut blobs = Vec::new();
    for id in repo.store.list_blobs()? {
        blobs.push(BlobRecord {
            id: id.as_bytes().to_vec(),
            data: repo.store.get_blob(id)?,
        });
    }
    let mut refs = Vec::new();
    for (name, target) in repo.refs().list_refs()? {
        let Some(target) = target else {
            continue;
        };
        repo.ensure_ref_meta(&name)?;
        let reference = Ref {
            version: atlas_core::FORMAT_VERSION,
            name: name.clone(),
            target,
            visibility: repo.ref_visibility(&name)?,
            write: repo.ref_write_audience(&name)?,
            flags: repo.ref_flags(&name)?,
        };
        refs.push(PushRef {
            name: name.clone(),
            reference: reference.encode()?,
            reflog: atlas_core::encode_ref_log(&read_reflog(&crate::reflog::reflog_path(
                &atlas_dir, &name,
            ))?)?,
        });
    }
    let secrets = atlas_dir.join("secrets.sealed");
    client
        .push(PushRequest {
            repo: String::new(),
            session: Vec::new(),
            access_log: fs::read(atlas_dir.join("access.log"))?,
            policy: policy_bytes,
            commits,
            layers,
            blobs,
            refs,
            secrets: if secrets.exists() {
                fs::read(secrets)?
            } else {
                Vec::new()
            },
            idempotency_key: String::new(),
            pulls: {
                let mut pulls = Vec::new();
                for id in repo.store.list_pulls()? {
                    pulls.push(repo.store.get_pull(id)?.encode()?);
                }
                pulls
            },
            comments: {
                let mut comments = Vec::new();
                for id in repo.store.list_comments()? {
                    comments.push(repo.store.get_comment(id)?.encode()?);
                }
                comments
            },
        })
        .await
        .map_err(|err| Error::Message(err.to_string()))?;
    Ok(())
}

fn layer_blob_ids(layer: &atlas_core::LayerPlain) -> Vec<Vec<u8>> {
    crate::lifecycle::layer_blobs(layer)
        .into_iter()
        .map(|id| id.as_bytes().to_vec())
        .collect()
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

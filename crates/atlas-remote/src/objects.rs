use std::path::Path;
use std::sync::Arc;

use object_store::aws::AmazonS3Builder;
use object_store::local::LocalFileSystem;
use object_store::path::Path as ObjectPath;
use object_store::{ObjectStore, PutPayload};
use tokio::runtime::Runtime;

use crate::error::Error;
use crate::store::RemoteStore;

pub struct ObjectRemote {
    runtime: Runtime,
    store: Arc<dyn ObjectStore>,
    prefix: String,
}

impl ObjectRemote {
    pub fn local(root: &Path) -> Result<Self, Error> {
        std::fs::create_dir_all(root)?;
        let store = LocalFileSystem::new_with_prefix(root)
            .map_err(|err| Error::ObjectStore(err.to_string()))?;
        Self::new(Arc::new(store), String::new())
    }

    pub fn s3(bucket: &str, prefix: &str) -> Result<Self, Error> {
        let store = AmazonS3Builder::from_env()
            .with_bucket_name(bucket)
            .build()
            .map_err(|err| Error::ObjectStore(err.to_string()))?;
        Self::new(Arc::new(store), prefix.trim_matches('/').to_string())
    }

    fn new(store: Arc<dyn ObjectStore>, prefix: String) -> Result<Self, Error> {
        let runtime = Runtime::new().map_err(|err| Error::ObjectStore(err.to_string()))?;
        Ok(Self {
            runtime,
            store,
            prefix,
        })
    }

    fn object_path(&self, key: &str) -> ObjectPath {
        if self.prefix.is_empty() {
            ObjectPath::from(key)
        } else {
            ObjectPath::from(format!("{}/{}", self.prefix, key))
        }
    }
}

impl RemoteStore for ObjectRemote {
    fn get(&self, key: &str) -> Result<Vec<u8>, Error> {
        let path = self.object_path(key);
        self.runtime.block_on(async {
            match self.store.get(&path).await {
                Ok(result) => result
                    .bytes()
                    .await
                    .map(|bytes| bytes.to_vec())
                    .map_err(|err| Error::ObjectStore(err.to_string())),
                Err(object_store::Error::NotFound { .. }) => Err(Error::Missing(key.into())),
                Err(err) => Err(Error::ObjectStore(err.to_string())),
            }
        })
    }

    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), Error> {
        let path = self.object_path(key);
        let payload = PutPayload::from(bytes.to_vec());
        self.runtime.block_on(async {
            self.store
                .put(&path, payload)
                .await
                .map(|_| ())
                .map_err(|err| Error::ObjectStore(err.to_string()))
        })
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, Error> {
        let full = if prefix.is_empty() {
            self.prefix.clone()
        } else if self.prefix.is_empty() {
            prefix.to_string()
        } else {
            format!("{}/{}", self.prefix, prefix)
        };
        let path = if full.is_empty() {
            None
        } else {
            Some(ObjectPath::from(full))
        };
        self.runtime.block_on(async {
            let listing = self
                .store
                .list_with_delimiter(path.as_ref())
                .await
                .map_err(|err| Error::ObjectStore(err.to_string()))?;
            let mut keys = Vec::new();
            collect_listing(self, path, listing, &mut keys).await?;
            keys.sort();
            Ok(keys)
        })
    }

    fn delete(&self, key: &str) -> Result<(), Error> {
        let path = self.object_path(key);
        self.runtime.block_on(async {
            match self.store.delete(&path).await {
                Ok(()) => Ok(()),
                Err(object_store::Error::NotFound { .. }) => Ok(()),
                Err(err) => Err(Error::ObjectStore(err.to_string())),
            }
        })
    }
}

async fn collect_listing(
    remote: &ObjectRemote,
    path: Option<ObjectPath>,
    listing: object_store::ListResult,
    keys: &mut Vec<String>,
) -> Result<(), Error> {
    for object in listing.objects {
        let location = object.location.to_string();
        let key = strip_prefix(&remote.prefix, &location);
        if !key.is_empty() {
            keys.push(key);
        }
    }
    for prefix in listing.common_prefixes {
        let nested = remote
            .store
            .list_with_delimiter(Some(&prefix))
            .await
            .map_err(|err| Error::ObjectStore(err.to_string()))?;
        Box::pin(collect_listing(remote, Some(prefix), nested, keys)).await?;
    }
    let _ = path;
    Ok(())
}

fn strip_prefix(prefix: &str, location: &str) -> String {
    if prefix.is_empty() {
        location.trim_start_matches('/').to_string()
    } else {
        location
            .strip_prefix(prefix)
            .unwrap_or(location)
            .trim_start_matches('/')
            .to_string()
    }
}

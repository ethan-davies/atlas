pub mod error;
pub mod folder;
pub mod objects;
pub mod ssh;
pub mod store;
pub mod url;

use std::sync::Arc;

pub use error::Error;
pub use folder::FolderStore;
pub use ssh::{SshStore, sftp_get_commands, sftp_put_commands};
pub use store::RemoteStore;
pub use url::{RemoteUrl, parse_remote_url};

pub fn open_remote(url: &str) -> Result<Arc<dyn RemoteStore>, Error> {
    match parse_remote_url(url)? {
        RemoteUrl::Folder(path) => Ok(Arc::new(FolderStore::open(&path)?)),
        RemoteUrl::File(path) => Ok(Arc::new(objects::ObjectRemote::local(&path)?)),
        RemoteUrl::S3 { bucket, prefix } => {
            Ok(Arc::new(objects::ObjectRemote::s3(&bucket, &prefix)?))
        }
        ssh_url @ RemoteUrl::Ssh { .. } => Ok(Arc::new(SshStore::open(&ssh_url)?)),
    }
}

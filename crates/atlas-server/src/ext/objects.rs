use crate::error::Error;
use crate::repo::HostedRepo;

pub trait ObjectStore: Send + Sync {
    fn open_repo(&self, name: &str) -> Result<HostedRepo, Error>;
    fn list_repos(&self) -> Result<Vec<String>, Error>;
    fn create_repo(&self, name: &str) -> Result<HostedRepo, Error>;
    fn delete_repo(&self, name: &str) -> Result<(), Error>;
}

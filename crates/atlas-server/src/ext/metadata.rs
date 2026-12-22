use crate::error::Error;
use crate::session::Session;

pub trait MetadataStore: Send + Sync {
    fn put_session(&self, session: &Session) -> Result<(), Error>;
    fn get_session(&self, id: &[u8]) -> Result<Session, Error>;
    fn delete_session(&self, id: &[u8]) -> Result<(), Error>;
}

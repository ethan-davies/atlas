use std::collections::HashMap;
use std::sync::Mutex;

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::Error;

#[derive(Default)]
pub struct IdempotencyStore {
    seen: Mutex<HashMap<String, Vec<u8>>>,
}

impl IdempotencyStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn replay<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>, Error> {
        if key.is_empty() {
            return Ok(None);
        }
        let seen = self.seen.lock().expect("idempotency");
        match seen.get(key) {
            Some(bytes) => Ok(Some(serde_json::from_slice(bytes)?)),
            None => Ok(None),
        }
    }

    pub fn remember<T: Serialize>(&self, key: &str, value: &T) -> Result<(), Error> {
        if key.is_empty() {
            return Ok(());
        }
        let mut seen = self.seen.lock().expect("idempotency");
        seen.entry(key.into()).or_insert(serde_json::to_vec(value)?);
        Ok(())
    }
}

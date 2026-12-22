use std::collections::HashMap;
use std::sync::Mutex;

use atlas_sdk::Identity;

pub struct Account {
    pub id: String,
    pub identity: Identity,
    pub kind: String,
}

pub struct AccountStore {
    accounts: Mutex<HashMap<String, Account>>,
}

impl AccountStore {
    pub fn new() -> Self {
        Self {
            accounts: Mutex::new(HashMap::new()),
        }
    }

    pub fn create(&self, id: &str, kind: &str) -> Result<(), String> {
        let identity = Identity::generate().map_err(|err| err.to_string())?;
        self.accounts.lock().expect("accounts").insert(
            id.into(),
            Account {
                id: id.into(),
                identity,
                kind: kind.into(),
            },
        );
        Ok(())
    }

    pub fn ids(&self) -> Vec<String> {
        self.accounts
            .lock()
            .expect("accounts")
            .keys()
            .cloned()
            .collect()
    }

    pub fn get_principal(&self, id: &str) -> Option<Vec<u8>> {
        self.accounts
            .lock()
            .expect("accounts")
            .get(id)
            .map(|account| account.identity.principal_bytes())
    }

    pub fn with<T>(&self, id: &str, f: impl FnOnce(&Account) -> T) -> Option<T> {
        self.accounts.lock().expect("accounts").get(id).map(f)
    }
}

impl Default for AccountStore {
    fn default() -> Self {
        Self::new()
    }
}

use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Default)]
pub struct Notifications {
    items: Mutex<HashMap<String, Vec<String>>>,
}

impl Notifications {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&self, account: &str, message: String) {
        self.items
            .lock()
            .expect("notifications")
            .entry(account.into())
            .or_default()
            .push(message);
    }

    pub fn list(&self, account: &str) -> Vec<String> {
        self.items
            .lock()
            .expect("notifications")
            .get(account)
            .cloned()
            .unwrap_or_default()
    }
}

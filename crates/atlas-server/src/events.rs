use std::sync::{Arc, RwLock};

use atlas_accesslog::AccessState;
use atlas_api::Event;
use atlas_core::PrincipalId;
use tokio::sync::broadcast;

use crate::access::can_read_scope;
use crate::config::{random_bytes, unix_time};
use crate::ext::EventSink;
use crate::session::Session;

#[derive(Clone)]
pub struct EventBus {
    tx: broadcast::Sender<Event>,
    sink: Arc<RwLock<Option<Arc<dyn EventSink>>>>,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBus {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(256);
        Self {
            tx,
            sink: Arc::new(RwLock::new(None)),
        }
    }

    pub fn set_sink(&self, sink: Arc<dyn EventSink>) {
        *self.sink.write().expect("event sink") = Some(sink);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.tx.subscribe()
    }

    pub fn emit(&self, repo: &str, kind: &str, payload: Vec<u8>) {
        let event = Event {
            id: hex::encode(random_bytes::<8>().unwrap_or([0u8; 8])),
            kind: kind.into(),
            repo: repo.into(),
            payload,
            time: unix_time(),
        };
        self.publish(event);
    }

    pub fn publish(&self, event: Event) {
        if let Some(sink) = self.sink.read().expect("event sink").clone() {
            sink.emit(&event);
        }
        let _ = self.tx.send(event);
    }
}

pub fn visible_to(event: &Event, state: &AccessState, session: &Session) -> bool {
    if event.kind.starts_with("ref.")
        && let Ok(name) = std::str::from_utf8(&event.payload)
    {
        return session.allows_ref(name);
    }
    if (event.kind.starts_with("scope.")
        || event.kind.starts_with("publish.")
        || event.kind.starts_with("pr."))
        && event.payload.len() == 16
        && let Ok(scope) = atlas_core::ScopeId::try_from_slice(&event.payload)
    {
        return can_read_scope(state, session, scope);
    }
    state.principals.contains_key(&session.principal) || published_public(state, session.principal)
}

fn published_public(state: &AccessState, principal: PrincipalId) -> bool {
    let _ = principal;
    state
        .scope_by_label("public")
        .ok()
        .is_some_and(|scope| scope.is_published())
}

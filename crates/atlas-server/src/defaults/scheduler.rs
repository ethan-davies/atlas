use std::sync::Arc;

use crate::events::EventBus;
use crate::ext::Scheduler;
use crate::identity::ServerIdentity;
use crate::schedule;

pub struct IntervalScheduler {
    data_dir: std::path::PathBuf,
    identity: Arc<ServerIdentity>,
    events: EventBus,
}

impl IntervalScheduler {
    pub fn new(
        data_dir: std::path::PathBuf,
        identity: Arc<ServerIdentity>,
        events: EventBus,
    ) -> Self {
        Self {
            data_dir,
            identity,
            events,
        }
    }
}

impl Scheduler for IntervalScheduler {
    fn start(&self) {
        schedule::spawn(
            self.data_dir.clone(),
            self.identity.clone(),
            self.events.clone(),
        );
    }
}

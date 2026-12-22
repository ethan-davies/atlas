use atlas_api::Event;

use crate::events::EventBus;
use crate::ext::EventSink;

pub struct BroadcastSink {
    bus: EventBus,
}

impl BroadcastSink {
    pub fn new(bus: EventBus) -> Self {
        Self { bus }
    }
}

impl EventSink for BroadcastSink {
    fn emit(&self, event: &Event) {
        self.bus.publish(event.clone());
    }
}

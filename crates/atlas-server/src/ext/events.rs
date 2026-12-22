use atlas_api::Event;

pub trait EventSink: Send + Sync {
    fn emit(&self, event: &Event);
}

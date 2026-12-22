pub trait Scheduler: Send + Sync {
    fn start(&self);
}

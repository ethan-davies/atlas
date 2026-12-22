pub mod client;
pub mod conformance;
pub mod error;
pub mod identity;

pub use client::{Client, EventSubscription};
pub use error::Error;
pub use identity::{Identity, bootstrap_repository};

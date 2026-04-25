#![doc = include_str!("../README.md")]

mod aead;
mod codec;
mod config;
mod envelope;
pub mod error;
mod extract;
mod keys;
mod layer;
mod state;

pub use config::{SameSite, SessionConfig};
pub use error::{BuildError, SessionRejection};
pub use extract::Session;
pub use keys::SessionKeys;
pub use layer::{SessionLayer, SessionService};

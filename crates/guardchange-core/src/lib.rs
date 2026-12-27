//! GuardChange core: the canonical model, cryptography, policy engine, rotation engine, audit log, store and the
//! service that composes them. Architecture: docs/architecture.md.

pub mod audit;
pub mod crypto;
pub mod error;
pub mod model;
pub mod policy;
pub mod rotation;
pub mod service;
pub mod store;

pub use error::{Error, Kind, Result};

//! DNS server engine for TechnitiumDNSRust.

pub mod acl;
pub mod auth;
pub mod blocklist;
pub mod cache;
pub mod client;
pub mod config;
pub mod control;
pub mod error;
pub mod forwarder;
pub mod pipeline;
pub mod recursor;
pub mod server;
pub mod stats;
pub mod util;
pub mod zone;

pub use error::{Error, Result};

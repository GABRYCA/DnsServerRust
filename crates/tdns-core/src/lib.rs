//! DNS server engine for TechnitiumDNSRust.

pub mod acl;
pub mod apps;
pub mod auth;
pub mod blocklist;
pub mod cache;
pub mod catalog;
pub mod client;
pub mod cluster;
pub mod config;
pub mod control;
pub mod cookies;
pub mod dhcp;
pub mod dnssec;
pub mod dnssec_validate;
pub mod error;
pub mod forwarder;
pub mod ldap;
pub mod pipeline;
pub mod ratelimit;
pub mod recursor;
pub mod release;
pub mod server;
pub mod stats;
pub mod totp;
pub mod tsig;
pub mod update;
pub mod util;
pub mod xfr;
pub mod zone;

pub use error::{Error, Result};

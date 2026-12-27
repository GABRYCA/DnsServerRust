//! DNS wire-format primitives for TechnitiumDNSRust.
//!
//! This crate is a deliberately small, safe layer over
//! [`hickory-proto`](https://docs.rs/hickory-proto) so that the rest of the
//! project does not depend on the exact upstream API surface. Everything that
//! parses untrusted bytes goes through hickory's hardened codec.

pub mod error;
pub mod message;
pub mod name;
pub mod record;
pub mod wire;

pub use error::{ProtoError, Result};

/// Re-exported hickory types used throughout the workspace.
pub mod dns {
    pub use hickory_proto::dnssec::rdata::DNSSECRData;
    pub use hickory_proto::op::{
        Edns, Header, Message, MessageType, Metadata, OpCode, Query, ResponseCode,
    };
    pub use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsOption};
    pub use hickory_proto::rr::rdata::{ANAME, CAA, NAPTR, SSHFP, TLSA};
    pub use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
}

pub use dns::*;

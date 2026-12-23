//! Error type shared by the server engine.

/// Errors produced by the DNS server engine.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("cannot bind {address}: {source}")]
    Bind {
        address: std::net::SocketAddr,
        source: std::io::Error,
    },

    #[error("DNS protocol error: {0}")]
    Proto(#[from] tdns_proto::ProtoError),

    #[error("zone error: {0}")]
    Zone(String),

    #[error("cache error: {0}")]
    Cache(String),

    #[error("upstream error: {0}")]
    Upstream(String),

    #[error("API error: {0}")]
    Api(String),

    #[error("authentication error: {0}")]
    Auth(String),

    /// The password was correct but the account requires a TOTP code (or a
    /// different one): clients should prompt for it.
    #[error("two-factor authentication required")]
    TotpRequired,

    #[error("{0}")]
    Internal(String),
}

impl Error {
    pub fn config(message: impl Into<String>) -> Self {
        Self::Config(message.into())
    }

    pub fn zone(message: impl Into<String>) -> Self {
        Self::Zone(message.into())
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal(message.into())
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

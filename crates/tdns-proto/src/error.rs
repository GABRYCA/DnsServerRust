use std::error::Error as StdError;

/// Errors produced by the DNS protocol layer.
#[derive(Debug, thiserror::Error)]
pub enum ProtoError {
    /// The bytes are not a valid DNS message.
    #[error("malformed DNS message: {0}")]
    Malformed(String),

    /// A message was syntactically valid but semantically unusable as a query.
    #[error("invalid DNS request: {0}")]
    InvalidRequest(String),

    /// Encoding a response failed.
    #[error("could not encode DNS message: {0}")]
    Encode(String),

    /// The DNS name is invalid.
    #[error("invalid DNS name: {0}")]
    Name(String),
}

impl ProtoError {
    pub(crate) fn malformed(err: impl StdError) -> Self {
        Self::Malformed(err.to_string())
    }
}

pub type Result<T, E = ProtoError> = std::result::Result<T, E>;

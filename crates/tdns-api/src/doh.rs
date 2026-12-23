//! DNS-over-HTTPS endpoint (RFC 8484), shared by the HTTP/1.1+2 axum
//! listener and the HTTP/3 listener in [`crate::doh3`].

use std::net::IpAddr;

use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::Engine;
use serde::Deserialize;
use tdns_core::{
    control::ServerControl,
    server::{PacketOutcome, handle_packet},
};
use tdns_proto::message::Transport;

use crate::{ApiState, error::ApiError, request::ClientIp};

const DNS_MESSAGE: &str = "application/dns-message";

/// Maximum accepted DNS wire-message size (the axum route applies the same
/// limit as a body limit; the h3 listener enforces it while reading).
pub(crate) const MAX_DNS_MESSAGE_BYTES: usize = 65_535;

#[derive(Debug, Deserialize)]
pub struct DohQuery {
    dns: Option<String>,
}

/// `GET /dns-query?dns=<base64url>`
pub async fn query_get(
    State(state): State<ApiState>,
    ClientIp(ip): ClientIp,
    Query(params): Query<DohQuery>,
) -> Result<Response, ApiError> {
    let encoded = params
        .dns
        .ok_or_else(|| ApiError::bad_request("missing dns query parameter"))?;
    let packet = decode_base64url(&encoded)?;
    Ok(answer(state.control(), &packet, ip).await.into_axum())
}

/// `POST /dns-query` with an `application/dns-message` body.
pub async fn query_post(
    State(state): State<ApiState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    if !is_dns_message(&headers) {
        return Err(ApiError::bad_request(
            "content-type must be application/dns-message",
        ));
    }
    Ok(answer(state.control(), &body, ip).await.into_axum())
}

/// Framework-neutral DoH result shared by the axum and h3 adapters.
pub(crate) struct DohReply {
    pub status: StatusCode,
    /// True for a successful DNS response (`application/dns-message`).
    pub dns_message: bool,
    pub body: Vec<u8>,
}

impl DohReply {
    pub fn error(status: StatusCode, message: &str) -> Self {
        Self {
            status,
            dns_message: false,
            body: serde_json::json!({ "error": message })
                .to_string()
                .into_bytes(),
        }
    }

    pub fn empty(status: StatusCode) -> Self {
        Self {
            status,
            dns_message: false,
            body: Vec::new(),
        }
    }

    fn into_axum(self) -> Response {
        let mut response = (self.status, self.body).into_response();
        if self.dns_message {
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static(DNS_MESSAGE),
            );
        }
        response
    }
}

async fn answer(control: &ServerControl, packet: &[u8], ip: IpAddr) -> DohReply {
    resolve_request(control, packet, ip).await
}

/// Resolve one DNS wire packet through the shared engine: the same global
/// query bound, recursion ACL and QPM behaviour as plain DoH.
pub(crate) async fn resolve_request(
    control: &ServerControl,
    packet: &[u8],
    ip: IpAddr,
) -> DohReply {
    // DoH is unauthenticated; share the same global query bound as UDP/TCP.
    let _permit = match control.query_limit().acquire_owned().await {
        Ok(permit) => permit,
        Err(_) => return DohReply::empty(StatusCode::INTERNAL_SERVER_ERROR),
    };
    match handle_packet(control, packet, ip, Transport::Doh).await {
        Some(PacketOutcome::Response(response)) => DohReply {
            status: StatusCode::OK,
            dns_message: true,
            body: response,
        },
        // The client exceeded its query-per-minute budget.
        Some(PacketOutcome::RateLimited) => DohReply::empty(StatusCode::TOO_MANY_REQUESTS),
        None => DohReply::error(StatusCode::BAD_REQUEST, "invalid DNS query"),
    }
}

/// Decode the base64url `dns` parameter, tolerating optional padding.
pub(crate) fn decode_base64url(value: &str) -> Result<Vec<u8>, ApiError> {
    let unpadded = value.trim_end_matches('=');
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(unpadded)
        .map_err(|error| ApiError::bad_request(format!("invalid base64url dns parameter: {error}")))
}

/// True when the request declares the RFC 8484 media type.
pub(crate) fn is_dns_message(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .eq_ignore_ascii_case(DNS_MESSAGE)
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_tolerates_padding_and_case() {
        assert_eq!(decode_base64url("aGk").expect("decode"), b"hi");
        assert_eq!(decode_base64url("aGk=").expect("decode"), b"hi");
        assert!(decode_base64url("aGk!").is_err());
    }

    #[test]
    fn content_type_allows_parameters_and_case() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            "Application/DNS-Message; charset=binary"
                .parse()
                .expect("header"),
        );
        assert!(is_dns_message(&headers));
    }
}

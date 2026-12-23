//! DNS-over-HTTPS endpoint (RFC 8484).

use std::net::IpAddr;

use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::Engine;
use serde::Deserialize;
use tdns_core::server::{PacketOutcome, handle_packet};
use tdns_proto::message::Transport;

use crate::{ApiState, error::ApiError, request::ClientIp};

const DNS_MESSAGE: &str = "application/dns-message";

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
    answer(&state, &packet, ip).await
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
    answer(&state, &body, ip).await
}

async fn answer(state: &ApiState, packet: &[u8], ip: IpAddr) -> Result<Response, ApiError> {
    // DoH is unauthenticated; share the same global query bound as UDP/TCP.
    let _permit = state
        .control()
        .query_limit()
        .acquire_owned()
        .await
        .map_err(|_| ApiError::internal("query limiter closed"))?;
    match handle_packet(state.control(), packet, ip, Transport::Doh).await {
        Some(PacketOutcome::Response(response)) => {
            Ok(([(header::CONTENT_TYPE, DNS_MESSAGE)], response).into_response())
        }
        // The client exceeded its query-per-minute budget.
        Some(PacketOutcome::RateLimited) => Ok(StatusCode::TOO_MANY_REQUESTS.into_response()),
        None => Err(ApiError::bad_request("invalid DNS query")),
    }
}

/// Decode the base64url `dns` parameter, tolerating optional padding.
fn decode_base64url(value: &str) -> Result<Vec<u8>, ApiError> {
    let unpadded = value.trim_end_matches('=');
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(unpadded)
        .map_err(|error| ApiError::bad_request(format!("invalid base64url dns parameter: {error}")))
}

/// True when the request declares the RFC 8484 media type.
fn is_dns_message(headers: &HeaderMap) -> bool {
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

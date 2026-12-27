//! Browser-driven DNS stress test.
//!
//! The browser opens one WebSocket per worker and sends real DNS wire
//! queries, so all load originates from the client and the server only
//! resolves one request per frame through the shared query pipeline. The
//! WebSocket is authenticated with a short-lived, single-IP, single-use
//! ticket obtained through the normal bearer-authenticated API. QPM limits
//! are bypassed (an admin explicitly asked for load); the global concurrency
//! bound, recursion policy, cache, blocking, zones and query timeout still
//! apply because every query enters [`ServerControl::resolve_transport`].

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Json,
    extract::{
        Query, State,
        ws::{Message as WsMessage, WebSocket, WebSocketUpgrade},
    },
    response::Response,
};
use bytes::Bytes;
use serde::Deserialize;
use serde_json::{Value, json};
use tdns_core::{
    auth::{Permissions, Principal, Section},
    control::ServerControl,
};
use tdns_proto::{
    dns::MessageType,
    message::{RequestView, Transport, encode_truncated},
    wire,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::debug;

use crate::{
    ApiState,
    error::ApiError,
    request::{ApiJson, ClientIp, require},
};

/// Ticket lifetime: enough to open the worker sockets after the API call.
const TICKET_TTL: Duration = Duration::from_secs(30);
/// Largest number of WebSocket connections one ticket may open.
const MAX_TICKET_CONNECTIONS: usize = 64;
/// Largest number of unexpired tickets kept at once.
const MAX_TICKETS: usize = 128;
/// Largest number of concurrent stress-test WebSocket connections.
const MAX_CONCURRENT_CONNECTIONS: usize = 64;
/// Largest accepted frame (2-byte id + DNS message).
const MAX_FRAME_BYTES: usize = 4096;
/// Largest DNS message accepted inside a frame.
const MAX_DNS_MESSAGE_BYTES: usize = MAX_FRAME_BYTES - 2;

#[derive(Debug)]
struct Ticket {
    expires: Instant,
    ip: IpAddr,
    remaining: usize,
}

/// In-memory ticket store and connection bound for the stress endpoint.
#[derive(Debug)]
pub(crate) struct StressState {
    tickets: Mutex<HashMap<String, Ticket>>,
    connections: Arc<Semaphore>,
}

impl StressState {
    pub(crate) fn new() -> Self {
        Self {
            tickets: Mutex::new(HashMap::new()),
            connections: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS)),
        }
    }

    fn prune(&self, tickets: &mut HashMap<String, Ticket>) {
        let now = Instant::now();
        tickets.retain(|_, ticket| ticket.expires > now);
    }

    fn issue(&self, ip: IpAddr, connections: usize) -> Result<String, ApiError> {
        let mut tickets = self
            .tickets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.prune(&mut tickets);
        if tickets.len() >= MAX_TICKETS {
            return Err(ApiError::service_unavailable(
                "too many pending stress test tickets; try again shortly",
            ));
        }
        let token = hex::encode(rand::random::<[u8; 32]>());
        tickets.insert(
            token.clone(),
            Ticket {
                expires: Instant::now() + TICKET_TTL,
                ip,
                remaining: connections,
            },
        );
        Ok(token)
    }

    /// Consume one connection from `token` for `ip`.
    fn claim(&self, token: &str, ip: IpAddr) -> bool {
        let mut tickets = self
            .tickets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.prune(&mut tickets);
        let Some(ticket) = tickets.get_mut(token) else {
            return false;
        };
        if ticket.ip != ip || ticket.remaining == 0 {
            return false;
        }
        ticket.remaining -= 1;
        if ticket.remaining == 0 {
            tickets.remove(token);
        }
        true
    }

    fn try_connection(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.connections).try_acquire_owned().ok()
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StressTicketRequest {
    /// Number of WebSocket workers the ticket will open.
    #[serde(default = "default_workers")]
    connections: usize,
}

fn default_workers() -> usize {
    16
}

/// `POST /api/stress/ticket` - issue a short-lived WebSocket ticket.
pub async fn ticket(
    State(state): State<ApiState>,
    ClientIp(ip): ClientIp,
    axum::Extension(principal): axum::Extension<Principal>,
    ApiJson(body): ApiJson<StressTicketRequest>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Administration, Permissions::MODIFY)?;
    if !(1..=MAX_TICKET_CONNECTIONS).contains(&body.connections) {
        return Err(ApiError::bad_request(format!(
            "connections must be between 1 and {MAX_TICKET_CONNECTIONS}"
        )));
    }
    let token = state.stress.issue(ip, body.connections)?;
    Ok(Json(json!({
        "ticket": token,
        "expiresInSecs": TICKET_TTL.as_secs(),
        "connections": body.connections,
    })))
}

#[derive(Debug, Deserialize)]
pub struct StreamQuery {
    ticket: String,
}

/// `GET /api/stress/stream?ticket=...` - WebSocket carrying DNS wire frames.
///
/// Client frame: `u16` big-endian request id followed by one DNS query
/// message. Server frame: the same two id bytes, one status byte (`0` =
/// response follows, `1` = invalid query, `2` = dropped) and, on status `0`,
/// the DNS wire response.
pub async fn stream(
    State(state): State<ApiState>,
    ClientIp(ip): ClientIp,
    Query(params): Query<StreamQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    if !state.stress.claim(&params.ticket, ip) {
        return Err(ApiError::unauthorized(
            "invalid or expired stress test ticket",
        ));
    }
    let Some(permit) = state.stress.try_connection() else {
        return Err(ApiError::service_unavailable(
            "too many concurrent stress test connections",
        ));
    };
    let control = state.control_arc();
    Ok(ws
        .max_message_size(MAX_FRAME_BYTES)
        .max_frame_size(MAX_FRAME_BYTES)
        .on_upgrade(move |socket| serve_socket(socket, control, ip, permit)))
}

async fn serve_socket(
    mut socket: WebSocket,
    control: Arc<ServerControl>,
    ip: IpAddr,
    _permit: OwnedSemaphorePermit,
) {
    while let Some(message) = socket.recv().await {
        match message {
            Ok(WsMessage::Binary(frame)) => {
                let reply = handle_frame(&control, &frame, ip).await;
                if socket
                    .send(WsMessage::Binary(Bytes::from(reply)))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Ok(WsMessage::Close(_)) | Err(_) => break,
            Ok(_) => {}
        }
    }
    debug!("stress test connection closed");
}

async fn handle_frame(control: &ServerControl, frame: &[u8], ip: IpAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    if frame.len() < 2 {
        out.extend_from_slice(&[0, 0, 1]);
        return out;
    }
    out.extend_from_slice(&frame[..2]);
    let packet = &frame[2..];
    if packet.is_empty() || packet.len() > MAX_DNS_MESSAGE_BYTES {
        out.push(1);
        return out;
    }
    let message = match wire::decode(packet) {
        Ok(message) => message,
        Err(_) => {
            out.push(1);
            return out;
        }
    };
    if message.metadata.message_type != MessageType::Query {
        out.push(1);
        return out;
    }
    let request = match RequestView::new(&message) {
        Ok(request) => request,
        Err(_) => {
            out.push(1);
            return out;
        }
    };
    // Share the global in-flight query bound with the DNS transports and DoH.
    let permit = match control.query_limit().acquire_owned().await {
        Ok(permit) => permit,
        Err(_) => {
            out.push(2);
            return out;
        }
    };
    let response = control
        .resolve_transport(&request, ip, Transport::Doh)
        .await;
    drop(permit);
    let Some(response) = response else {
        out.push(2);
        return out;
    };
    match encode_truncated(&response, Transport::Tcp, MAX_DNS_MESSAGE_BYTES as u16) {
        Ok(bytes) => {
            out.push(0);
            out.extend_from_slice(&bytes);
        }
        Err(_) => out.push(1),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_is_single_ip_and_bounded() {
        let state = StressState::new();
        let ip = "192.0.2.1".parse().unwrap();
        let other = "192.0.2.2".parse().unwrap();
        let token = state.issue(ip, 2).unwrap();
        assert!(!state.claim(&token, other));
        assert!(state.claim(&token, ip));
        assert!(state.claim(&token, ip));
        assert!(!state.claim(&token, ip));
    }
}

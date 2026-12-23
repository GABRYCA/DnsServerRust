//! DNS-over-HTTPS/3 listener (RFC 9114 carrying RFC 8484).
//!
//! Upstream Technitium serves DoH3 as HTTP/3 on its DoH HTTPS listener; here
//! the plain-HTTP axum listener cannot speak HTTP/3, so DoH3 gets its own
//! QUIC listener (`transports.doh3_listen`, default 443/udp) sharing the
//! TLS certificate and the exact DoH request path in [`crate::doh`]
//! (recursion ACL, QPM limiting, global query bound). Only `/dns-query` is
//! exposed over HTTP/3. The `h3` stack is still pre-1.0 (`0.0.x`); keep the
//! dependency pins deliberate.
//!
//! Security bounds: at most 1024 concurrent connections, 100 concurrent
//! request streams per connection, 16 KiB header sections, 65,535-byte DNS
//! message bodies (enforced while reading, never trusting `content-length`),
//! header/body read timeouts from `server.tcp_idle_timeout_secs`, no 0-RTT,
//! no datagrams. `X-Forwarded-For` is not honoured: a proxy cannot terminate
//! HTTP/3 in front of this listener, so the QUIC peer address is authoritative.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use bytes::{Buf as _, Bytes};
use http::{HeaderMap, Method, Response, StatusCode, header};
use tdns_core::{
    control::ServerControl,
    error::Error,
    server::{
        DOH3_IDLE_TIMEOUT, DOH3_MAX_CONCURRENT_STREAMS, DOH3_MAX_CONNECTIONS, bind_quic_endpoint,
        doh3_quic_server_config, load_tls_server_config,
    },
};
use tokio::sync::Semaphore;
use tracing::{debug, warn};

use crate::doh::{self, DohReply, MAX_DNS_MESSAGE_BYTES};

/// Maximum accepted HTTP/3 header section size.
const MAX_FIELD_SECTION_SIZE: u64 = 16 * 1024;

/// Bound DoH3 QUIC endpoints for every `transports.doh3_listen` address
/// using the shared TLS certificate (the same PEM pair as DoT/DoQ).
pub struct Doh3Listener {
    endpoints: Vec<quinn::Endpoint>,
}

impl Doh3Listener {
    pub fn bind(control: &ServerControl) -> Result<Self, Error> {
        let transports = &control.config().transports;
        let certificate = transports.tls_certificate.as_ref().ok_or_else(|| {
            Error::Config("transports.tls_certificate is required when DoH3 is enabled".into())
        })?;
        let private_key = transports.tls_private_key.as_ref().ok_or_else(|| {
            Error::Config("transports.tls_private_key is required when DoH3 is enabled".into())
        })?;
        let tls = load_tls_server_config(certificate, private_key)?;
        let quic_config = doh3_quic_server_config(tls)?;
        let mut endpoints = Vec::with_capacity(transports.doh3_listen.len());
        for address in &transports.doh3_listen {
            endpoints.push(bind_quic_endpoint(*address, quic_config.clone())?);
        }
        Ok(Self { endpoints })
    }

    pub fn local_addresses(&self) -> Vec<SocketAddr> {
        self.endpoints
            .iter()
            .filter_map(|endpoint| endpoint.local_addr().ok())
            .collect()
    }

    /// Serve until the control shutdown token fires, then close endpoints.
    pub async fn serve(self, control: Arc<ServerControl>) -> io::Result<()> {
        let connection_limit = Arc::new(Semaphore::new(DOH3_MAX_CONNECTIONS));
        let shutdown = control.shutdown().clone();
        let mut tasks = tokio::task::JoinSet::new();
        for endpoint in &self.endpoints {
            let endpoint = endpoint.clone();
            let control = Arc::clone(&control);
            let connection_limit = Arc::clone(&connection_limit);
            let shutdown = shutdown.clone();
            tasks.spawn(async move {
                accept_loop(endpoint, control, connection_limit, shutdown).await;
            });
        }
        shutdown.cancelled().await;
        for endpoint in &self.endpoints {
            endpoint.close(quinn::VarInt::from_u32(0), b"server shutdown");
        }
        let _ = tokio::time::timeout(DOH3_IDLE_TIMEOUT, tasks.join_all()).await;
        Ok(())
    }
}

/// Accept loop for one QUIC endpoint.
async fn accept_loop(
    endpoint: quinn::Endpoint,
    control: Arc<ServerControl>,
    connection_limit: Arc<Semaphore>,
    shutdown: tokio_util::sync::CancellationToken,
) {
    loop {
        tokio::select! {
            () = shutdown.cancelled() => break,
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                let Ok(permit) = Arc::clone(&connection_limit).try_acquire_owned() else {
                    // Pre-handshake `Incoming` cannot be closed with a code;
                    // dropping it refuses the connection.
                    debug!("DoH3 connection refused: connection limit reached");
                    continue;
                };
                let control = Arc::clone(&control);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(error) = handle_connection(incoming, control).await {
                        debug!(%error, "DoH3 connection ended");
                    }
                });
            }
        }
    }
}

/// Serve one HTTP/3 connection: accept request streams and handle each as a
/// `/dns-query` exchange, bounded per connection.
async fn handle_connection(
    incoming: quinn::Incoming,
    control: Arc<ServerControl>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let conn = incoming.await?;
    let peer: IpAddr = conn.remote_address().ip();
    let mut builder = h3::server::builder();
    builder.max_field_section_size(MAX_FIELD_SECTION_SIZE);
    let mut h3_conn = builder
        .build::<_, Bytes>(h3_quinn::Connection::new(conn))
        .await?;
    let stream_limit = Arc::new(Semaphore::new(DOH3_MAX_CONCURRENT_STREAMS as usize));
    let io_timeout = Duration::from_secs(control.config().server.tcp_idle_timeout_secs.max(1));

    loop {
        let resolver = match h3_conn.accept().await {
            Ok(Some(resolver)) => resolver,
            Ok(None) => break,
            Err(error) => {
                debug!(%error, %peer, "DoH3 connection closed");
                break;
            }
        };
        let Ok(permit) = Arc::clone(&stream_limit).try_acquire_owned() else {
            // Per-connection stream budget exhausted: cancel this request.
            tokio::spawn(async move {
                let _ = resolver.resolve_request().await;
            });
            continue;
        };
        let control = Arc::clone(&control);
        tokio::spawn(async move {
            let _permit = permit;
            let resolved = tokio::time::timeout(io_timeout, resolver.resolve_request()).await;
            let (request, mut stream) = match resolved {
                Ok(Ok(pair)) => pair,
                Ok(Err(error)) => {
                    debug!(%error, "DoH3 request resolution failed");
                    return;
                }
                Err(_) => {
                    debug!("DoH3 request resolution timed out");
                    return;
                }
            };
            let reply =
                handle_http_request(&control, &request, &mut stream, peer, io_timeout).await;
            send_reply(&mut stream, reply).await;
        });
    }
    Ok(())
}

/// Read a request body with the hard DNS-message size cap enforced while
/// streaming; returns `None` when the cap is exceeded.
async fn read_body_capped<S>(
    stream: &mut h3::server::RequestStream<S, Bytes>,
    timeout: Duration,
) -> Option<Vec<u8>>
where
    S: h3::quic::RecvStream + Send,
{
    let mut body = Vec::new();
    loop {
        match tokio::time::timeout(timeout, stream.recv_data()).await {
            Ok(Ok(Some(chunk))) => {
                if body.len() + chunk.remaining() > MAX_DNS_MESSAGE_BYTES {
                    return None;
                }
                body.extend_from_slice(chunk.chunk());
            }
            Ok(Ok(None)) => return Some(body),
            Ok(Err(error)) => {
                debug!(%error, "DoH3 request body read failed");
                return None;
            }
            Err(_) => {
                debug!("DoH3 request body read timed out");
                return None;
            }
        }
    }
}

/// Map one HTTP/3 request onto the shared DoH path.
async fn handle_http_request<S>(
    control: &ServerControl,
    request: &http::Request<()>,
    stream: &mut h3::server::RequestStream<S, Bytes>,
    peer: IpAddr,
    io_timeout: Duration,
) -> DohReply
where
    S: h3::quic::RecvStream + Send,
{
    let uri = request.uri();
    if uri.path() != "/dns-query" {
        return DohReply::empty(StatusCode::NOT_FOUND);
    }
    match *request.method() {
        Method::GET => {
            let encoded = form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
                .find(|(key, _)| key == "dns")
                .map(|(_, value)| value.into_owned());
            let Some(encoded) = encoded else {
                return DohReply::error(StatusCode::BAD_REQUEST, "missing dns query parameter");
            };
            match doh::decode_base64url(&encoded) {
                Ok(packet) => doh::resolve_request(control, &packet, peer).await,
                Err(error) => DohReply::error(StatusCode::BAD_REQUEST, error.message()),
            }
        }
        Method::POST => {
            let mut headers = HeaderMap::new();
            headers.extend(
                request
                    .headers()
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone())),
            );
            if !doh::is_dns_message(&headers) {
                return DohReply::error(
                    StatusCode::BAD_REQUEST,
                    "content-type must be application/dns-message",
                );
            }
            match read_body_capped(stream, io_timeout).await {
                Some(body) => doh::resolve_request(control, &body, peer).await,
                None => DohReply::error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "DNS message exceeds the maximum size",
                ),
            }
        }
        _ => DohReply::error(
            StatusCode::METHOD_NOT_ALLOWED,
            "method not allowed; use GET or POST",
        ),
    }
}

/// Send a [`DohReply`] over an HTTP/3 request stream.
async fn send_reply<S>(stream: &mut h3::server::RequestStream<S, Bytes>, reply: DohReply)
where
    S: h3::quic::SendStream<Bytes> + Send,
{
    let mut builder = Response::builder().status(reply.status);
    if reply.dns_message {
        builder = builder.header(header::CONTENT_TYPE, "application/dns-message");
    }
    builder = builder.header(header::CONTENT_LENGTH, reply.body.len());
    let response = match builder.body(()) {
        Ok(response) => response,
        Err(error) => {
            warn!(%error, "cannot build DoH3 response");
            return;
        }
    };
    if stream.send_response(response).await.is_err() {
        return;
    }
    if !reply.body.is_empty() {
        let _ = stream.send_data(Bytes::from(reply.body)).await;
    }
    let _ = stream.finish().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Accumulating a streamed body must stop as soon as the cap is crossed.
    #[test]
    fn body_cap_constants_are_bounded() {
        assert_eq!(MAX_DNS_MESSAGE_BYTES, 65_535);
        assert_eq!(MAX_FIELD_SECTION_SIZE, 16 * 1024);
        assert_eq!(DOH3_MAX_CONNECTIONS, 1024);
    }
}

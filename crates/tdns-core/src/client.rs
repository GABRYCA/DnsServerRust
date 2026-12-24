//! Low-level DNS exchange with an upstream server over UDP, TCP, TLS
//! (DoT, RFC 7858) or HTTPS (DoH, RFC 8484). Every exchange is bounded by
//! one overall deadline and its response is validated against the query
//! (message ID, question, and — for 0x20 — exact name case).

use std::{net::SocketAddr, sync::Arc, time::Duration};

use tdns_proto::{
    dns::{Message, MessageType, Name},
    name::NameExt,
    wire,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::{Instant, timeout},
};
use tokio_rustls::TlsConnector;

use crate::{
    error::{Error, Result},
    util,
};

/// Largest accepted DoH response body (a DNS message cannot exceed the
/// 16-bit TCP length prefix).
const MAX_DOH_BODY_BYTES: usize = 65_535;

/// Build the rustls client configuration for DoQ upstreams (RFC 9250).
///
/// Same trust roots as DoT/DoH; ALPN offers `doq`, which a DoQ server
/// requires. Built once per forwarder like the DoT config so a broken setup
/// fails at startup instead of mid-query.
pub fn doq_client_config() -> Result<Arc<rustls::ClientConfig>> {
    let provider = util::install_crypto_provider();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .roots
        .extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| {
            Error::Config(format!(
                "unsupported TLS versions for DoQ upstream: {error}"
            ))
        })?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"doq".to_vec()];
    Ok(Arc::new(config))
}

/// Send `query` over QUIC (DoQ, RFC 9250) to `upstream`, verifying the peer
/// against `server_name`. Each query uses one bidirectional stream carrying
/// the 2-byte length-prefixed message; the DNS ID is zeroed on the wire as
/// the RFC requires and restored for validation. There is never a plaintext
/// fallback.
pub async fn exchange_doq(
    query: &Message,
    upstream: SocketAddr,
    server_name: &str,
    tls: &Arc<rustls::ClientConfig>,
    budget: Duration,
    strict_case: bool,
) -> Result<Message> {
    let server_name = server_name.trim().trim_end_matches('.').to_owned();
    let deadline = Instant::now() + budget;

    let bind = if upstream.is_ipv4() {
        SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))
    };
    let mut endpoint = quinn::Endpoint::client(bind).map_err(|error| {
        Error::Upstream(format!("cannot open QUIC socket for {upstream}: {error}"))
    })?;

    // ALPN must be set on the rustls configuration before it becomes a QUIC
    // config (rustls asserts a QUIC cipher suite during the conversion).
    let mut client_tls = Arc::unwrap_or_clone(Arc::clone(tls));
    client_tls.alpn_protocols = vec![b"doq".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls)
        .map_err(|error| Error::Upstream(format!("invalid QUIC TLS configuration: {error}")))?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));

    let connecting = endpoint
        .connect(upstream, &server_name)
        .map_err(|error| Error::Upstream(format!("DoQ connect to {upstream} failed: {error}")))?;
    let connection = within(
        deadline,
        connecting,
        &format!("QUIC handshake with {upstream}"),
    )
    .await
    .map_err(|error| {
        Error::Upstream(format!(
            "QUIC handshake with {upstream} as {server_name} failed: {error}"
        ))
    })?
    .map_err(|error| {
        Error::Upstream(format!(
            "QUIC handshake with {upstream} as {server_name} failed: {error}"
        ))
    })?;

    // RFC 9250 §4.2.1: the DNS message ID must be zero on the wire.
    let mut wire_query = query.clone();
    wire_query.metadata.id = 0;
    let framed = wire::tcp_frame(&wire::encode(&wire_query)?)?;

    let (mut send, mut recv) = within(
        deadline,
        connection.open_bi(),
        &format!("opening DoQ stream to {upstream}"),
    )
    .await
    .map_err(|error| Error::Upstream(format!("timed out opening DoQ stream: {error}")))?
    .map_err(|error| Error::Upstream(format!("cannot open DoQ stream to {upstream}: {error}")))?;
    within(
        deadline,
        send.write_all(&framed),
        &format!("sending DoQ query to {upstream}"),
    )
    .await
    .map_err(|error| Error::Upstream(format!("timed out sending DoQ query: {error}")))?
    .map_err(|error| Error::Upstream(format!("cannot send DoQ query to {upstream}: {error}")))?;
    send.finish()
        .map_err(|error| Error::Upstream(format!("DoQ finish to {upstream} failed: {error}")))?;

    let mut length = [0u8; 2];
    within(
        deadline,
        recv.read_exact(&mut length),
        &format!("DoQ response from {upstream}"),
    )
    .await
    .map_err(|error| Error::Upstream(format!("timed out reading DoQ length: {error}")))?
    .map_err(|error| Error::Upstream(format!("cannot read DoQ length from {upstream}: {error}")))?;
    let length = usize::from(u16::from_be_bytes(length));
    if length == 0 {
        return Err(Error::Upstream(format!(
            "empty DoQ response from {upstream}"
        )));
    }
    let mut buffer = vec![0u8; length];
    within(
        deadline,
        recv.read_exact(&mut buffer),
        &format!("DoQ response from {upstream}"),
    )
    .await
    .map_err(|error| Error::Upstream(format!("timed out reading DoQ response: {error}")))?
    .map_err(|error| {
        Error::Upstream(format!("cannot read DoQ response from {upstream}: {error}"))
    })?;

    // Restore the ID we zeroed before validating the reply.
    let mut response = wire::decode(&buffer)?;
    response.metadata.id = query.metadata.id;
    if !validate_response_with(query, &response, strict_case) {
        return Err(Error::Upstream(format!(
            "mismatched DoQ response from {upstream}"
        )));
    }
    // Closing the endpoint drops the connection; the query is complete.
    endpoint.close(0u32.into(), b"done");
    Ok(response)
}

/// Send `query` over UDP, falling back to TCP when the response is truncated.
pub async fn exchange_udp(
    query: &Message,
    upstream: SocketAddr,
    budget: Duration,
) -> Result<Message> {
    exchange_udp_with(query, upstream, budget, false).await
}

/// Like [`exchange_udp`], but the response question must echo the query name
/// with exactly the same letter case (0x20 encoding).
pub async fn exchange_udp_strict_case(
    query: &Message,
    upstream: SocketAddr,
    budget: Duration,
) -> Result<Message> {
    exchange_udp_with(query, upstream, budget, true).await
}

async fn exchange_udp_with(
    query: &Message,
    upstream: SocketAddr,
    budget: Duration,
    strict_case: bool,
) -> Result<Message> {
    let bind: SocketAddr = if upstream.is_ipv4() {
        "0.0.0.0:0".parse().expect("valid bind address")
    } else {
        "[::]:0".parse().expect("valid bind address")
    };
    let socket = UdpSocket::bind(bind).await?;
    // connect() makes the kernel drop datagrams from any other source.
    socket.connect(upstream).await?;
    socket.send(&wire::encode(query)?).await?;

    let deadline = Instant::now() + budget;
    let mut buffer = vec![0u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::Upstream(format!("timed out waiting for {upstream}")));
        }
        let received = timeout(remaining, socket.recv(&mut buffer))
            .await
            .map_err(|_| Error::Upstream(format!("timed out waiting for {upstream}")))??;
        if received == buffer.len() {
            // The datagram filled the buffer and may have been truncated by
            // the kernel; retry over TCP rather than silently dropping it.
            return exchange_tcp_with(query, upstream, budget, strict_case).await;
        }
        if let Ok(response) = wire::decode(&buffer[..received])
            && validate_response_with(query, &response, strict_case)
        {
            if response.metadata.truncation {
                return exchange_tcp_with(query, upstream, budget, strict_case).await;
            }
            return Ok(response);
        }
        // Ignore malformed, spoofed or mismatched datagrams.
    }
}

/// Send `query` over a length-prefixed TCP connection.
pub async fn exchange_tcp(
    query: &Message,
    upstream: SocketAddr,
    budget: Duration,
) -> Result<Message> {
    exchange_tcp_with(query, upstream, budget, false).await
}

/// Like [`exchange_tcp`], with the 0x20 case check on the echoed question.
pub async fn exchange_tcp_strict_case(
    query: &Message,
    upstream: SocketAddr,
    budget: Duration,
) -> Result<Message> {
    exchange_tcp_with(query, upstream, budget, true).await
}

async fn exchange_tcp_with(
    query: &Message,
    upstream: SocketAddr,
    budget: Duration,
    strict_case: bool,
) -> Result<Message> {
    let deadline = Instant::now() + budget;
    let mut stream = within(
        deadline,
        TcpStream::connect(upstream),
        &format!("connecting to {upstream}"),
    )
    .await??;
    stream.set_nodelay(true)?;
    exchange_streamed(
        &mut stream,
        query,
        deadline,
        strict_case,
        &format!("TCP query to {upstream}"),
    )
    .await
}

/// Write `query` length-prefixed over `stream` and read one framed
/// response back, both bounded by `deadline`. Shared by TCP and DoT so
/// the framing and validation logic exist exactly once.
async fn exchange_streamed<S>(
    stream: &mut S,
    query: &Message,
    deadline: Instant,
    strict_case: bool,
    label: &str,
) -> Result<Message>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let framed = wire::tcp_frame(&wire::encode(query)?)?;
    within(deadline, stream.write_all(&framed), label).await??;
    within(deadline, stream.flush(), label).await??;

    let mut length = [0u8; 2];
    within(deadline, stream.read_exact(&mut length), label).await??;
    let length = usize::from(u16::from_be_bytes(length));
    if length == 0 {
        return Err(Error::Upstream(format!("empty response for {label}")));
    }
    let mut buffer = vec![0u8; length];
    within(deadline, stream.read_exact(&mut buffer), label).await??;
    let response = wire::decode(&buffer)?;
    if !validate_response_with(query, &response, strict_case) {
        return Err(Error::Upstream(format!("mismatched response for {label}")));
    }
    Ok(response)
}

/// Run `future` under the time left until `deadline`, reporting expiry as
/// an upstream timeout mentioning `what`. Connect, (TLS) handshake, write
/// and read all share one budget this way instead of stacking timeouts.
async fn within<F>(deadline: Instant, future: F, what: &str) -> Result<F::Output>
where
    F: std::future::Future,
{
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(Error::Upstream(format!("timed out {what}")));
    }
    timeout(remaining, future)
        .await
        .map_err(|_| Error::Upstream(format!("timed out {what}")))
}

/// Build the rustls client configuration for DoT upstreams. Trust roots
/// come from webpki-roots (Mozilla's set, the same one reqwest's rustls
/// stack uses) so DoT and DoH certificate validation cannot drift apart.
/// ALPN offers `dot` (RFC 7858); servers that negotiate nothing still
/// work because only the client side offers it.
pub fn tls_client_config() -> Result<Arc<rustls::ClientConfig>> {
    let provider = util::install_crypto_provider();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .roots
        .extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| {
            Error::Config(format!(
                "unsupported TLS versions for DoT upstream: {error}"
            ))
        })?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"dot".to_vec()];
    Ok(Arc::new(config))
}

/// Send `query` over TLS (DoT) to `upstream`, verifying the peer against
/// `server_name` (a DNS name or IP literal). Certificate, handshake and
/// timeout failures are errors — there is never a plaintext downgrade.
pub async fn exchange_tls(
    query: &Message,
    upstream: SocketAddr,
    server_name: &str,
    tls: &Arc<rustls::ClientConfig>,
    budget: Duration,
    strict_case: bool,
) -> Result<Message> {
    let name = rustls::pki_types::ServerName::try_from(
        server_name.trim().trim_end_matches('.').to_owned(),
    )
    .map_err(|_| {
        Error::Upstream(format!(
            "invalid TLS server name {server_name:?} for {upstream}"
        ))
    })?;
    let deadline = Instant::now() + budget;
    let stream = within(
        deadline,
        TcpStream::connect(upstream),
        &format!("connecting to {upstream}"),
    )
    .await??;
    let connector = TlsConnector::from(Arc::clone(tls));
    let mut stream = within(
        deadline,
        connector.connect(name, stream),
        &format!("TLS handshake with {upstream}"),
    )
    .await
    .map_err(|error| {
        Error::Upstream(format!(
            "TLS handshake with {upstream} as {server_name} failed: {error}"
        ))
    })??;
    exchange_streamed(
        &mut stream,
        query,
        deadline,
        strict_case,
        &format!("DoT query to {upstream}"),
    )
    .await
}

/// Send `query` as a DNS-over-HTTPS POST (RFC 8484 wire format) and
/// validate the wire response. `client` must be built with redirects
/// disabled (the forwarder does this): a redirect would leak the query
/// to an unconfigured origin. The body is capped at 65 535 bytes while
/// streaming; `Content-Length` is never trusted.
pub async fn exchange_https(
    query: &Message,
    client: &reqwest::Client,
    url: &reqwest::Url,
    budget: Duration,
    strict_case: bool,
) -> Result<Message> {
    let deadline = Instant::now() + budget;
    let label = format!("DoH query to {url}");
    let to_upstream = |error: reqwest::Error| Error::Upstream(format!("{label} failed: {error}"));
    let mut response = within(
        deadline,
        client
            .post(url.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/dns-message")
            .header(reqwest::header::ACCEPT, "application/dns-message")
            .body(wire::encode(query)?)
            .send(),
        &label,
    )
    .await?
    .map_err(to_upstream)?;
    if !response.status().is_success() {
        return Err(Error::Upstream(format!(
            "DoH upstream {url} returned HTTP {}",
            response.status()
        )));
    }
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if !content_type.contains("application/dns-message") {
        return Err(Error::Upstream(format!(
            "DoH upstream {url} returned unexpected content type {content_type:?}"
        )));
    }
    let mut body = Vec::new();
    loop {
        let Some(chunk) = within(deadline, response.chunk(), &label)
            .await?
            .map_err(to_upstream)?
        else {
            break;
        };
        body.extend_from_slice(&chunk);
        if body.len() > MAX_DOH_BODY_BYTES {
            return Err(Error::Upstream(format!(
                "DoH response from {url} exceeds {MAX_DOH_BODY_BYTES} bytes"
            )));
        }
    }
    let response = wire::decode(&body)?;
    if !validate_response_with(query, &response, strict_case) {
        return Err(Error::Upstream(format!(
            "mismatched DoH response from {url}"
        )));
    }
    Ok(response)
}

/// A response is only accepted when it echoes our ID and question.
pub fn validate_response(query: &Message, response: &Message) -> bool {
    validate_response_with(query, response, false)
}

/// Like [`validate_response`], also requiring the question name to be echoed
/// with exactly the same letter case (0x20 encoding, used when upstream
/// queries randomise their case).
pub fn validate_response_strict_case(query: &Message, response: &Message) -> bool {
    validate_response_with(query, response, true)
}

fn validate_response_with(query: &Message, response: &Message, strict_case: bool) -> bool {
    response.metadata.message_type == MessageType::Response
        && response.metadata.id == query.metadata.id
        && response.queries.len() == query.queries.len()
        && response
            .queries
            .iter()
            .zip(query.queries.iter())
            .all(|(a, b)| {
                a.query_type() == b.query_type()
                    && a.query_class() == b.query_class()
                    && if strict_case {
                        name_case_matches(a.name(), b.name())
                    } else {
                        a.name().canonical() == b.name().canonical()
                    }
            })
}

/// Exact byte comparison of every label, plus the case-insensitive equality
/// check (and fully-qualified flag) as a sanity backstop.
fn name_case_matches(a: &Name, b: &Name) -> bool {
    a.iter().eq(b.iter()) && a == b
}

#[cfg(test)]
mod tests {
    use tdns_proto::dns::{Message, Query, RecordType};

    use super::*;

    fn name(value: &str) -> Name {
        Name::from_ascii(value).unwrap()
    }

    fn query(qname: &str) -> Message {
        let mut message = Message::query();
        message.metadata.id = 0x4242;
        message.add_query(Query::query(name(qname), RecordType::A));
        message
    }

    fn echo(query: &Message, qname: &str) -> Message {
        let mut response = Message::response(query.metadata.id, query.metadata.op_code);
        response.add_query(Query::query(name(qname), RecordType::A));
        response
    }

    #[test]
    fn strict_case_requires_an_exact_echo() {
        let sent = query("wWw.ExAmPlE.CoM.");
        let exact = echo(&sent, "wWw.ExAmPlE.CoM.");
        assert!(validate_response(&sent, &exact));
        assert!(validate_response_strict_case(&sent, &exact));

        let lowercased = echo(&sent, "www.example.com.");
        assert!(
            validate_response(&sent, &lowercased),
            "case-insensitive by default"
        );
        assert!(
            !validate_response_strict_case(&sent, &lowercased),
            "0x20 rejects a case change"
        );

        // Same name, one label's case flipped.
        let flipped = echo(&sent, "wWw.ExAmPlE.cOm.");
        assert!(validate_response(&sent, &flipped));
        assert!(!validate_response_strict_case(&sent, &flipped));
    }

    #[test]
    fn strict_case_still_rejects_wrong_names_and_ids() {
        let sent = query("example.com.");
        assert!(!validate_response_strict_case(
            &sent,
            &echo(&sent, "example.net.")
        ));
        let mut wrong_id = echo(&sent, "example.com.");
        wrong_id.metadata.id = 1;
        assert!(!validate_response_strict_case(&sent, &wrong_id));
        let mut wrong_type = echo(&sent, "example.com.");
        wrong_type.queries[0] = Query::query(name("example.com."), RecordType::AAAA);
        assert!(!validate_response_strict_case(&sent, &wrong_type));
    }
}

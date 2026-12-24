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
    config::{ProxyConfig, ProxyScheme},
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
    exchange_udp_with(query, upstream, budget, false, None).await
}

/// Like [`exchange_udp`], but any TCP fallback goes through `proxy`.
pub async fn exchange_udp_proxied(
    query: &Message,
    upstream: SocketAddr,
    budget: Duration,
    strict_case: bool,
    proxy: Option<&Proxy>,
) -> Result<Message> {
    exchange_udp_with(query, upstream, budget, strict_case, proxy).await
}

/// Like [`exchange_udp`], but the response question must echo the query name
/// with exactly the same letter case (0x20 encoding).
pub async fn exchange_udp_strict_case(
    query: &Message,
    upstream: SocketAddr,
    budget: Duration,
) -> Result<Message> {
    exchange_udp_with(query, upstream, budget, true, None).await
}

async fn exchange_udp_with(
    query: &Message,
    upstream: SocketAddr,
    budget: Duration,
    strict_case: bool,
    proxy: Option<&Proxy>,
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
            return exchange_tcp_with(query, upstream, budget, strict_case, proxy).await;
        }
        if let Ok(response) = wire::decode(&buffer[..received])
            && validate_response_with(query, &response, strict_case)
        {
            if response.metadata.truncation {
                return exchange_tcp_with(query, upstream, budget, strict_case, proxy).await;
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
    exchange_tcp_with(query, upstream, budget, false, None).await
}

/// Like [`exchange_tcp`], with the 0x20 case check on the echoed question.
pub async fn exchange_tcp_strict_case(
    query: &Message,
    upstream: SocketAddr,
    budget: Duration,
) -> Result<Message> {
    exchange_tcp_with(query, upstream, budget, true, None).await
}

/// Like [`exchange_tcp_strict_case`], routed through `proxy` when configured.
pub async fn exchange_tcp_proxied(
    query: &Message,
    upstream: SocketAddr,
    budget: Duration,
    strict_case: bool,
    proxy: Option<&Proxy>,
) -> Result<Message> {
    exchange_tcp_with(query, upstream, budget, strict_case, proxy).await
}

async fn exchange_tcp_with(
    query: &Message,
    upstream: SocketAddr,
    budget: Duration,
    strict_case: bool,
    proxy: Option<&Proxy>,
) -> Result<Message> {
    let deadline = Instant::now() + budget;
    let mut stream = dial_tcp(deadline, upstream, proxy).await?;
    exchange_streamed(
        &mut stream,
        query,
        deadline,
        strict_case,
        &format!("TCP query to {upstream}"),
    )
    .await
}

/// Where proxied upstream connections are sent.
#[derive(Debug, Clone)]
pub struct Proxy {
    pub scheme: ProxyScheme,
    pub address: SocketAddr,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl Proxy {
    /// Build the runtime proxy from configuration, or `None` when disabled.
    pub fn from_config(config: &ProxyConfig) -> Result<Option<Self>> {
        let Some((scheme, address)) = config.parse()? else {
            return Ok(None);
        };
        Ok(Some(Self {
            scheme,
            address,
            username: config.username.clone(),
            password: config.password.clone(),
        }))
    }
}

/// Connect to `target`, optionally through `proxy`.
///
/// A configured proxy is never bypassed: any handshake or authentication
/// failure is an upstream error, so a query is not silently sent in the
/// clear when the tunnel is expected.
async fn dial_tcp(
    deadline: Instant,
    target: SocketAddr,
    proxy: Option<&Proxy>,
) -> Result<TcpStream> {
    let Some(proxy) = proxy else {
        let stream = within(
            deadline,
            TcpStream::connect(target),
            &format!("connecting to {target}"),
        )
        .await??;
        stream.set_nodelay(true)?;
        return Ok(stream);
    };
    let mut stream = within(
        deadline,
        TcpStream::connect(proxy.address),
        &format!("connecting to proxy {}", proxy.address),
    )
    .await??;
    stream.set_nodelay(true)?;
    match proxy.scheme {
        ProxyScheme::Http => http_connect(deadline, &mut stream, proxy, target).await?,
        ProxyScheme::Socks5 => socks5_connect(deadline, &mut stream, proxy, target).await?,
    }
    Ok(stream)
}

/// HTTP `CONNECT` tunnel (RFC 9110 §9.3.6) with optional Basic auth.
async fn http_connect(
    deadline: Instant,
    stream: &mut TcpStream,
    proxy: &Proxy,
    target: SocketAddr,
) -> Result<()> {
    use base64::Engine;
    let authority = target.to_string();
    let mut request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n"
    );
    if let Some(username) = &proxy.username {
        let password = proxy.password.as_deref().unwrap_or("");
        let encoded = base64::engine::general_purpose::STANDARD
            .encode(format!("{username}:{password}").as_bytes());
        request.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
    }
    request.push_str("\r\n");
    let what = format!("CONNECT {authority} through proxy {}", proxy.address);
    within(deadline, stream.write_all(request.as_bytes()), &what).await??;
    within(deadline, stream.flush(), &what).await??;

    // Read the response head without buffering past it: the tunnel data
    // follows immediately.
    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= 8 * 1024 {
            return Err(Error::Upstream(format!(
                "{what}: proxy response head is too large"
            )));
        }
        within(deadline, stream.read_exact(&mut byte), &what).await??;
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head);
    let status = head.lines().next().unwrap_or_default();
    let code = status
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    if code != 200 {
        return Err(Error::Upstream(format!(
            "{what}: proxy refused the tunnel ({status})"
        )));
    }
    Ok(())
}

/// SOCKS5 `CONNECT` (RFC 1928) with optional username/password auth
/// (RFC 1929).
async fn socks5_connect(
    deadline: Instant,
    stream: &mut TcpStream,
    proxy: &Proxy,
    target: SocketAddr,
) -> Result<()> {
    let what = format!("SOCKS5 tunnel to {target} via {}", proxy.address);
    let has_credentials = proxy.username.is_some();
    let greeting: &[u8] = if has_credentials {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    within(deadline, stream.write_all(greeting), &what).await??;
    let mut choice = [0u8; 2];
    within(deadline, stream.read_exact(&mut choice), &what).await??;
    if choice[0] != 0x05 {
        return Err(Error::Upstream(format!("{what}: proxy is not SOCKS5")));
    }
    match choice[1] {
        0x00 => {}
        0x02 => {
            let username = proxy.username.as_deref().unwrap_or("");
            let password = proxy.password.as_deref().unwrap_or("");
            if username.len() > 255 || password.len() > 255 {
                return Err(Error::Upstream(format!(
                    "{what}: SOCKS5 credentials are too long"
                )));
            }
            let mut auth = vec![0x01, username.len() as u8];
            auth.extend_from_slice(username.as_bytes());
            auth.push(password.len() as u8);
            auth.extend_from_slice(password.as_bytes());
            within(deadline, stream.write_all(&auth), &what).await??;
            let mut reply = [0u8; 2];
            within(deadline, stream.read_exact(&mut reply), &what).await??;
            if reply[1] != 0x00 {
                return Err(Error::Upstream(format!(
                    "{what}: SOCKS5 authentication failed"
                )));
            }
        }
        0xFF => {
            return Err(Error::Upstream(format!(
                "{what}: proxy accepted none of the offered auth methods"
            )));
        }
        other => {
            return Err(Error::Upstream(format!(
                "{what}: proxy selected unsupported auth method {other:#04x}"
            )));
        }
    }

    let mut request = vec![0x05, 0x01, 0x00];
    match target.ip() {
        std::net::IpAddr::V4(ip) => {
            request.push(0x01);
            request.extend_from_slice(&ip.octets());
        }
        std::net::IpAddr::V6(ip) => {
            request.push(0x04);
            request.extend_from_slice(&ip.octets());
        }
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    within(deadline, stream.write_all(&request), &what).await??;

    let mut reply = [0u8; 4];
    within(deadline, stream.read_exact(&mut reply), &what).await??;
    if reply[1] != 0x00 {
        return Err(Error::Upstream(format!(
            "{what}: SOCKS5 connect failed with code {:#04x}",
            reply[1]
        )));
    }
    // Consume the bound address the proxy reports before tunnel data.
    match reply[3] {
        0x01 => {
            let mut rest = [0u8; 4 + 2];
            within(deadline, stream.read_exact(&mut rest), &what).await??;
        }
        0x04 => {
            let mut rest = [0u8; 16 + 2];
            within(deadline, stream.read_exact(&mut rest), &what).await??;
        }
        0x03 => {
            let mut length = [0u8; 1];
            within(deadline, stream.read_exact(&mut length), &what).await??;
            let mut rest = vec![0u8; usize::from(length[0]) + 2];
            within(deadline, stream.read_exact(&mut rest), &what).await??;
        }
        other => {
            return Err(Error::Upstream(format!(
                "{what}: unsupported SOCKS5 address type {other:#04x}"
            )));
        }
    }
    Ok(())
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
/// When `proxy` is set the TCP connection is tunnelled through it; TLS
/// still runs end to end with the upstream.
#[allow(clippy::too_many_arguments)]
pub async fn exchange_tls(
    query: &Message,
    upstream: SocketAddr,
    server_name: &str,
    tls: &Arc<rustls::ClientConfig>,
    budget: Duration,
    strict_case: bool,
    proxy: Option<&Proxy>,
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
    let stream = dial_tcp(deadline, upstream, proxy).await?;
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

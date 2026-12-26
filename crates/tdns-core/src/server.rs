//! DNS transports: UDP, TCP, DNS-over-TLS (RFC 7858) and DNS-over-QUIC
//! (RFC 9250).

use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use quinn::{
    Connection, Endpoint, RecvStream, SendStream, ServerConfig as QuinnServerConfig,
    TransportConfig, VarInt, crypto::rustls::QuicServerConfig,
};
use rustls::pki_types::pem::PemObject;
use socket2::{Domain, Protocol, Socket, Type};
use tdns_proto::{
    dns::{Message, MessageType, OpCode, RecordType, ResponseCode},
    message::{RequestView, Transport, encode_truncated},
    name::NameExt,
    wire,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, error, info, trace, warn};

/// RFC 9250 section 4.3 DoQ error codes.
const DOQ_NO_ERROR: u32 = 0x0;
const DOQ_PROTOCOL_ERROR: u32 = 0x2;
const DOQ_EXCESSIVE_LOAD: u32 = 0x4;

/// Concurrent bidirectional streams processed per DoQ connection. The QUIC
/// transport enforces the same number; the semaphore bounds the tasks we
/// spawn for them.
const DOQ_MAX_CONCURRENT_STREAMS: u32 = 100;
const DOQ_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

use crate::{
    auth::AuthService,
    config::Config,
    control::ServerControl,
    error::{Error, Result},
    ratelimit::{QpmDecision, QueryClass},
    tsig,
};

/// A bound DNS server, ready to run.
pub struct DnsServer {
    control: Arc<ServerControl>,
    udp: Vec<Arc<UdpSocket>>,
    tcp: Vec<TcpListener>,
    dot: Vec<TcpListener>,
    dot_acceptor: Option<TlsAcceptor>,
    doq: Vec<Endpoint>,
    tcp_limit: Arc<Semaphore>,
    per_ip: Arc<ConnectionTracker>,
}

/// Per-client TCP connection accounting.
#[derive(Debug)]
struct ConnectionTracker {
    counts: Mutex<HashMap<IpAddr, usize>>,
    limit: usize,
}

impl ConnectionTracker {
    fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            counts: Mutex::new(HashMap::new()),
            limit: limit.max(1),
        })
    }

    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConnectionGuard> {
        let mut counts = self.counts.lock().ok()?;
        let count = counts.entry(ip).or_insert(0);
        if *count >= self.limit {
            return None;
        }
        *count += 1;
        Some(ConnectionGuard {
            tracker: Arc::clone(self),
            ip,
        })
    }
}

struct ConnectionGuard {
    tracker: Arc<ConnectionTracker>,
    ip: IpAddr,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        if let Ok(mut counts) = self.tracker.counts.lock()
            && let Some(count) = counts.get_mut(&self.ip)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

impl DnsServer {
    /// Create the server state and bind all configured sockets.
    pub async fn bind(config: Config, auth: Arc<AuthService>) -> Result<Self> {
        let control = ServerControl::new(config, auth)?;
        // Cache entries persisted by the previous run become available
        // before the first query is served.
        control.restore_persisted_state().await;
        if control.blocklist().enabled() {
            match control.reload_blocklist().await {
                Ok(stats) => info!(
                    rules = stats.blocked_rules,
                    sources = stats.sources,
                    "block list loaded"
                ),
                Err(error) => warn!(%error, "cannot load block list"),
            }
        }

        let limits = &control.config().server;
        let mut udp = Vec::new();
        let mut tcp = Vec::new();
        for address in &limits.listen {
            let udp_socket = bind_udp(*address).map_err(|source| Error::Bind {
                address: *address,
                source,
            })?;
            let tcp_listener = bind_tcp(*address).map_err(|source| Error::Bind {
                address: *address,
                source,
            })?;
            info!(address = %address, "DNS listener bound");
            udp.push(Arc::new(udp_socket));
            tcp.push(tcp_listener);
        }

        let transports = &control.config().transports;
        let mut dot = Vec::new();
        let mut doq = Vec::new();
        let mut dot_acceptor = None;
        if transports.dot_enabled || transports.doq_enabled {
            match (
                transports.tls_certificate.as_deref(),
                transports.tls_private_key.as_deref(),
            ) {
                (Some(certificate), Some(private_key)) => {
                    // A bad certificate disables the encrypted listeners but
                    // must not take the plain DNS service down with it.
                    match load_tls_server_config(certificate, private_key) {
                        Ok(tls) => {
                            if transports.dot_enabled {
                                dot_acceptor = Some(TlsAcceptor::from(Arc::clone(&tls)));
                                for address in &transports.dot_listen {
                                    let listener =
                                        bind_tcp(*address).map_err(|source| Error::Bind {
                                            address: *address,
                                            source,
                                        })?;
                                    let local = listener.local_addr().unwrap_or(*address);
                                    info!(address = %local, "DoT listener bound");
                                    dot.push(listener);
                                }
                            }
                            if transports.doq_enabled {
                                let quic = quic_server_config(Arc::clone(&tls))?;
                                for address in &transports.doq_listen {
                                    let endpoint = bind_quic_endpoint(*address, quic.clone())?;
                                    let local = endpoint.local_addr().unwrap_or(*address);
                                    info!(address = %local, "DoQ listener bound");
                                    doq.push(endpoint);
                                }
                            }
                        }
                        Err(error) => {
                            error!(
                                %error,
                                "cannot load the TLS certificate/key; DoT and DoQ listeners disabled"
                            );
                        }
                    }
                }
                _ => {
                    // `TransportsConfig::validate` already rejects this, so it
                    // only happens for hand-built configurations.
                    error!(
                        "transports.tls_certificate and transports.tls_private_key are required \
                         for DoT/DoQ; listeners disabled"
                    );
                }
            }
        }

        Ok(Self {
            tcp_limit: Arc::new(Semaphore::new(limits.tcp_max_connections.max(1))),
            per_ip: ConnectionTracker::new(limits.tcp_max_connections_per_ip),
            control,
            udp,
            tcp,
            dot,
            dot_acceptor,
            doq,
        })
    }

    pub fn control(&self) -> &Arc<ServerControl> {
        &self.control
    }

    pub fn udp_addresses(&self) -> Vec<SocketAddr> {
        self.udp
            .iter()
            .filter_map(|socket| socket.local_addr().ok())
            .collect()
    }

    pub fn tcp_addresses(&self) -> Vec<SocketAddr> {
        self.tcp
            .iter()
            .filter_map(|listener| listener.local_addr().ok())
            .collect()
    }

    pub fn dot_addresses(&self) -> Vec<SocketAddr> {
        self.dot
            .iter()
            .filter_map(|listener| listener.local_addr().ok())
            .collect()
    }

    pub fn doq_addresses(&self) -> Vec<SocketAddr> {
        self.doq
            .iter()
            .filter_map(|endpoint| endpoint.local_addr().ok())
            .collect()
    }

    /// Serve until the shutdown token is cancelled or a listener fails.
    pub async fn run(self) -> Result<()> {
        let shutdown = self.control.shutdown().clone();
        let workers = {
            let configured = self.control.config().server.udp_workers;
            if configured == 0 {
                std::thread::available_parallelism()
                    .map(|count| count.get())
                    .unwrap_or(1)
                    .clamp(1, 64)
            } else {
                configured.clamp(1, 256)
            }
        };

        let mut tasks: JoinSet<Result<()>> = JoinSet::new();
        for socket in self.udp {
            for _ in 0..workers {
                let control = Arc::clone(&self.control);
                let socket = Arc::clone(&socket);
                tasks.spawn(async move { udp_loop(control, socket).await });
            }
        }
        for listener in self.tcp {
            let control = Arc::clone(&self.control);
            let tcp_limit = Arc::clone(&self.tcp_limit);
            let per_ip = Arc::clone(&self.per_ip);
            tasks.spawn(async move { tcp_loop(control, listener, tcp_limit, per_ip).await });
        }
        if let Some(acceptor) = self.dot_acceptor.clone() {
            for listener in self.dot {
                let control = Arc::clone(&self.control);
                let tcp_limit = Arc::clone(&self.tcp_limit);
                let per_ip = Arc::clone(&self.per_ip);
                let acceptor = acceptor.clone();
                tasks.spawn(async move {
                    dot_loop(control, listener, acceptor, tcp_limit, per_ip).await
                });
            }
        }
        for endpoint in &self.doq {
            let control = Arc::clone(&self.control);
            let endpoint = endpoint.clone();
            tasks.spawn(async move { doq_loop(control, endpoint).await });
        }

        let result = loop {
            tokio::select! {
                _ = shutdown.cancelled() => {
                    // Close QUIC endpoints so peers see a clean shutdown.
                    for endpoint in &self.doq {
                        endpoint.close(VarInt::from_u32(DOQ_NO_ERROR), b"server shutdown");
                    }
                    break Ok(());
                }
                joined = tasks.join_next() => match joined {
                    Some(Ok(Ok(()))) => continue,
                    Some(Ok(Err(error))) => break Err(error),
                    Some(Err(error)) => {
                        break Err(Error::internal(format!("DNS task failed: {error}")))
                    }
                    None => break Ok(()),
                }
            }
        };

        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        info!("DNS server stopped");
        result
    }
}

fn bind_std_udp(address: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let domain = if address.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if address.is_ipv6() {
        // Always bind v6-only; add an explicit IPv4 listener for dual stack.
        socket.set_only_v6(true)?;
    }
    // Datagram buffers: the OS default (64 KiB on Windows) drops bursts under
    // load, but a DNS server does not need the 2 MiB Technitium requests for
    // both directions. The receive buffer absorbs bursts, so it gets the bulk;
    // responses are small and drain fast, so the send side stays modest.
    // Best effort: the OS may clamp the value, and a failure here must not
    // prevent serving.
    let _ = socket.set_recv_buffer_size(UDP_RECV_BUFFER_BYTES);
    let _ = socket.set_send_buffer_size(UDP_SEND_BUFFER_BYTES);
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.bind(&address.into())?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// Receive buffer requested for every UDP socket: ~850 full-size queries of
/// burst absorption at a fraction of upstream's 2 MiB.
const UDP_RECV_BUFFER_BYTES: usize = 1024 * 1024;
/// Send buffer requested for every UDP socket: DNS responses are small and
/// the kernel drains them quickly, so this is generous without being wasteful.
const UDP_SEND_BUFFER_BYTES: usize = 256 * 1024;

fn bind_udp(address: SocketAddr) -> io::Result<UdpSocket> {
    UdpSocket::from_std(bind_std_udp(address)?)
}

/// Bind a QUIC endpoint on `address` with an explicit `IPV6_V6ONLY` socket
/// policy (the same policy as [`bind_udp`]; `Endpoint::server` would bind a
/// dual-stack socket on Windows and collide with the IPv4 listener).
pub fn bind_quic_endpoint(
    address: SocketAddr,
    config: QuinnServerConfig,
) -> Result<quinn::Endpoint> {
    let socket = bind_std_udp(address).map_err(|source| Error::Bind { address, source })?;
    let runtime = quinn::default_runtime()
        .ok_or_else(|| Error::internal("no async runtime for QUIC endpoint"))?;
    quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(config),
        socket,
        runtime,
    )
    .map_err(|source| Error::Bind { address, source })
}

fn bind_tcp(address: SocketAddr) -> io::Result<TcpListener> {
    let domain = if address.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.bind(&address.into())?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    let listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(listener)
}

/// Build the rustls server configuration shared by DoT, DoQ and DoH3.
pub fn load_tls_server_config(
    certificate: &Path,
    private_key: &Path,
) -> Result<Arc<rustls::ServerConfig>> {
    let provider = install_crypto_provider();
    let certificates: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls::pki_types::CertificateDer::pem_file_iter(certificate)
            .map_err(|error| {
                Error::Config(format!(
                    "cannot read TLS certificate {}: {error}",
                    certificate.display()
                ))
            })?
            .collect::<std::result::Result<_, _>>()
            .map_err(|error| {
                Error::Config(format!(
                    "invalid TLS certificate {}: {error}",
                    certificate.display()
                ))
            })?;
    if certificates.is_empty() {
        return Err(Error::Config(format!(
            "TLS certificate {} contains no certificates",
            certificate.display()
        )));
    }
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(private_key).map_err(|error| {
        Error::Config(format!(
            "cannot read TLS private key {}: {error}",
            private_key.display()
        ))
    })?;

    // Upstream parity: Technitium's TLS listener negotiates no ALPN for DoT
    // (IANA assigns "dot", but it is optional). DoQ sets "doq" on a clone.
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| Error::Config(format!("unsupported TLS protocol versions: {error}")))?
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .map_err(|error| Error::Config(format!("invalid TLS certificate/key: {error}")))?;
    Ok(Arc::new(config))
}

/// Install the aws-lc-rs rustls crypto provider once per process and return
/// the process provider (see [`crate::util::install_crypto_provider`]).
fn install_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    crate::util::install_crypto_provider()
}

/// Build the QUIC server configuration for DoQ.
fn quic_server_config(tls: Arc<rustls::ServerConfig>) -> Result<QuinnServerConfig> {
    let mut tls = (*tls).clone();
    // RFC 9250 section 4.1 mandates the "doq" ALPN.
    tls.alpn_protocols = vec![b"doq".to_vec()];
    let crypto = QuicServerConfig::try_from(tls)
        .map_err(|error| Error::Config(format!("invalid QUIC TLS configuration: {error}")))?;
    let mut config = QuinnServerConfig::with_crypto(Arc::new(crypto));

    let mut transport = TransportConfig::default();
    transport.max_concurrent_bidi_streams(VarInt::from_u32(DOQ_MAX_CONCURRENT_STREAMS));
    // Clients have no reason to open unidirectional streams toward us.
    transport.max_concurrent_uni_streams(VarInt::from_u32(0));
    let idle_timeout = quinn::IdleTimeout::try_from(DOQ_IDLE_TIMEOUT)
        .map_err(|error| Error::Config(format!("invalid DoQ idle timeout: {error}")))?;
    transport.max_idle_timeout(Some(idle_timeout));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// Maximum concurrent HTTP/3 connections served by the DoH3 listener.
pub const DOH3_MAX_CONNECTIONS: usize = 1024;
/// Maximum concurrent streams per HTTP/3 connection (mirrors DoQ).
pub const DOH3_MAX_CONCURRENT_STREAMS: u32 = 100;
/// Idle timeout for DoH3 connections (mirrors DoQ).
pub const DOH3_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Build the QUIC server configuration for DoH3 (RFC 9114): ALPN `h3`, up to
/// 100 bidirectional streams and enough unidirectional streams for HTTP/3's
/// control and QPACK streams (which DoQ's zero-uni configuration forbids).
pub fn doh3_quic_server_config(tls: Arc<rustls::ServerConfig>) -> Result<QuinnServerConfig> {
    let mut tls = (*tls).clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = QuicServerConfig::try_from(tls)
        .map_err(|error| Error::Config(format!("invalid QUIC TLS configuration: {error}")))?;
    let mut config = QuinnServerConfig::with_crypto(Arc::new(crypto));

    let mut transport = TransportConfig::default();
    transport.max_concurrent_bidi_streams(VarInt::from_u32(DOH3_MAX_CONCURRENT_STREAMS));
    transport.max_concurrent_uni_streams(VarInt::from_u32(16));
    let idle_timeout = quinn::IdleTimeout::try_from(DOH3_IDLE_TIMEOUT)
        .map_err(|error| Error::Config(format!("invalid DoH3 idle timeout: {error}")))?;
    transport.max_idle_timeout(Some(idle_timeout));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

fn is_transient_socket_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    ) || matches!(error.raw_os_error(), Some(10024 | 24 | 23)) // WSAEMFILE / EMFILE / ENFILE
}

async fn udp_loop(control: Arc<ServerControl>, socket: Arc<UdpSocket>) -> Result<()> {
    let limit = control.query_limit();
    let mut buffer = vec![0u8; 65_535];
    loop {
        let (received, peer) = match socket.recv_from(&mut buffer).await {
            Ok(value) => value,
            Err(error) if is_transient_socket_error(&error) => {
                debug!(%error, "transient UDP receive error");
                // A connection-reset report (an ICMP port unreachable from an
                // earlier send on Windows) is per-datagram, not a reason to
                // stop receiving; only resource exhaustion backs off.
                if matches!(error.raw_os_error(), Some(10024 | 24 | 23)) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        dispatch_udp(&control, &socket, &limit, &buffer[..received], peer);

        // Drain what the kernel already queued before parking on readiness
        // again: one wakeup serves a batch instead of one datagram.
        let mut drained = 0;
        while drained < UDP_RECV_BATCH {
            let Ok((received, peer)) = socket.try_recv_from(&mut buffer) else {
                break;
            };
            dispatch_udp(&control, &socket, &limit, &buffer[..received], peer);
            drained += 1;
        }
    }
}

/// Datagrams handled per socket wakeup before returning to the reactor.
const UDP_RECV_BATCH: usize = 16;

/// Hand one datagram to the query pipeline.
///
/// The future is polled once inline: an authoritative answer (or any other
/// resolution that never waits) completes without allocating a task and
/// without a scheduler round trip. Only work that actually waits is spawned,
/// which keeps the receive loop responsive.
fn dispatch_udp(
    control: &Arc<ServerControl>,
    socket: &Arc<UdpSocket>,
    limit: &Arc<Semaphore>,
    packet: &[u8],
    peer: std::net::SocketAddr,
) {
    // Bound the work performed for a single datagram; legitimate queries are
    // far below this (RFC 9715 suggests a 1232-byte response limit).
    if packet.len() > 4096 {
        trace!(%peer, size = packet.len(), "dropping oversized UDP query");
        return;
    }
    let Ok(permit) = Arc::clone(limit).try_acquire_owned() else {
        trace!(%peer, "dropping UDP query: concurrency limit reached");
        return;
    };
    let packet = packet.to_vec();
    let socket = Arc::clone(socket);
    let control = Arc::clone(control);
    let future = async move {
        let _permit = permit;
        if let Some(PacketOutcome::Response(response)) =
            handle_packet(&control, &packet, peer.ip(), Transport::Udp).await
            && let Err(error) = socket.send_to(&response, peer).await
        {
            debug!(%peer, %error, "cannot send UDP response");
        }
    };
    let mut future = Box::pin(future);
    let waker = std::task::Waker::noop();
    let mut context = std::task::Context::from_waker(waker);
    if future.as_mut().poll(&mut context).is_pending() {
        tokio::spawn(future);
    }
}

async fn tcp_loop(
    control: Arc<ServerControl>,
    listener: TcpListener,
    connection_limit: Arc<Semaphore>,
    per_ip: Arc<ConnectionTracker>,
) -> Result<()> {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(value) => value,
            Err(error) if is_transient_socket_error(&error) => {
                debug!(%error, "transient TCP accept error");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        let Ok(permit) = Arc::clone(&connection_limit).try_acquire_owned() else {
            debug!(%peer, "dropping TCP connection: limit reached");
            drop(stream);
            continue;
        };
        let Some(per_ip_guard) = per_ip.try_acquire(peer.ip()) else {
            debug!(%peer, "dropping TCP connection: per-client limit reached");
            drop(stream);
            continue;
        };
        let control = Arc::clone(&control);
        tokio::spawn(async move {
            let _permit = permit;
            let _per_ip_guard = per_ip_guard;
            if let Err(error) = handle_tcp_stream(control, stream, peer).await {
                debug!(%peer, %error, "TCP connection closed with error");
            }
        });
    }
}

/// Accept DNS-over-TLS connections (RFC 7858).
async fn dot_loop(
    control: Arc<ServerControl>,
    listener: TcpListener,
    acceptor: TlsAcceptor,
    connection_limit: Arc<Semaphore>,
    per_ip: Arc<ConnectionTracker>,
) -> Result<()> {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(value) => value,
            Err(error) if is_transient_socket_error(&error) => {
                debug!(%error, "transient DoT accept error");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        let Ok(permit) = Arc::clone(&connection_limit).try_acquire_owned() else {
            debug!(%peer, "dropping DoT connection: limit reached");
            drop(stream);
            continue;
        };
        let Some(per_ip_guard) = per_ip.try_acquire(peer.ip()) else {
            debug!(%peer, "dropping DoT connection: per-client limit reached");
            drop(stream);
            continue;
        };
        let control = Arc::clone(&control);
        let acceptor = acceptor.clone();
        // Bound the TLS handshake like the post-handshake idle reads, so a
        // stalled client cannot pin a connection permit forever.
        let handshake_timeout =
            Duration::from_secs(control.config().server.tcp_idle_timeout_secs.max(1));
        tokio::spawn(async move {
            let _permit = permit;
            let _per_ip_guard = per_ip_guard;
            match timeout(handshake_timeout, acceptor.accept(stream)).await {
                Ok(Ok(tls)) => {
                    if let Err(error) = handle_dns_stream(control, tls, peer, Transport::Dot).await
                    {
                        debug!(%peer, %error, "DoT connection closed with error");
                    }
                }
                Ok(Err(error)) => debug!(%peer, %error, "DoT handshake failed"),
                Err(_) => debug!(%peer, "DoT handshake timed out"),
            }
        });
    }
}

/// Accept DNS-over-QUIC connections (RFC 9250).
async fn doq_loop(control: Arc<ServerControl>, endpoint: Endpoint) -> Result<()> {
    loop {
        let Some(incoming) = endpoint.accept().await else {
            // The endpoint was closed.
            return Ok(());
        };
        let control = Arc::clone(&control);
        tokio::spawn(async move {
            match incoming.await {
                Ok(connection) => {
                    if let Err(error) = handle_doq_connection(control, connection).await {
                        debug!(%error, "DoQ connection closed with error");
                    }
                }
                Err(error) => debug!(%error, "DoQ handshake failed"),
            }
        });
    }
}

async fn handle_doq_connection(control: Arc<ServerControl>, connection: Connection) -> Result<()> {
    let peer = connection.remote_address();
    let streams = Arc::new(Semaphore::new(DOQ_MAX_CONCURRENT_STREAMS as usize));
    loop {
        match connection.accept_bi().await {
            Ok((send, recv)) => {
                let Ok(permit) = Arc::clone(&streams).acquire_owned().await else {
                    return Ok(());
                };
                let control = Arc::clone(&control);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(error) = handle_doq_stream(control, send, recv, peer).await {
                        debug!(%peer, %error, "DoQ stream closed with error");
                    }
                });
            }
            Err(error) => {
                // Idle timeout, application close or a reset all end the
                // connection; individual stream failures were handled above.
                debug!(%peer, %error, "DoQ connection closed");
                return Ok(());
            }
        }
    }
}

/// Serve one DNS-over-QUIC stream: one length-prefixed query, one response.
async fn handle_doq_stream(
    control: Arc<ServerControl>,
    mut send: SendStream,
    mut recv: RecvStream,
    peer: SocketAddr,
) -> Result<()> {
    // RFC 9250 section 4.2: every message is preceded by a 2-byte length.
    let mut length = [0u8; 2];
    if let Err(error) = recv.read_exact(&mut length).await {
        debug!(%peer, %error, "DoQ stream ended before the length prefix");
        return Ok(());
    }
    let size = usize::from(u16::from_be_bytes(length));
    if size < 2 {
        // Too short to carry the mandatory zero message ID.
        let _ = send.reset(VarInt::from_u32(DOQ_PROTOCOL_ERROR));
        return Ok(());
    }
    let mut payload = vec![0u8; size];
    if let Err(error) = recv.read_exact(&mut payload).await {
        debug!(%peer, %error, "DoQ stream ended mid-message");
        return Ok(());
    }
    // RFC 9250 section 4.2.1: the DNS message ID must be zero on the wire.
    if payload[0] != 0 || payload[1] != 0 {
        let _ = send.reset(VarInt::from_u32(DOQ_PROTOCOL_ERROR));
        return Ok(());
    }

    let _permit = control
        .query_limit()
        .acquire_owned()
        .await
        .map_err(|_| Error::internal("query semaphore closed"))?;

    match handle_packet(&control, &payload, peer.ip(), Transport::Doq).await {
        Some(PacketOutcome::Response(mut response)) => {
            // Responses echo the zero ID required by RFC 9250 section 4.2.1.
            if response.len() >= 2 {
                response[0] = 0;
                response[1] = 0;
            }
            send.write_all(&wire::tcp_frame(&response)?)
                .await
                .map_err(|error| Error::internal(format!("DoQ write failed: {error}")))?;
            send.finish()
                .map_err(|error| Error::internal(format!("DoQ finish failed: {error}")))?;
            // Wait until the peer acknowledged the data (or reset the stream).
            let _ = send.stopped().await;
        }
        Some(PacketOutcome::RateLimited) => {
            // No DNS answer; signal overload with the RFC 9250 error code.
            let _ = send.reset(VarInt::from_u32(DOQ_EXCESSIVE_LOAD));
        }
        None => {
            // Malformed or silently dropped query: close without an answer.
            let _ = send.finish();
        }
    }
    Ok(())
}

async fn handle_tcp_stream(
    control: Arc<ServerControl>,
    stream: TcpStream,
    peer: SocketAddr,
) -> Result<()> {
    stream.set_nodelay(true)?;
    handle_dns_stream(control, stream, peer, Transport::Tcp).await
}

/// Serve length-prefixed DNS messages on one stream connection.
///
/// Shared by plain TCP and DoT; `transport` only affects the query class,
/// AXFR eligibility and response size semantics.
async fn handle_dns_stream<S>(
    control: Arc<ServerControl>,
    mut stream: S,
    peer: SocketAddr,
    transport: Transport,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let idle = Duration::from_secs(control.config().server.tcp_idle_timeout_secs.max(1));
    // Zone transfers are served on the stream transports, as in upstream
    // Technitium: plain TCP and DoT.
    let axfr_eligible = matches!(transport, Transport::Tcp | Transport::Dot);

    loop {
        let mut length = [0u8; 2];
        match timeout(idle, stream.read_exact(&mut length)).await {
            Err(_) => return Ok(()),
            Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(Err(error)) => return Err(error.into()),
            Ok(Ok(_)) => {}
        }
        let size = usize::from(u16::from_be_bytes(length));
        if size == 0 {
            return Ok(());
        }
        let mut payload = vec![0u8; size];
        match timeout(idle, stream.read_exact(&mut payload)).await {
            Err(_) => return Ok(()),
            Ok(Err(error)) => return Err(error.into()),
            Ok(Ok(_)) => {}
        }

        let _permit = control
            .query_limit()
            .acquire_owned()
            .await
            .map_err(|_| Error::internal("query semaphore closed"))?;

        if axfr_eligible && let Some(messages) = axfr_transfer(&control, &payload, peer) {
            for message in messages {
                timeout(idle, stream.write_all(&wire::tcp_frame(&message)?))
                    .await
                    .map_err(|_| Error::internal("TCP write timed out"))??;
            }
            timeout(idle, stream.flush())
                .await
                .map_err(|_| Error::internal("TCP flush timed out"))??;
            return Ok(());
        }

        if let Some(PacketOutcome::Response(response)) =
            handle_packet(&control, &payload, peer.ip(), transport).await
        {
            timeout(idle, stream.write_all(&wire::tcp_frame(&response)?))
                .await
                .map_err(|_| Error::internal("TCP write timed out"))??;
            timeout(idle, stream.flush())
                .await
                .map_err(|_| Error::internal("TCP flush timed out"))??;
        }
    }
}

/// Outcome of handling one DNS packet.
pub enum PacketOutcome {
    /// A DNS response to send back on the DNS transport.
    Response(Vec<u8>),
    /// The client is over its QPM budget. DoH maps this to HTTP 429; the
    /// DNS transports never receive it (they get a TC answer or nothing).
    RateLimited,
}

/// Handle a single DNS message. Returns `None` when the input is malformed,
/// is not a query, or should be silently dropped (QPM drop/refuse).
pub async fn handle_packet(
    control: &ServerControl,
    packet: &[u8],
    peer: IpAddr,
    transport: Transport,
) -> Option<PacketOutcome> {
    let message = match wire::decode(packet) {
        Ok(message) => message,
        Err(error) => {
            debug!(%error, "dropping malformed DNS packet");
            return None;
        }
    };
    if message.metadata.message_type != MessageType::Query {
        // Never answer responses: that would enable reflection loops.
        return None;
    }

    // Rate limit before any real work is done. Zone transfers take a
    // separate path and are not covered in v1.
    let class = match transport {
        // DoQ runs over UDP and shares the datagram limits.
        Transport::Udp | Transport::Doq => QueryClass::Udp,
        Transport::Tcp | Transport::Dot => QueryClass::Tcp,
        Transport::Doh => QueryClass::Doh,
    };
    let mut pad_requested = false;
    let response = match control.qpm().check(peer, class) {
        QpmDecision::Allow => match RequestView::new(&message) {
            Ok(request) => {
                pad_requested = request.padding_requested();
                match control.resolve_transport(&request, peer, transport).await {
                    Some(response) => response,
                    // A request-controller app dropped the query silently.
                    None => return None,
                }
            }
            Err(error) => {
                debug!(%error, "invalid DNS request");
                tdns_proto::message::ResponseBuilder::from_raw(&message, ResponseCode::FormErr)
                    .with_max_payload(control.config().server.max_udp_payload)
                    .into_message()
            }
        },
        QpmDecision::SlipTc => {
            control.stats().record_qpm_limited();
            let mut response =
                tdns_proto::message::ResponseBuilder::from_raw(&message, ResponseCode::NoError)
                    .with_max_payload(control.config().server.max_udp_payload)
                    .into_message();
            response.metadata.truncation = true;
            response
        }
        QpmDecision::Drop | QpmDecision::RefuseTcp => {
            control.stats().record_qpm_limited();
            control.stats().record_dropped(peer, transport);
            // v1 sends no response for refused TCP queries; the client times
            // out or falls back.
            return None;
        }
        QpmDecision::TooManyRequests => {
            control.stats().record_qpm_limited();
            control.stats().record_dropped(peer, transport);
            return Some(PacketOutcome::RateLimited);
        }
    };
    encode_response(control, &response, transport, pad_requested)
}

/// Encode `response` for `transport`, truncating to the negotiated payload.
fn encode_response(
    control: &ServerControl,
    response: &Message,
    transport: Transport,
    pad_requested: bool,
) -> Option<PacketOutcome> {
    // Use the payload size negotiated with this client (EDNS or 512), never
    // more than we are willing to receive. This bounds amplification.
    let server_max = control.config().server.max_udp_payload;
    let negotiated = response
        .edns
        .as_ref()
        .map(tdns_proto::dns::Edns::max_payload)
        .unwrap_or(512)
        .min(server_max);

    let bytes = match encode_truncated(response, transport, negotiated) {
        Ok(bytes) => bytes,
        Err(error) => {
            error!(%error, "cannot encode DNS response");
            return None;
        }
    };

    // EDNS Padding (RFC 7830/8467): only on encrypted transports, only when
    // the client sent the option and the response carries EDNS, and never
    // on TSIG-signed responses (padding would invalidate the signature).
    // Pad to the configured block (default 468) after truncation; when the
    // next block would exceed the negotiated payload, send unpadded.
    let server = &control.config().server;
    if pad_requested
        && server.edns_padding_enabled
        && transport.is_encrypted()
        && response.edns.is_some()
        && response.signature().is_none()
    {
        let block = usize::from(server.edns_padding_block_size.max(16));
        let mut padded = response.clone();
        if let Some(edns) = padded.edns.as_mut() {
            let added = tdns_proto::message::set_padding_option(edns, bytes.len(), block);
            let total = bytes.len() + added;
            let limit = usize::from(negotiated)
                .max(bytes.len())
                .min(usize::from(u16::MAX));
            if total <= limit
                && let Ok(encoded) = tdns_proto::wire::encode(&padded)
            {
                return Some(PacketOutcome::Response(encoded));
            }
        }
    }

    Some(PacketOutcome::Response(bytes))
}

/// Build AXFR/IXFR response messages when the payload is a zone-transfer
/// request. Returns `None` for ordinary queries.
fn axfr_transfer(
    control: &ServerControl,
    payload: &[u8],
    peer: SocketAddr,
) -> Option<Vec<Vec<u8>>> {
    let message = wire::decode(payload).ok()?;
    if message.metadata.message_type != MessageType::Query {
        return None;
    }
    let request = RequestView::new(&message).ok()?;
    let qtype = request.question().query_type();
    if !matches!(qtype, RecordType::AXFR | RecordType::IXFR) {
        return None;
    }
    // RFC 7314: a transfer request may carry the empty EXPIRE option; the
    // responses then advertise the zone's EXPIRE value.
    let expire_requested = request.expire_requested();

    // Zone transfers take this fast path and skip handle_packet, so they are
    // rate-limited here, with the TCP class, before any TSIG/ACL work.
    if control.qpm().check(peer.ip(), QueryClass::Tcp) != QpmDecision::Allow {
        control.stats().record_qpm_limited();
        control.stats().record_dropped(peer.ip(), Transport::Tcp);
        warn!(%peer, "zone transfer rate-limited");
        // No DNS answer: an empty message list makes the stream handler
        // flush and close the connection.
        return Some(Vec::new());
    }

    let id = request.id();
    let opcode = request.op_code();
    let question = request.question().clone();
    let zone_name = request.question().name().canonical();

    // ---- TSIG authentication (RFC 8945), checked before the ACL ----
    let mut signing_key = None;
    let mut previous_mac = None;
    if let Some(key_name) = message.signature().map(|signature| signature.name.clone()) {
        match control.tsig_key(&key_name) {
            Some(key) => match tsig::verify_request(payload, &key) {
                Ok(mac) => {
                    previous_mac = Some(mac);
                    signing_key = Some(key);
                }
                Err(error) => {
                    warn!(%peer, %zone_name, key = %key_name, %error, "zone transfer TSIG failed");
                    let mut response = Message::response(id, opcode);
                    response.add_query(question.clone());
                    response.metadata.response_code = ResponseCode::NotAuth;
                    // A BADSIG answer carries an unsigned TSIG error stub.
                    let bytes = tsig::sign_error_response(&mut response, &key)
                        .or_else(|_| wire::encode(&response))
                        .ok()?;
                    return Some(vec![bytes]);
                }
            },
            None => {
                warn!(%peer, %zone_name, key = %key_name, "zone transfer with unknown TSIG key");
                let mut response = Message::response(id, opcode);
                response.add_query(question.clone());
                response.metadata.response_code = ResponseCode::NotAuth;
                return Some(vec![wire::encode(&response).ok()?]);
            }
        }
    }

    let refused = || {
        let mut response = Message::response(id, opcode);
        response.add_query(question.clone());
        response.metadata.response_code = ResponseCode::Refused;
        wire::encode(&response).ok()
    };

    let zone = match control.zones().find_zone(&zone_name) {
        Some(zone) => zone,
        None => {
            debug!(%zone_name, "zone transfer for unknown zone");
            return Some(vec![refused()?]);
        }
    };

    // A zone listing transfer keys requires a valid TSIG signed with one of
    // them; otherwise the ACL decides (a valid TSIG does not bypass an empty
    // ACL unless the zone lists the key).
    let tsig_authorized = signing_key.as_ref().is_some_and(|key| {
        zone.meta()
            .xfr_tsig_keys
            .iter()
            .any(|name| key.matches_name(name))
    });
    if !zone.meta().xfr_tsig_keys.is_empty() && !tsig_authorized {
        warn!(%peer, %zone_name, "zone transfer refused: a TSIG key is required");
        return Some(vec![refused()?]);
    }
    if !tsig_authorized && !control.axfr_allowed(peer.ip()) {
        warn!(%peer, %zone_name, "zone transfer refused");
        return Some(vec![refused()?]);
    }

    let failure = || {
        let mut response = Message::response(id, opcode);
        response.add_query(question.clone());
        response.metadata.response_code = ResponseCode::ServFail;
        wire::encode(&response).ok()
    };

    // ---- Records to send: IXFR deltas when possible, AXFR otherwise ----
    // A signed zone's IXFR history only tracks ZoneData changes: the signing
    // overlay (DNSKEY/RRSIG/NSEC) is regenerated outside it, so a delta would
    // leave a secondary with stale DNSSEC records. RFC 1995 allows answering
    // IXFR with a full AXFR, which is what a signed zone always does.
    let records = if qtype == RecordType::IXFR && !zone.is_signed() {
        let client_soa = message
            .authorities
            .iter()
            .find(|record| record.record_type() == RecordType::SOA)
            .cloned();
        match client_soa {
            Some(client_soa) => {
                let client_serial = crate::xfr::soa_serial(&client_soa).unwrap_or(0);
                if client_serial == zone.local_serial() {
                    // RFC 1995: a single SOA means "already up to date".
                    zone.local_soa().map(|soa| vec![soa]).unwrap_or_default()
                } else {
                    match zone.ixfr_records(client_serial) {
                        Some(records) => records,
                        None => match control.zones().axfr(&zone_name) {
                            Ok(records) => records,
                            Err(error) => {
                                debug!(%error, %zone_name, "zone transfer for unknown zone");
                                return Some(vec![refused()?]);
                            }
                        },
                    }
                }
            }
            None => match control.zones().axfr(&zone_name) {
                Ok(records) => records,
                Err(error) => {
                    debug!(%error, %zone_name, "zone transfer for unknown zone");
                    return Some(vec![refused()?]);
                }
            },
        }
    } else {
        match control.zones().axfr(&zone_name) {
            Ok(records) => records,
            Err(error) => {
                debug!(%error, %zone_name, "zone transfer for unknown zone");
                return Some(vec![refused()?]);
            }
        }
    };

    // ---- Chunk into messages, TSIG-signing each when the request was signed ----
    let expire = if expire_requested {
        zone.expire_value()
    } else {
        None
    };
    // Every response message carries the EXPIRE option when it was requested
    // (RFC 7314); without the request the OPT record is omitted entirely.
    let transfer_message = || {
        let mut message = Message::response(id, OpCode::Query);
        message.metadata.authoritative = true;
        if let Some(expire) = expire {
            let mut edns = tdns_proto::dns::Edns::new();
            edns.set_max_payload(control.config().server.max_udp_payload);
            tdns_proto::message::set_expire_option(&mut edns, expire);
            message.set_edns(edns);
        }
        message
    };
    let mut messages: Vec<Vec<u8>> = Vec::new();
    let mut current = transfer_message();
    current.add_query(question.clone());
    let mut first = true;

    let push = |messages: &mut Vec<Vec<u8>>,
                mut message: Message,
                previous_mac: &mut Option<Vec<u8>>,
                first: &mut bool|
     -> Option<()> {
        match &signing_key {
            Some(key) => {
                let previous = previous_mac.clone().unwrap_or_default();
                let bytes = tsig::sign_response(&mut message, key, &previous, *first).ok()?;
                *previous_mac = tsig::message_mac(&message);
                *first = false;
                messages.push(bytes);
            }
            None => messages.push(wire::encode(&message).ok()?),
        }
        Some(())
    };

    for record in &records {
        current.add_answer(record.clone());
        let encoded = wire::encode(&current).ok()?;
        if encoded.len() > 60_000 {
            if current.answers.len() == 1 {
                if encoded.len() > 65_000 {
                    warn!(%peer, %zone_name, "record too large for a DNS/TCP message");
                    return Some(vec![failure()?]);
                }
            } else {
                current.answers.pop();
                push(&mut messages, current, &mut previous_mac, &mut first)?;
                current = transfer_message();
                current.add_answer(record.clone());
                if wire::encode(&current).ok()?.len() > 65_000 {
                    warn!(%peer, %zone_name, "record too large for a DNS/TCP message");
                    return Some(vec![failure()?]);
                }
            }
        }
    }
    if !current.answers.is_empty() {
        push(&mut messages, current, &mut previous_mac, &mut first)?;
    }
    info!(%peer, %zone_name, records = records.len(), "zone transfer served");
    Some(messages)
}

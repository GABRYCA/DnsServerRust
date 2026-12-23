//! UDP and TCP DNS transports.

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use socket2::{Domain, Protocol, Socket, Type};
use tdns_proto::{
    dns::{Message, MessageType, OpCode, RecordType, ResponseCode},
    message::{RequestView, Transport, encode_truncated},
    name::NameExt,
    wire,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
use tracing::{debug, error, info, trace, warn};

use crate::{
    auth::AuthService,
    config::Config,
    control::ServerControl,
    error::{Error, Result},
    ratelimit::{QpmDecision, QueryClass},
};

/// A bound DNS server, ready to run.
pub struct DnsServer {
    control: Arc<ServerControl>,
    udp: Vec<Arc<UdpSocket>>,
    tcp: Vec<TcpListener>,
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

        Ok(Self {
            tcp_limit: Arc::new(Semaphore::new(limits.tcp_max_connections.max(1))),
            per_ip: ConnectionTracker::new(limits.tcp_max_connections_per_ip),
            control,
            udp,
            tcp,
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

        let result = loop {
            tokio::select! {
                _ = shutdown.cancelled() => break Ok(()),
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

fn bind_udp(address: SocketAddr) -> io::Result<UdpSocket> {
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
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.bind(&address.into())?;
    socket.set_nonblocking(true)?;
    let socket: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(socket)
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
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        // Bound the work performed for a single datagram; legitimate queries
        // are far below this (RFC 9715 suggests a 1232-byte response limit).
        if received > 4096 {
            trace!(%peer, size = received, "dropping oversized UDP query");
            continue;
        }
        let Ok(permit) = Arc::clone(&limit).try_acquire_owned() else {
            trace!(%peer, "dropping UDP query: concurrency limit reached");
            continue;
        };
        let packet = buffer[..received].to_vec();
        let socket = Arc::clone(&socket);
        let control = Arc::clone(&control);
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(PacketOutcome::Response(response)) =
                handle_packet(&control, &packet, peer.ip(), Transport::Udp).await
                && let Err(error) = socket.send_to(&response, peer).await
            {
                debug!(%peer, %error, "cannot send UDP response");
            }
        });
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

async fn handle_tcp_stream(
    control: Arc<ServerControl>,
    mut stream: TcpStream,
    peer: SocketAddr,
) -> Result<()> {
    stream.set_nodelay(true)?;
    let idle = Duration::from_secs(control.config().server.tcp_idle_timeout_secs.max(1));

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

        if let Some(messages) = axfr_transfer(&control, &payload, peer) {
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
            handle_packet(&control, &payload, peer.ip(), Transport::Tcp).await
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
        Transport::Udp => QueryClass::Udp,
        Transport::Tcp => QueryClass::Tcp,
        Transport::Doh => QueryClass::Doh,
    };
    let response = match control.qpm().check(peer, class) {
        QpmDecision::Allow => match RequestView::new(&message) {
            Ok(request) => control.resolve_transport(&request, peer, transport).await,
            Err(error) => {
                debug!(%error, "invalid DNS request");
                tdns_proto::message::ResponseBuilder::from_raw(&message, ResponseCode::FormErr)
                    .with_max_payload(control.config().server.max_udp_payload)
                    .message()
            }
        },
        QpmDecision::SlipTc => {
            control.stats().record_qpm_limited();
            let mut response =
                tdns_proto::message::ResponseBuilder::from_raw(&message, ResponseCode::NoError)
                    .with_max_payload(control.config().server.max_udp_payload)
                    .message();
            response.metadata.truncation = true;
            response
        }
        QpmDecision::Drop | QpmDecision::RefuseTcp => {
            control.stats().record_qpm_limited();
            // v1 sends no response for refused TCP queries; the client times
            // out or falls back.
            return None;
        }
        QpmDecision::TooManyRequests => {
            control.stats().record_qpm_limited();
            return Some(PacketOutcome::RateLimited);
        }
    };
    encode_response(control, &response, transport)
}

/// Encode `response` for `transport`, truncating to the negotiated payload.
fn encode_response(
    control: &ServerControl,
    response: &Message,
    transport: Transport,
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

    match encode_truncated(response, transport, negotiated) {
        Ok(bytes) => Some(PacketOutcome::Response(bytes)),
        Err(error) => {
            error!(%error, "cannot encode DNS response");
            None
        }
    }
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

    let id = request.id();
    let opcode = request.op_code();
    let question = request.question().clone();
    let zone = request.question().name().canonical();

    let refused = || {
        let mut response = Message::response(id, opcode);
        response.add_query(question.clone());
        response.metadata.response_code = ResponseCode::Refused;
        wire::encode(&response).ok()
    };

    if !control.axfr_allowed(peer.ip()) {
        warn!(%peer, %zone, "zone transfer refused");
        return Some(vec![refused()?]);
    }

    let records = match control.zones().axfr(&zone) {
        Ok(records) => records,
        Err(error) => {
            debug!(%error, %zone, "zone transfer for unknown zone");
            return Some(vec![refused()?]);
        }
    };

    let failure = || {
        let mut response = Message::response(id, opcode);
        response.add_query(question.clone());
        response.metadata.response_code = ResponseCode::ServFail;
        wire::encode(&response).ok()
    };

    let mut messages = Vec::new();
    let mut current = Message::response(id, OpCode::Query);
    current.add_query(question.clone());
    current.metadata.authoritative = true;
    for record in &records {
        current.add_answer(record.clone());
        let encoded = wire::encode(&current).ok()?;
        if encoded.len() > 60_000 {
            if current.answers.len() == 1 {
                if encoded.len() > 65_000 {
                    warn!(%peer, %zone, "record too large for a DNS/TCP message");
                    return Some(vec![failure()?]);
                }
            } else {
                current.answers.pop();
                messages.push(wire::encode(&current).ok()?);
                current = Message::response(id, OpCode::Query);
                current.metadata.authoritative = true;
                current.add_answer(record.clone());
                if wire::encode(&current).ok()?.len() > 65_000 {
                    warn!(%peer, %zone, "record too large for a DNS/TCP message");
                    return Some(vec![failure()?]);
                }
            }
        }
    }
    if !current.answers.is_empty() {
        messages.push(wire::encode(&current).ok()?);
    }
    info!(%peer, %zone, records = records.len(), "zone transfer served");
    Some(messages)
}

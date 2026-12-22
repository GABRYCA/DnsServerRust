//! UDP and TCP DNS transports.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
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
};

/// A bound DNS server, ready to run.
pub struct DnsServer {
    control: Arc<ServerControl>,
    udp: Vec<Arc<UdpSocket>>,
    tcp: Vec<TcpListener>,
    query_limit: Arc<Semaphore>,
    tcp_limit: Arc<Semaphore>,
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
            query_limit: Arc::new(Semaphore::new(limits.max_concurrent_queries.max(1))),
            tcp_limit: Arc::new(Semaphore::new(limits.tcp_max_connections.max(1))),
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
                let limit = Arc::clone(&self.query_limit);
                tasks.spawn(async move { udp_loop(control, socket, limit).await });
            }
        }
        for listener in self.tcp {
            let control = Arc::clone(&self.control);
            let query_limit = Arc::clone(&self.query_limit);
            let tcp_limit = Arc::clone(&self.tcp_limit);
            tasks.spawn(async move { tcp_loop(control, listener, query_limit, tcp_limit).await });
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

async fn udp_loop(
    control: Arc<ServerControl>,
    socket: Arc<UdpSocket>,
    limit: Arc<Semaphore>,
) -> Result<()> {
    let mut buffer = vec![0u8; 65_535];
    loop {
        let (received, peer) = socket.recv_from(&mut buffer).await?;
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
            if let Some(response) =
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
    query_limit: Arc<Semaphore>,
    connection_limit: Arc<Semaphore>,
) -> Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let Ok(permit) = Arc::clone(&connection_limit).try_acquire_owned() else {
            debug!(%peer, "dropping TCP connection: limit reached");
            drop(stream);
            continue;
        };
        let control = Arc::clone(&control);
        let query_limit = Arc::clone(&query_limit);
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(error) = handle_tcp_stream(control, stream, peer, query_limit).await {
                debug!(%peer, %error, "TCP connection closed with error");
            }
        });
    }
}

async fn handle_tcp_stream(
    control: Arc<ServerControl>,
    mut stream: TcpStream,
    peer: SocketAddr,
    query_limit: Arc<Semaphore>,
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

        let _permit = Arc::clone(&query_limit)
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

        if let Some(response) = handle_packet(&control, &payload, peer.ip(), Transport::Tcp).await {
            timeout(idle, stream.write_all(&wire::tcp_frame(&response)?))
                .await
                .map_err(|_| Error::internal("TCP write timed out"))??;
            timeout(idle, stream.flush())
                .await
                .map_err(|_| Error::internal("TCP flush timed out"))??;
        }
    }
}

/// Handle a single DNS message. Returns `None` when the input is malformed or
/// is not a query and should be silently dropped.
pub async fn handle_packet(
    control: &ServerControl,
    packet: &[u8],
    peer: IpAddr,
    transport: Transport,
) -> Option<Vec<u8>> {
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

    let response = match RequestView::new(&message) {
        Ok(request) => control.resolve(&request, peer).await,
        Err(error) => {
            debug!(%error, "invalid DNS request");
            tdns_proto::message::ResponseBuilder::from_raw(&message, ResponseCode::FormErr)
                .message()
        }
    };

    match encode_truncated(
        &response,
        transport,
        control.config().server.max_udp_payload,
    ) {
        Ok(bytes) => Some(bytes),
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

    let mut messages = Vec::new();
    for (index, chunk) in records.chunks(64).enumerate() {
        let mut response = Message::response(id, OpCode::Query);
        if index == 0 {
            response.add_query(question.clone());
        }
        response.metadata.authoritative = true;
        for record in chunk {
            response.add_answer(record.clone());
        }
        messages.push(wire::encode(&response).ok()?);
    }
    info!(%peer, %zone, records = records.len(), "zone transfer served");
    Some(messages)
}

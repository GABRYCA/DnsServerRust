//! Low-level DNS exchange with an upstream server over UDP or TCP.

use std::{net::SocketAddr, time::Duration};

use tdns_proto::{
    dns::{Message, MessageType},
    name::NameExt,
    wire,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::{Instant, timeout},
};

use crate::error::{Error, Result};

/// Send `query` over UDP, falling back to TCP when the response is truncated.
pub async fn exchange_udp(
    query: &Message,
    upstream: SocketAddr,
    budget: Duration,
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
            return exchange_tcp(query, upstream, budget).await;
        }
        if let Ok(response) = wire::decode(&buffer[..received])
            && validate_response(query, &response)
        {
            if response.metadata.truncation {
                return exchange_tcp(query, upstream, budget).await;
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
    let payload = wire::encode(query)?;
    let framed = wire::tcp_frame(&payload)?;
    timeout(budget, async move {
        let stream = TcpStream::connect(upstream).await?;
        stream.set_nodelay(true)?;
        let (mut reader, mut writer) = stream.into_split();
        writer.write_all(&framed).await?;
        writer.flush().await?;

        let mut length = [0u8; 2];
        reader.read_exact(&mut length).await?;
        let length = usize::from(u16::from_be_bytes(length));
        if length == 0 {
            return Err(Error::Upstream(format!(
                "empty TCP response from {upstream}"
            )));
        }
        let mut buffer = vec![0u8; length];
        reader.read_exact(&mut buffer).await?;
        let response = wire::decode(&buffer)?;
        if !validate_response(query, &response) {
            return Err(Error::Upstream(format!(
                "mismatched TCP response from {upstream}"
            )));
        }
        Ok(response)
    })
    .await
    .map_err(|_| Error::Upstream(format!("TCP query to {upstream} timed out")))?
}

/// A response is only accepted when it echoes our ID and question.
pub fn validate_response(query: &Message, response: &Message) -> bool {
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
                    && a.name().canonical() == b.name().canonical()
            })
}

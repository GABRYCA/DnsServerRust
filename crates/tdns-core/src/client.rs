//! Low-level DNS exchange with an upstream server over UDP or TCP.

use std::{net::SocketAddr, time::Duration};

use tdns_proto::{
    dns::{Message, MessageType, Name},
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
        if !validate_response_with(query, &response, strict_case) {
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

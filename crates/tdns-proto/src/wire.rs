//! Encoding and decoding of DNS messages and TCP framing.

use crate::dns::Message;
use crate::error::{ProtoError, Result};

/// Parse a DNS message from untrusted bytes.
pub fn decode(bytes: &[u8]) -> Result<Message> {
    Message::from_vec(bytes).map_err(ProtoError::malformed)
}

/// Encode a DNS message.
pub fn encode(message: &Message) -> Result<Vec<u8>> {
    message
        .to_vec()
        .map_err(|err| ProtoError::Encode(err.to_string()))
}

/// Prefix a DNS payload with the two-byte length used by DNS over TCP.
pub fn tcp_frame(payload: &[u8]) -> Result<Vec<u8>> {
    let len = u16::try_from(payload.len())
        .map_err(|_| ProtoError::Encode("DNS message exceeds 65535 bytes".into()))?;
    let mut framed = Vec::with_capacity(payload.len() + 2);
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(payload);
    Ok(framed)
}

/// Strip the two-byte length prefix from a DNS-over-TCP payload.
pub fn tcp_unframe(frame: &[u8]) -> Result<&[u8]> {
    if frame.len() < 2 {
        return Err(ProtoError::Malformed("short TCP frame".into()));
    }
    let len = usize::from(u16::from_be_bytes([frame[0], frame[1]]));
    if frame.len() != len + 2 {
        return Err(ProtoError::Malformed(format!(
            "TCP frame length mismatch: declared {len}, got {}",
            frame.len() - 2
        )));
    }
    Ok(&frame[2..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{Name, Query, RecordType};

    #[test]
    fn roundtrips_query() {
        let mut message = Message::query();
        message.metadata.id = 42;
        message.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::AAAA,
        ));
        let bytes = encode(&message).unwrap();
        let decoded = decode(&bytes).unwrap();
        assert_eq!(decoded.metadata.id, 42);
        assert_eq!(
            decoded.queries[0].name(),
            &Name::from_ascii("example.com.").unwrap()
        );
    }

    #[test]
    fn rejects_garbage() {
        assert!(decode(&[0xff; 3]).is_err());
        assert!(decode(&[]).is_err());
    }

    #[test]
    fn rejects_compression_pointer_loops() {
        // Header: ID, RD, one question. Question name is a pointer to itself.
        let bytes = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C,
            0x00, 0x01, 0x00, 0x01,
        ];
        assert!(decode(&bytes).is_err());
    }

    #[test]
    fn tcp_frame_rejects_oversized_payload() {
        assert!(tcp_frame(&vec![0u8; 65_536]).is_err());
    }

    #[test]
    fn tcp_framing_roundtrip() {
        let payload = b"hello dns";
        let framed = tcp_frame(payload).unwrap();
        assert_eq!(tcp_unframe(&framed).unwrap(), payload);
    }

    #[test]
    fn tcp_unframe_rejects_mismatch() {
        assert!(tcp_unframe(&[0, 9, 1, 2]).is_err());
        assert!(tcp_unframe(&[0]).is_err());
    }

    proptest::proptest! {
        #[test]
        fn tcp_framing_roundtrips_arbitrary_payloads(
            payload in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..=65535)
        ) {
            let framed = tcp_frame(&payload).unwrap();
            proptest::prop_assert_eq!(tcp_unframe(&framed).unwrap(), payload.as_slice());
        }

        #[test]
        fn tcp_framing_rejects_oversized_payloads(
            payload in proptest::collection::vec(proptest::prelude::any::<u8>(), 65536..70000)
        ) {
            proptest::prop_assert!(tcp_frame(&payload).is_err());
        }
    }
}

//! Request inspection and response construction.

use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};

use crate::dns::{Edns, Message, MessageType, OpCode, Query, Record, ResponseCode};
use crate::error::{ProtoError, Result};
use crate::record::{decrement_ttl, min_ttl};

/// Transport over which a DNS message was received.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
    Doh,
    /// DNS over TLS (RFC 7858).
    Dot,
    /// DNS over QUIC (RFC 9250).
    Doq,
}

impl Transport {
    /// Largest DNS message this transport can carry.
    pub fn max_message_size(self, udp_payload: u16) -> usize {
        match self {
            Self::Udp => usize::from(udp_payload.max(512)),
            // Stream transports use the 16-bit length prefix (RFC 1035 4.2.2,
            // RFC 9250 section 4.2), so the message itself may be 65535 bytes.
            Self::Tcp | Self::Doh | Self::Dot | Self::Doq => usize::from(u16::MAX),
        }
    }

    pub fn is_stream(self) -> bool {
        matches!(self, Self::Tcp | Self::Doh | Self::Dot | Self::Doq)
    }

    /// Whether the transport encrypts the query (RFC 7830 section 6 permits
    /// EDNS Padding only on encrypted transports).
    pub fn is_encrypted(self) -> bool {
        matches!(self, Self::Doh | Self::Dot | Self::Doq)
    }
}

/// A validated view over an incoming DNS request.
#[derive(Debug)]
pub struct RequestView<'a> {
    message: &'a Message,
}

impl<'a> RequestView<'a> {
    /// Validate `message` as a standard query.
    pub fn new(message: &'a Message) -> Result<Self> {
        if message.metadata.message_type != MessageType::Query {
            return Err(ProtoError::InvalidRequest("message is a response".into()));
        }
        if message.queries.len() != 1 {
            return Err(ProtoError::InvalidRequest(format!(
                "expected exactly one question, got {}",
                message.queries.len()
            )));
        }
        Ok(Self { message })
    }

    pub fn message(&self) -> &'a Message {
        self.message
    }

    pub fn id(&self) -> u16 {
        self.message.metadata.id
    }

    pub fn op_code(&self) -> OpCode {
        self.message.metadata.op_code
    }

    pub fn question(&self) -> &'a Query {
        // RequestView::new guarantees exactly one question.
        &self.message.queries[0]
    }

    pub fn recursion_desired(&self) -> bool {
        self.message.metadata.recursion_desired
    }

    pub fn checking_disabled(&self) -> bool {
        self.message.metadata.checking_disabled
    }

    pub fn edns(&self) -> Option<&'a Edns> {
        self.message.edns.as_ref()
    }

    pub fn dnssec_ok(&self) -> bool {
        self.edns()
            .map(|edns| edns.flags().dnssec_ok)
            .unwrap_or(false)
    }

    pub fn edns_version(&self) -> u8 {
        self.edns().map(Edns::version).unwrap_or(0)
    }

    /// UDP payload size negotiated with this client.
    pub fn max_payload(&self, server_max: u16) -> u16 {
        match self.edns() {
            Some(edns) => edns.max_payload().min(server_max).max(512),
            None => 512,
        }
    }

    /// EDNS Client Subnet option (RFC 7871) sent by the client, if any.
    pub fn client_subnet(&self) -> Option<ClientSubnet> {
        match self.edns()?.option(EdnsCode::Subnet)? {
            EdnsOption::Subnet(subnet) => Some(*subnet),
            _ => None,
        }
    }

    /// EDNS EXPIRE option (RFC 7314) sent by the client, if any.
    pub fn edns_expire(&self) -> Option<u32> {
        self.edns().and_then(expire_option)
    }

    /// Whether the client asked for the server's EXPIRE value: the empty
    /// EXPIRE option in the request (RFC 7314).
    pub fn expire_requested(&self) -> bool {
        self.edns().is_some_and(expire_requested)
    }

    /// Raw bytes of the first EDNS COOKIE option (RFC 7873), if present.
    ///
    /// hickory has no typed Cookie variant, so the option travels as
    /// `EdnsOption::Unknown(10, data)`. Only the first option is considered,
    /// as RFC 7873 section 5.2 requires.
    pub fn cookie(&self) -> Option<&[u8]> {
        match self.edns()?.option(EdnsCode::Cookie)? {
            EdnsOption::Unknown(10, data) => Some(data.as_slice()),
            _ => None,
        }
    }

    /// Whether the client sent an EDNS Padding option (RFC 7830). Any
    /// padding content is accepted; only presence matters.
    pub fn padding_requested(&self) -> bool {
        matches!(
            self.edns().and_then(|edns| edns.option(EdnsCode::Padding)),
            Some(EdnsOption::Unknown(12, _))
        )
    }
}

/// The EDNS EXPIRE value (RFC 7314, option code 9) carried by `edns`.
///
/// hickory has no typed variant for EXPIRE, so it travels as an unknown
/// option with a four-byte big-endian value; anything else is ignored.
pub fn expire_option(edns: &Edns) -> Option<u32> {
    match edns.option(EdnsCode::Expire)? {
        EdnsOption::Unknown(code, bytes) if *code == 9 => {
            let bytes: [u8; 4] = bytes.as_slice().try_into().ok()?;
            Some(u32::from_be_bytes(bytes))
        }
        _ => None,
    }
}

/// Insert (or replace) the EDNS EXPIRE option in `edns`.
pub fn set_expire_option(edns: &mut Edns, expire: u32) {
    // hickory's OPT::insert appends, so drop any existing EXPIRE first.
    edns.options_mut().remove(EdnsCode::Expire);
    edns.options_mut()
        .insert(EdnsOption::Unknown(9, expire.to_be_bytes().to_vec()));
}

/// Whether `edns` carries the empty EXPIRE option: a request asking for the
/// server's EXPIRE value (RFC 7314 section 3).
pub fn expire_requested(edns: &Edns) -> bool {
    matches!(edns.option(EdnsCode::Expire), Some(EdnsOption::Unknown(9, data)) if data.is_empty())
}

/// Insert (or replace) the empty EXPIRE option in a request `edns`.
pub fn set_expire_request(edns: &mut Edns) {
    edns.options_mut().remove(EdnsCode::Expire);
    edns.options_mut()
        .insert(EdnsOption::Unknown(9, Vec::new()));
}

/// Response padding block size recommended by RFC 8467 section 4.1.
pub const RESPONSE_PADDING_BLOCK: usize = 468;

/// Insert (or replace) the EDNS Padding option (RFC 7830) in `edns` so a
/// message of `message_len` bytes (without the padding option) plus the
/// 4-byte option header lands on a multiple of `block`. Returns the number
/// of bytes added (header plus data). Padding is always the last option:
/// any existing Padding option is removed first.
pub fn set_padding_option(edns: &mut Edns, message_len: usize, block: usize) -> usize {
    edns.options_mut().remove(EdnsCode::Padding);
    let pad = (block - ((message_len + 4) % block)) % block;
    edns.options_mut()
        .insert(EdnsOption::Unknown(12, vec![0u8; pad]));
    pad + 4
}

/// Builds a DNS response based on an incoming request.
#[derive(Debug)]
pub struct ResponseBuilder {
    id: u16,
    op_code: OpCode,
    recursion_desired: bool,
    checking_disabled: bool,
    question: Option<Query>,
    edns_requested: bool,
    dnssec_ok: bool,
    max_payload: u16,
    /// EDNS Client Subnet echoed back to the client (RFC 7871), scope 0.
    client_subnet: Option<ClientSubnet>,
    /// EDNS EXPIRE value to advertise (RFC 7314), when one was requested.
    expire: Option<u32>,
    /// Complete EDNS COOKIE option value to send back (RFC 7873), when a
    /// cookie was issued or validated.
    cookie: Option<Vec<u8>>,
    rcode: ResponseCode,
    authoritative: bool,
    recursion_available: bool,
    authentic_data: bool,
    answers: Vec<Record>,
    authorities: Vec<Record>,
    additionals: Vec<Record>,
}

impl ResponseBuilder {
    /// Start a response for `request`.
    pub fn from_request(request: &RequestView<'_>, recursion_available: bool) -> Self {
        Self {
            id: request.id(),
            op_code: request.op_code(),
            recursion_desired: request.recursion_desired(),
            checking_disabled: request.checking_disabled(),
            question: Some(request.question().clone()),
            edns_requested: request.edns().is_some(),
            dnssec_ok: request.dnssec_ok(),
            max_payload: request.max_payload(4096),
            client_subnet: None,
            expire: None,
            cookie: None,
            rcode: ResponseCode::NoError,
            authoritative: false,
            recursion_available,
            authentic_data: false,
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
    }

    /// Start a response that only echoes the request header (used for errors
    /// where the question could not be parsed).
    pub fn from_raw(message: &Message, rcode: ResponseCode) -> Self {
        Self {
            id: message.metadata.id,
            op_code: message.metadata.op_code,
            recursion_desired: message.metadata.recursion_desired,
            checking_disabled: message.metadata.checking_disabled,
            question: message.queries.first().cloned(),
            edns_requested: message.edns.is_some(),
            dnssec_ok: message
                .edns
                .as_ref()
                .map(|edns| edns.flags().dnssec_ok)
                .unwrap_or(false),
            max_payload: message
                .edns
                .as_ref()
                .map(Edns::max_payload)
                .unwrap_or(512)
                .max(512),
            client_subnet: None,
            expire: None,
            cookie: None,
            rcode,
            authoritative: false,
            recursion_available: false,
            authentic_data: false,
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
    }

    /// Limit the EDNS payload size advertised in the response.
    pub fn with_max_payload(mut self, max_payload: u16) -> Self {
        self.max_payload = self.max_payload.min(max_payload).max(512);
        self
    }

    pub fn rcode(mut self, rcode: ResponseCode) -> Self {
        self.rcode = rcode;
        self
    }

    pub fn authoritative(mut self, authoritative: bool) -> Self {
        self.authoritative = authoritative;
        self
    }

    pub fn recursion_available(mut self, available: bool) -> Self {
        self.recursion_available = available;
        self
    }

    pub fn authentic_data(mut self, authentic: bool) -> Self {
        self.authentic_data = authentic;
        self
    }

    /// Echo the client's EDNS Client Subnet in the response (RFC 7871
    /// section 7.2.2): the source prefix as received, with scope 0 when the
    /// answer is not specific to a subnet. Ignored unless the request itself
    /// carried EDNS.
    pub fn set_client_subnet_echo(&mut self, subnet: Option<ClientSubnet>) {
        self.client_subnet = subnet;
    }

    /// Advertise `expire` in the response's EDNS EXPIRE option (RFC 7314).
    /// Ignored unless the request carried EDNS.
    pub fn set_expire_option(&mut self, expire: u32) {
        self.expire = Some(expire);
    }

    /// Send `cookie` as the response's EDNS COOKIE option (RFC 7873):
    /// client cookie (8 bytes) followed by server cookie (16 bytes).
    /// Ignored unless the request carried EDNS.
    pub fn set_cookie_option(&mut self, cookie: &[u8]) {
        self.cookie = Some(cookie.to_vec());
    }

    pub fn add_answer(&mut self, record: Record) -> &mut Self {
        self.answers.push(record);
        self
    }

    pub fn add_authority(&mut self, record: Record) -> &mut Self {
        self.authorities.push(record);
        self
    }

    pub fn add_additional(&mut self, record: Record) -> &mut Self {
        self.additionals.push(record);
        self
    }

    pub fn answers(&self) -> &[Record] {
        &self.answers
    }

    pub fn authorities(&self) -> &[Record] {
        &self.authorities
    }

    /// Materialize the response message.
    ///
    /// Consumes the builder so the question and the record sections are
    /// moved, not cloned: the builder is always terminal in the pipeline.
    pub fn into_message(self) -> Message {
        let mut metadata = crate::dns::Metadata::response_from_request(&self.request_metadata());
        metadata.recursion_available = self.recursion_available;
        metadata.authoritative = self.authoritative;
        metadata.authentic_data = self.authentic_data;
        metadata.response_code = self.rcode;

        let mut message = Message::new(self.id, MessageType::Response, self.op_code);
        message.metadata = metadata;
        message.queries = self.question.into_iter().collect();
        message.answers = self.answers;
        message.authorities = self.authorities;
        message.additionals = self.additionals;

        if self.edns_requested {
            let mut edns = Edns::new();
            edns.set_max_payload(self.max_payload);
            edns.set_version(0);
            edns.set_dnssec_ok(self.dnssec_ok);
            edns.set_rcode_high(self.rcode.high());
            if let Some(subnet) = self.client_subnet {
                edns.options_mut().insert(EdnsOption::Subnet(subnet));
            }
            if let Some(expire) = self.expire {
                set_expire_option(&mut edns, expire);
            }
            if let Some(cookie) = self.cookie {
                edns.options_mut().insert(EdnsOption::Unknown(10, cookie));
            }
            message.edns = Some(edns);
        }

        message
    }

    fn request_metadata(&self) -> crate::dns::Metadata {
        let mut metadata = crate::dns::Metadata::new(self.id, MessageType::Query, self.op_code);
        metadata.recursion_desired = self.recursion_desired;
        metadata.checking_disabled = self.checking_disabled;
        metadata
    }

    /// Encode the response, truncating it for the given transport if needed.
    pub fn build(self, transport: Transport) -> Result<Vec<u8>> {
        let max_payload = self.max_payload;
        encode_truncated(&self.into_message(), transport, max_payload)
    }
}

/// Encode `message` for `transport`, truncating record sections until it fits
/// and setting the TC bit when anything had to be removed.
pub fn encode_truncated(
    message: &Message,
    transport: Transport,
    udp_payload: u16,
) -> Result<Vec<u8>> {
    let limit = transport.max_message_size(udp_payload);
    let encoded = crate::wire::encode(message)?;
    if encoded.len() <= limit {
        return Ok(encoded);
    }

    let mut base = message.clone();
    base.metadata.truncation = true;
    let total = base.answers.len() + base.authorities.len() + base.additionals.len();

    // Removing all records is the smallest possible message. If even that
    // does not fit (tiny EDNS buffer, huge question), return it anyway.
    let minimal = truncate_message(&base, total);
    if crate::wire::encode(&minimal)?.len() > limit {
        return crate::wire::encode(&minimal);
    }

    // The encoded size is monotonic in the number of removed records, so find
    // the smallest removal that fits with a binary search instead of
    // re-encoding after every single record.
    let mut low = 1usize;
    let mut high = total;
    while low < high {
        let middle = (low + high) / 2;
        if crate::wire::encode(&truncate_message(&base, middle))?.len() <= limit {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    crate::wire::encode(&truncate_message(&base, low))
}

/// Remove `count` records from the end of the additional, authority and answer
/// sections, in that order.
fn truncate_message(message: &Message, count: usize) -> Message {
    let mut message = message.clone();
    let mut left = count;
    while left > 0 {
        if message.additionals.pop().is_some()
            || message.authorities.pop().is_some()
            || message.answers.pop().is_some()
        {
            left -= 1;
        } else {
            break;
        }
    }
    message
}

/// Adjusts every TTL in a cached message by the elapsed time.
pub fn age_message(message: &mut Message, elapsed_secs: u32) {
    for record in message
        .answers
        .iter_mut()
        .chain(message.authorities.iter_mut())
        .chain(message.additionals.iter_mut())
    {
        decrement_ttl(record, elapsed_secs);
    }
}

/// Smallest TTL in a message, if it has any records.
pub fn message_min_ttl(message: &Message) -> Option<u32> {
    min_ttl(
        message
            .answers
            .iter()
            .chain(message.authorities.iter())
            .chain(message.additionals.iter()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{Name, RecordType};
    use crate::record;

    fn request() -> Message {
        let mut message = Message::query();
        message.metadata.id = 0x1234;
        message.metadata.recursion_desired = true;
        message.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
        ));
        message
    }

    #[test]
    fn rejects_responses() {
        let mut message = request();
        message.metadata.message_type = MessageType::Response;
        assert!(RequestView::new(&message).is_err());
    }

    #[test]
    fn rejects_multiple_questions() {
        let mut message = request();
        message.add_query(Query::query(
            Name::from_ascii("example.net.").unwrap(),
            RecordType::A,
        ));
        assert!(RequestView::new(&message).is_err());
    }

    #[test]
    fn builds_a_response_with_matching_id_and_question() {
        let message = request();
        let view = RequestView::new(&message).unwrap();
        let mut builder = ResponseBuilder::from_request(&view, true);
        builder.add_answer(record::a(
            Name::from_ascii("example.com.").unwrap(),
            60,
            "192.0.2.1".parse().unwrap(),
        ));
        let bytes = builder.build(Transport::Udp).unwrap();
        let response = crate::wire::decode(&bytes).unwrap();
        assert_eq!(response.metadata.id, 0x1234);
        assert_eq!(response.metadata.message_type, MessageType::Response);
        assert!(response.metadata.recursion_available);
        assert_eq!(response.queries.len(), 1);
        assert_eq!(response.answers.len(), 1);
    }

    #[test]
    fn negotiates_edns_payload_size() {
        let mut message = request();
        assert_eq!(RequestView::new(&message).unwrap().max_payload(1232), 512);

        let mut edns = Edns::new();
        edns.set_max_payload(4096);
        message.set_edns(edns);
        assert_eq!(RequestView::new(&message).unwrap().max_payload(1232), 1232);

        let mut edns = Edns::new();
        edns.set_max_payload(600);
        message.set_edns(edns);
        assert_eq!(RequestView::new(&message).unwrap().max_payload(1232), 600);
    }

    #[test]
    fn reads_and_writes_edns_expire() {
        let mut message = request();
        assert!(RequestView::new(&message).unwrap().edns_expire().is_none());

        let mut edns = Edns::new();
        set_expire_option(&mut edns, 604_800);
        message.set_edns(edns);
        assert_eq!(
            RequestView::new(&message).unwrap().edns_expire(),
            Some(604_800)
        );

        // Wrong length is ignored, never panics.
        let mut edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Unknown(9, vec![1, 2, 3]));
        message.set_edns(edns);
        assert!(RequestView::new(&message).unwrap().edns_expire().is_none());
    }

    #[test]
    fn roundtrips_both_edns_expire_forms() {
        let mut edns = Edns::new();
        assert!(!expire_requested(&edns));
        assert!(expire_option(&edns).is_none());

        // Response form: a four-byte value.
        set_expire_option(&mut edns, 604_800);
        assert!(!expire_requested(&edns));
        assert_eq!(expire_option(&edns), Some(604_800));

        // Request form: the same option code with no data.
        set_expire_request(&mut edns);
        assert!(expire_requested(&edns));
        assert!(expire_option(&edns).is_none());

        // Both forms survive a wire roundtrip.
        let mut message = request();
        message.set_edns(edns);
        let decoded = crate::wire::decode(&crate::wire::encode(&message).unwrap()).unwrap();
        let edns = decoded.edns.as_ref().unwrap();
        assert!(expire_requested(edns));
        assert!(expire_option(edns).is_none());

        let mut edns = Edns::new();
        set_expire_option(&mut edns, 42);
        message.set_edns(edns);
        let decoded = crate::wire::decode(&crate::wire::encode(&message).unwrap()).unwrap();
        assert_eq!(expire_option(decoded.edns.as_ref().unwrap()), Some(42));
        assert!(!expire_requested(decoded.edns.as_ref().unwrap()));
    }

    #[test]
    fn response_builder_carries_edns_expire_when_requested() {
        let mut message = request();
        let mut edns = Edns::new();
        set_expire_request(&mut edns);
        message.set_edns(edns);
        let view = RequestView::new(&message).unwrap();
        assert!(view.expire_requested());

        let mut builder = ResponseBuilder::from_request(&view, true);
        builder.set_expire_option(604_800);
        let response = builder.into_message();
        assert_eq!(
            response.edns.as_ref().and_then(expire_option),
            Some(604_800)
        );

        // Without EDNS in the request there is no OPT to carry the option.
        let plain = request();
        let view = RequestView::new(&plain).unwrap();
        let mut builder = ResponseBuilder::from_request(&view, true);
        builder.set_expire_option(604_800);
        assert!(builder.into_message().edns.is_none());
    }

    #[test]
    fn reads_client_subnet_option() {
        let mut message = request();
        assert!(
            RequestView::new(&message)
                .unwrap()
                .client_subnet()
                .is_none()
        );

        let subnet = ClientSubnet::new("198.51.100.0".parse().unwrap(), 24, 0);
        let mut edns = Edns::new();
        edns.options_mut().insert(EdnsOption::Subnet(subnet));
        message.set_edns(edns);
        let view = RequestView::new(&message).unwrap();
        let parsed = view.client_subnet().expect("ECS option");
        assert_eq!(
            parsed.addr(),
            "198.51.100.0".parse::<std::net::IpAddr>().unwrap()
        );
        assert_eq!(parsed.source_prefix(), 24);
        assert_eq!(parsed.scope_prefix(), 0);
    }

    #[test]
    fn reads_cookie_and_padding_options() {
        let mut message = request();
        let view = RequestView::new(&message).unwrap();
        assert!(view.cookie().is_none());
        assert!(!view.padding_requested());

        let mut edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Unknown(10, vec![1, 2, 3, 4, 5, 6, 7, 8]));
        edns.options_mut()
            .insert(EdnsOption::Unknown(12, vec![9, 9]));
        message.set_edns(edns);
        let view = RequestView::new(&message).unwrap();
        assert_eq!(view.cookie(), Some(&[1, 2, 3, 4, 5, 6, 7, 8][..]));
        assert!(view.padding_requested());

        assert!(Transport::Dot.is_encrypted());
        assert!(Transport::Doh.is_encrypted());
        assert!(Transport::Doq.is_encrypted());
        assert!(!Transport::Udp.is_encrypted());
        assert!(!Transport::Tcp.is_encrypted());
    }

    #[test]
    fn response_builder_carries_cookie_when_requested() {
        let mut message = request();
        let mut edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Unknown(10, vec![0u8; 8]));
        message.set_edns(edns);
        let view = RequestView::new(&message).unwrap();
        let mut builder = ResponseBuilder::from_request(&view, true);
        builder.set_cookie_option(&[7u8; 24]);
        let response = builder.into_message();
        let edns = response.edns.as_ref().expect("response EDNS");
        assert!(matches!(
            edns.option(EdnsCode::Cookie),
            Some(EdnsOption::Unknown(10, data)) if data == &vec![7u8; 24]
        ));

        // Without EDNS in the request there is no OPT to carry the option.
        let plain = request();
        let view = RequestView::new(&plain).unwrap();
        let mut builder = ResponseBuilder::from_request(&view, true);
        builder.set_cookie_option(&[7u8; 24]);
        assert!(builder.into_message().edns.is_none());
    }

    #[test]
    fn padding_option_aligns_message_to_block() {
        for len in [0usize, 1, 100, 463, 464, 465, 1000, 4096] {
            let mut edns = Edns::new();
            let added = set_padding_option(&mut edns, len, RESPONSE_PADDING_BLOCK);
            assert_eq!((len + added) % RESPONSE_PADDING_BLOCK, 0, "len {len}");
            // Replacing keeps exactly one padding option.
            let again = set_padding_option(&mut edns, len, RESPONSE_PADDING_BLOCK);
            assert_eq!(added, again);
            assert!(matches!(
                edns.option(EdnsCode::Padding),
                Some(EdnsOption::Unknown(12, data)) if data.iter().all(|b| *b == 0)
            ));
        }
    }

    #[test]
    fn echoes_client_subnet_in_the_response() {
        let mut message = request();
        let mut edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                "198.51.100.0".parse().unwrap(),
                24,
                0,
            )));
        message.set_edns(edns);
        let view = RequestView::new(&message).unwrap();
        let mut builder = ResponseBuilder::from_request(&view, true);
        builder.set_client_subnet_echo(view.client_subnet());
        let response = builder.into_message();
        let echoed = response
            .edns
            .as_ref()
            .and_then(|edns| edns.option(EdnsCode::Subnet));
        match echoed {
            Some(EdnsOption::Subnet(subnet)) => {
                assert_eq!(subnet.source_prefix(), 24);
                assert_eq!(subnet.scope_prefix(), 0);
            }
            other => panic!("expected an ECS echo, got {other:?}"),
        }

        // Without EDNS in the request the echo is dropped: the response has
        // no OPT record to carry it.
        let plain = request();
        let view = RequestView::new(&plain).unwrap();
        let mut builder = ResponseBuilder::from_request(&view, true);
        builder.set_client_subnet_echo(Some(ClientSubnet::new(
            "198.51.100.0".parse().unwrap(),
            24,
            0,
        )));
        assert!(builder.into_message().edns.is_none());
    }

    #[test]
    fn truncates_large_udp_responses() {
        let message = request();
        let view = RequestView::new(&message).unwrap();
        let mut builder = ResponseBuilder::from_request(&view, true);
        for i in 0..100u32 {
            builder.add_answer(record::txt(
                Name::from_ascii("example.com.").unwrap(),
                60,
                format!("padding-{i}-{}", "x".repeat(40)),
            ));
        }
        let bytes = builder.build(Transport::Udp).unwrap();
        assert!(bytes.len() <= 512);
        let response = crate::wire::decode(&bytes).unwrap();
        assert!(response.metadata.truncation);
    }

    #[test]
    fn tcp_responses_are_not_truncated_at_512() {
        let message = request();
        let view = RequestView::new(&message).unwrap();
        let mut builder = ResponseBuilder::from_request(&view, true);
        for i in 0..100u32 {
            builder.add_answer(record::txt(
                Name::from_ascii("example.com.").unwrap(),
                60,
                format!("padding-{i}-{}", "x".repeat(40)),
            ));
        }
        let bytes = builder.build(Transport::Tcp).unwrap();
        assert!(bytes.len() > 512);
        let response = crate::wire::decode(&bytes).unwrap();
        assert!(!response.metadata.truncation);
    }
}

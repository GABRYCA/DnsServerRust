//! Zone transfer client (AXFR/IXFR), NOTIFY sending and SOA probing.
//!
//! AXFR and IXFR run over one TCP connection (RFC 5936, RFC 1995). Responses
//! are TSIG-verified message by message when a key is configured; the MAC of
//! each message is chained into the next one (RFC 8945 §5.3.1).

use std::{collections::HashMap, net::SocketAddr, time::Duration};

use hickory_proto::rr::{Name, RData, Record, RecordType};
use tdns_proto::{
    dns::{Edns, Message, MessageType, OpCode, Query, ResponseCode},
    message::{expire_option, set_expire_request},
    name::NameExt,
    wire,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, timeout},
};
use tracing::{debug, warn};

use crate::{
    client,
    config::ForwarderProtocol,
    error::Error as CoreError,
    tsig::{self, TsigKey},
};

/// Overall budget for one transfer (connect, query, all response messages).
pub const TRANSFER_TIMEOUT: Duration = Duration::from_secs(10);
/// Budget for a single SOA probe or auxiliary query.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Errors of the transfer client.
#[derive(Debug, thiserror::Error)]
pub enum XfrError {
    #[error("zone transfer I/O failed: {0}")]
    Io(String),
    #[error("zone transfer failed: {0}")]
    Transport(String),
    #[error("server returned {0:?}")]
    Rcode(ResponseCode),
    #[error("malformed transfer: {0}")]
    Malformed(String),
    #[error("TSIG failed: {0}")]
    Tsig(String),
    #[error("zone error: {0}")]
    Zone(String),
}

impl From<CoreError> for XfrError {
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::Upstream(message) => Self::Transport(message),
            CoreError::Auth(message) => Self::Tsig(message),
            CoreError::Zone(message) => Self::Zone(message),
            other => Self::Transport(other.to_string()),
        }
    }
}

impl From<tdns_proto::ProtoError> for XfrError {
    fn from(error: tdns_proto::ProtoError) -> Self {
        Self::Malformed(error.to_string())
    }
}

impl From<std::io::Error> for XfrError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

/// RFC 1982 serial comparison: is `candidate` newer than `current`?
pub fn serial_is_newer(candidate: u32, current: u32) -> bool {
    (candidate.wrapping_sub(current) as i32) > 0
}

/// SOA fields needed by the refreshers.
#[derive(Debug, Clone)]
pub struct SoaInfo {
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
    /// EXPIRE option carried by the response EDNS (RFC 7314), if any.
    pub expire_option: Option<u32>,
    pub record: Record,
}

/// Serial of a SOA record, if it is one.
pub fn soa_serial(record: &Record) -> Option<u32> {
    match &record.data {
        RData::SOA(soa) => Some(soa.serial),
        _ => None,
    }
}

/// Extract the refreshable fields of a SOA record.
pub fn soa_info(record: &Record) -> Option<SoaInfo> {
    let RData::SOA(soa) = &record.data else {
        return None;
    };
    Some(SoaInfo {
        serial: soa.serial,
        refresh: u32::try_from(soa.refresh).unwrap_or(3600),
        retry: u32::try_from(soa.retry).unwrap_or(600),
        expire: u32::try_from(soa.expire).unwrap_or(604_800),
        minimum: soa.minimum,
        expire_option: None,
        record: record.clone(),
    })
}

/// EDNS carrying the empty EXPIRE option: ask the server for its RFC 7314
/// EXPIRE value in the response.
fn expire_request_edns() -> Edns {
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    set_expire_request(&mut edns);
    edns
}

/// Query `name`/`qtype` at `server` over UDP (falling back to TCP when
/// truncated) and return the response.
pub async fn query_records(server: SocketAddr, name: &Name, qtype: RecordType) -> Option<Message> {
    let query = probe_query(name, qtype);
    match client::exchange_udp(&query, server, PROBE_TIMEOUT).await {
        Ok(response) => Some(response),
        Err(error) => {
            debug!(%server, %name, %error, "probe query failed");
            None
        }
    }
}

fn probe_query(name: &Name, qtype: RecordType) -> Message {
    let mut query = Message::query();
    query.metadata.id = rand::random::<u16>();
    query.metadata.recursion_desired = false;
    query.add_query(Query::query(name.clone(), qtype));
    query
}

/// SOA record of `zone` served by `server`, if it can be reached. The
/// protocol is explicit because a secondary's primaries are addressed by the
/// same socket for the probe and for the transfer.
pub async fn soa_info_at(
    server: SocketAddr,
    zone: &Name,
    protocol: ForwarderProtocol,
) -> Option<SoaInfo> {
    let mut query = probe_query(zone, RecordType::SOA);
    // RFC 7314: the EXPIRE request asks the primary how long it allows us to
    // keep serving the zone without a refresh.
    query.set_edns(expire_request_edns());
    let exchange = async {
        match protocol {
            ForwarderProtocol::Udp => client::exchange_udp(&query, server, PROBE_TIMEOUT).await,
            ForwarderProtocol::Tcp => client::exchange_tcp(&query, server, PROBE_TIMEOUT).await,
            // Zone transfers and probes stay on plaintext UDP/TCP: encrypted
            // transports have no pinned-IP/SNI context here (a secondary's
            // primaries are plain socket addresses).
            ForwarderProtocol::Tls | ForwarderProtocol::Https | ForwarderProtocol::Doq => {
                debug!(%server, %zone, ?protocol, "encrypted transports are not used for probes");
                Err(CoreError::Upstream(format!(
                    "encrypted transports are not used for SOA probes to {server}"
                )))
            }
        }
    };
    let response = match exchange.await {
        Ok(response) => response,
        Err(error) => {
            debug!(%server, %zone, %error, "SOA probe failed");
            return None;
        }
    };
    if response.metadata.response_code != ResponseCode::NoError {
        return None;
    }
    let apex = zone.canonical();
    let record = response.answers.iter().find(|record| {
        record.record_type() == RecordType::SOA && record.name.canonical() == apex
    })?;
    let mut info = soa_info(record)?;
    info.expire_option = response.edns.as_ref().and_then(expire_option);
    Some(info)
}

/// Serial of the SOA served by `server` for `zone`.
pub async fn soa_serial_at(
    server: SocketAddr,
    zone: &Name,
    protocol: ForwarderProtocol,
) -> Option<u32> {
    soa_info_at(server, zone, protocol)
        .await
        .map(|soa| soa.serial)
}

/// Run one TCP transfer: send `query` (TSIG-signed when a key is given), read
/// framed responses until `done` returns true, the server closes the
/// connection, or the transfer budget runs out. Returns the transferred
/// records and the EXPIRE option of the response EDNS, if the server sent one.
async fn transfer_records(
    server: SocketAddr,
    query: &Message,
    tsig_key: Option<&TsigKey>,
    done: impl Fn(&[Record]) -> bool,
) -> Result<(Vec<Record>, Option<u32>), XfrError> {
    let deadline = Instant::now() + TRANSFER_TIMEOUT;

    let (query_bytes, mut previous_mac) = match tsig_key {
        Some(key) => {
            let mut signed = query.clone();
            let bytes = tsig::sign_request(&mut signed, key)?;
            (bytes, tsig::message_mac(&signed))
        }
        None => (wire::encode(query)?, None),
    };
    let framed = wire::tcp_frame(&query_bytes)?;

    let mut stream = timeout_until(deadline, TcpStream::connect(server)).await?;
    stream.set_nodelay(true)?;
    timeout_until(deadline, stream.write_all(&framed)).await?;
    timeout_until(deadline, stream.flush()).await?;

    let mut records: Vec<Record> = Vec::new();
    let mut expire: Option<u32> = None;
    let mut verified_any = false;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(XfrError::Transport(format!(
                "transfer from {server} timed out"
            )));
        }
        let mut length = [0u8; 2];
        match timeout(remaining, stream.read_exact(&mut length)).await {
            Err(_) => {
                return Err(XfrError::Transport(format!(
                    "transfer from {server} timed out"
                )));
            }
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Ok(Err(error)) => return Err(error.into()),
            Ok(Ok(_)) => {}
        }
        let size = usize::from(u16::from_be_bytes(length));
        if size == 0 {
            break;
        }
        let mut buffer = vec![0u8; size];
        let remaining = deadline.saturating_duration_since(Instant::now());
        timeout(remaining, stream.read_exact(&mut buffer))
            .await
            .map_err(|_| XfrError::Transport(format!("transfer from {server} timed out")))??;

        let message = wire::decode(&buffer)?;
        if message.metadata.message_type != MessageType::Response {
            return Err(XfrError::Malformed("transfer peer sent a query".into()));
        }
        if message.metadata.response_code != ResponseCode::NoError {
            return Err(XfrError::Rcode(message.metadata.response_code));
        }
        if let Some(key) = tsig_key {
            if message.signature().is_some() {
                let first = !verified_any;
                match tsig::verify_response(&buffer, key, previous_mac.as_deref(), first) {
                    Ok(mac) => {
                        previous_mac = Some(mac);
                        verified_any = true;
                    }
                    Err(error) => return Err(XfrError::Tsig(error.to_string())),
                }
            } else {
                // RFC 8945 requires every message of a signed transfer to be
                // signed; v1 accepts unsigned responses but warns.
                warn!(%server, "zone transfer response is not TSIG signed");
            }
        }
        records.extend(message.answers.iter().cloned());
        if expire.is_none() {
            expire = message.edns.as_ref().and_then(expire_option);
        }
        if done(&records) {
            break;
        }
    }
    Ok((records, expire))
}

async fn timeout_until<F, T>(deadline: Instant, future: F) -> Result<T, XfrError>
where
    F: std::future::Future<Output = std::io::Result<T>>,
{
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(XfrError::Transport("zone transfer timed out".into()));
    }
    match timeout(remaining, future).await {
        Ok(result) => Ok(result?),
        Err(_) => Err(XfrError::Transport("zone transfer timed out".into())),
    }
}

/// Fetch the complete zone from `server` with AXFR (RFC 5936). Returns the
/// records and the EXPIRE option of the response EDNS, if any (RFC 7314).
pub async fn fetch_axfr(
    server: SocketAddr,
    zone: &Name,
    tsig_key: Option<&TsigKey>,
) -> Result<(Vec<Record>, Option<u32>), XfrError> {
    let mut query = Message::query();
    query.metadata.id = rand::random::<u16>();
    query.metadata.recursion_desired = false;
    query.add_query(Query::query(zone.clone(), RecordType::AXFR));
    query.set_edns(expire_request_edns());

    let (records, expire) = transfer_records(server, &query, tsig_key, |records| {
        let soa_count = records
            .iter()
            .filter(|record| record.record_type() == RecordType::SOA)
            .count();
        soa_count >= 2
            && records
                .last()
                .is_some_and(|record| record.record_type() == RecordType::SOA)
    })
    .await?;

    if records.is_empty() {
        return Err(XfrError::Malformed("empty AXFR response".into()));
    }
    if records[0].record_type() != RecordType::SOA {
        return Err(XfrError::Malformed(
            "AXFR response does not start with a SOA".into(),
        ));
    }
    if records.last().map(Record::record_type) != Some(RecordType::SOA) {
        return Err(XfrError::Malformed(
            "AXFR response does not end with a SOA".into(),
        ));
    }
    if records.first().and_then(soa_serial) != records.last().and_then(soa_serial) {
        return Err(XfrError::Malformed(
            "AXFR starts and ends with different SOA records".into(),
        ));
    }
    Ok((records, expire))
}

/// One IXFR difference step: `from` -> `to`.
#[derive(Debug, Clone)]
pub struct DeltaStep {
    pub from: u32,
    pub to: u32,
    pub deletes: Vec<Record>,
    pub adds: Vec<Record>,
    /// SOA of the `to` version (the record that opens the add section).
    pub new_soa: Record,
}

/// Result of an IXFR request.
#[derive(Debug, Clone)]
pub enum IxfrOutcome {
    /// The client serial is already current.
    UpToDate,
    /// Incremental differences, oldest step first.
    Delta(Vec<DeltaStep>),
    /// The server answered with a full zone instead of differences.
    Full(Vec<Record>),
}

/// Fetch differences from `server` with IXFR (RFC 1995). `client_soa` is the
/// apex SOA currently served locally. Returns the outcome and the EXPIRE
/// option of the response EDNS, if any (RFC 7314).
pub async fn fetch_ixfr(
    server: SocketAddr,
    zone: &Name,
    client_soa: Record,
    tsig_key: Option<&TsigKey>,
) -> Result<(IxfrOutcome, Option<u32>), XfrError> {
    let client_serial = soa_serial(&client_soa)
        .ok_or_else(|| XfrError::Malformed("client SOA is not a SOA record".into()))?;
    let mut query = Message::query();
    query.metadata.id = rand::random::<u16>();
    query.metadata.recursion_desired = false;
    query.add_query(Query::query(zone.clone(), RecordType::IXFR));
    query.add_authority(client_soa);
    query.set_edns(expire_request_edns());

    let (records, expire) = transfer_records(server, &query, tsig_key, |records| {
        if records.len() == 1 {
            return records[0].record_type() == RecordType::SOA;
        }
        let soa_count = records
            .iter()
            .filter(|record| record.record_type() == RecordType::SOA)
            .count();
        soa_count >= 2
            && records
                .last()
                .is_some_and(|record| record.record_type() == RecordType::SOA)
            && records.first().and_then(soa_serial) == records.last().and_then(soa_serial)
    })
    .await?;

    Ok((parse_ixfr(&records, client_serial)?, expire))
}

/// Parse an IXFR answer list.
///
/// Layout (RFC 1995 §4): `current SOA`, then per step
/// `old SOA, deletes..., new SOA, adds...`, then `current SOA` again.
/// A single SOA means "up to date". Anything ambiguous is reported as an
/// error so the caller can fall back to AXFR.
pub fn parse_ixfr(records: &[Record], client_serial: u32) -> Result<IxfrOutcome, XfrError> {
    if records.is_empty() {
        return Err(XfrError::Malformed("empty IXFR response".into()));
    }
    let first = &records[0];
    let Some(current_serial) = soa_serial(first) else {
        return Err(XfrError::Malformed("IXFR does not start with a SOA".into()));
    };
    if records.len() == 1 {
        return if current_serial == client_serial {
            Ok(IxfrOutcome::UpToDate)
        } else {
            // A single SOA with a newer serial is not a valid IXFR answer.
            Err(XfrError::Malformed(
                "single-SOA IXFR answer with a different serial".into(),
            ))
        };
    }
    if records[1].record_type() != RecordType::SOA {
        // The server copied a full zone into the IXFR answer.
        return Ok(IxfrOutcome::Full(records.to_vec()));
    }

    let mut index = 1usize;
    let mut cursor = client_serial;
    let mut steps = Vec::new();
    while index < records.len() {
        let old_soa = &records[index];
        let Some(from) = soa_serial(old_soa) else {
            return Err(XfrError::Malformed(
                "IXFR step does not start with a SOA".into(),
            ));
        };
        index += 1;
        let mut deletes = Vec::new();
        while index < records.len() && records[index].record_type() != RecordType::SOA {
            deletes.push(records[index].clone());
            index += 1;
        }
        let Some(new_soa) = records.get(index) else {
            return Err(XfrError::Malformed(
                "IXFR step has no terminating SOA".into(),
            ));
        };
        let Some(to) = soa_serial(new_soa) else {
            return Err(XfrError::Malformed("IXFR step SOA is malformed".into()));
        };
        index += 1;
        let mut adds = Vec::new();
        while index < records.len() && records[index].record_type() != RecordType::SOA {
            adds.push(records[index].clone());
            index += 1;
        }
        if from != cursor {
            return Err(XfrError::Malformed(format!(
                "IXFR step starts at {from}, expected {cursor}"
            )));
        }
        cursor = to;
        steps.push(DeltaStep {
            from,
            to,
            deletes,
            adds,
            new_soa: new_soa.clone(),
        });
        if cursor == current_serial {
            break;
        }
    }
    if cursor != current_serial {
        return Err(XfrError::Malformed(format!(
            "IXFR chain ends at {cursor}, server serial is {current_serial}"
        )));
    }
    // Only the closing SOA may remain.
    if records[index..]
        .iter()
        .any(|record| record.record_type() != RecordType::SOA)
    {
        return Err(XfrError::Malformed(
            "trailing records after the last IXFR step".into(),
        ));
    }
    if steps.is_empty() {
        return Ok(IxfrOutcome::UpToDate);
    }
    Ok(IxfrOutcome::Delta(steps))
}

/// Apply IXFR steps to a record list: remove deleted RRsets, add new ones and
/// install the newest SOA. Pure, so the refresher can validate before swapping.
pub fn apply_delta(records: Vec<Record>, steps: &[DeltaStep]) -> Result<Vec<Record>, XfrError> {
    type RecordMap = HashMap<Name, HashMap<RecordType, Vec<Record>>>;
    let mut map: RecordMap = HashMap::new();
    let mut insert = |record: &Record| {
        map.entry(record.name.canonical())
            .or_default()
            .entry(record.record_type())
            .or_default()
            .push(record.clone());
    };
    for record in &records {
        insert(record);
    }
    for step in steps {
        for delete in &step.deletes {
            let owner = delete.name.canonical();
            let mut owner_empty = false;
            if let Some(types) = map.get_mut(&owner)
                && let Some(set) = types.get_mut(&delete.record_type())
            {
                set.retain(|existing| existing.data != delete.data);
                if set.is_empty() {
                    types.remove(&delete.record_type());
                }
                owner_empty = types.is_empty();
            }
            if owner_empty {
                map.remove(&owner);
            }
        }
        for add in &step.adds {
            let owner = add.name.canonical();
            let set = map
                .entry(owner)
                .or_default()
                .entry(add.record_type())
                .or_default();
            if !set.iter().any(|existing| existing.data == add.data) {
                set.push(add.clone());
            }
        }
        // The step SOA supersedes the previous apex SOA.
        map.entry(step.new_soa.name.canonical())
            .or_default()
            .insert(RecordType::SOA, vec![step.new_soa.clone()]);
    }
    let mut flattened: Vec<Record> = map
        .into_values()
        .flat_map(|types| types.into_values())
        .flatten()
        .collect();
    if flattened.is_empty() {
        return Err(XfrError::Malformed("IXFR produced an empty zone".into()));
    }
    flattened.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| u16::from(a.record_type()).cmp(&u16::from(b.record_type())))
            .then_with(|| a.data.to_string().cmp(&b.data.to_string()))
    });
    Ok(flattened)
}

/// Send a NOTIFY (RFC 1996) for `zone` carrying `soa` to every target.
///
/// Failures are logged and never retried forever: at most 3 attempts per
/// target with a 2 second budget each. NOERROR and NOTIMP are treated as
/// success; any other answer stops the retries too.
pub async fn send_notify(zone: &Name, soa: Record, targets: &[SocketAddr]) {
    for target in targets {
        let mut message = Message::query();
        message.metadata.id = rand::random::<u16>();
        message.metadata.op_code = OpCode::Notify;
        message.metadata.authoritative = true;
        message.add_query(Query::query(zone.clone(), RecordType::SOA));
        message.add_answer(soa.clone());

        for attempt in 0..3 {
            match client::exchange_udp(&message, *target, Duration::from_secs(2)).await {
                Ok(response) => {
                    match response.metadata.response_code {
                        ResponseCode::NoError | ResponseCode::NotImp => {}
                        other => {
                            debug!(%target, %zone, ?other, "NOTIFY rejected");
                        }
                    }
                    break;
                }
                Err(error) => {
                    debug!(%target, %zone, attempt, %error, "NOTIFY attempt failed");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::rdata::SOA;

    use super::*;

    fn name(value: &str) -> Name {
        Name::from_ascii(value).unwrap()
    }

    fn soa(serial: u32) -> Record {
        Record::from_rdata(
            name("example.com."),
            300,
            RData::SOA(SOA::new(
                name("ns1.example.com."),
                name("hostmaster.example.com."),
                serial,
                3600,
                600,
                604_800,
                300,
            )),
        )
    }

    fn a(owner: &str, address: &str) -> Record {
        tdns_proto::record::a(name(owner), 60, address.parse().unwrap())
    }

    #[test]
    fn serial_comparison_wraps() {
        assert!(serial_is_newer(5, 4));
        assert!(!serial_is_newer(4, 5));
        assert!(!serial_is_newer(5, 5));
        // Wrap-around per RFC 1982.
        assert!(serial_is_newer(0, u32::MAX));
        assert!(!serial_is_newer(u32::MAX, 0));
    }

    #[test]
    fn apply_delta_removes_and_adds_rrsets() {
        let records = vec![
            soa(5),
            a("www.example.com.", "192.0.2.1"),
            a("old.example.com.", "192.0.2.9"),
        ];
        let steps = vec![DeltaStep {
            from: 5,
            to: 6,
            deletes: vec![a("old.example.com.", "192.0.2.9")],
            adds: vec![a("new.example.com.", "192.0.2.2")],
            new_soa: soa(6),
        }];
        let updated = apply_delta(records, &steps).unwrap();
        assert!(
            updated
                .iter()
                .any(|record| record.name == name("new.example.com."))
        );
        assert!(
            !updated
                .iter()
                .any(|record| record.name == name("old.example.com."))
        );
        assert!(
            updated
                .iter()
                .any(|record| record.name == name("www.example.com."))
        );
        let serial = updated
            .iter()
            .find(|record| record.record_type() == RecordType::SOA)
            .and_then(soa_serial);
        assert_eq!(serial, Some(6));
    }

    #[test]
    fn parses_ixfr_delta_and_rejects_ambiguity() {
        let records = vec![
            soa(7),
            soa(5),
            a("old.example.com.", "192.0.2.9"),
            soa(6),
            a("new.example.com.", "192.0.2.2"),
            soa(6),
            a("newer.example.com.", "192.0.2.3"),
            soa(7),
            a("newest.example.com.", "192.0.2.4"),
            soa(7),
        ];
        match parse_ixfr(&records, 5).unwrap() {
            IxfrOutcome::Delta(steps) => {
                assert_eq!(steps.len(), 2);
                assert_eq!((steps[0].from, steps[0].to), (5, 6));
                assert_eq!((steps[1].from, steps[1].to), (6, 7));
                assert_eq!(steps[1].adds.len(), 1);
            }
            other => panic!("expected delta, got {other:?}"),
        }

        // Single SOA with the client serial: up to date.
        assert!(matches!(
            parse_ixfr(&[soa(5)], 5).unwrap(),
            IxfrOutcome::UpToDate
        ));
        // Single SOA with another serial: ambiguous, caller falls back to AXFR.
        assert!(parse_ixfr(&[soa(9)], 5).is_err());
        // A chain that does not start at the client serial is rejected.
        assert!(parse_ixfr(&records, 4).is_err());
        // A full zone in the IXFR answer is detected heuristically.
        let full = vec![soa(7), a("www.example.com.", "192.0.2.1")];
        assert!(matches!(
            parse_ixfr(&full, 5).unwrap(),
            IxfrOutcome::Full(_)
        ));
    }

    #[test]
    fn soa_info_extracts_timers() {
        let info = soa_info(&soa(42)).unwrap();
        assert_eq!(info.serial, 42);
        assert_eq!(info.refresh, 3600);
        assert_eq!(info.retry, 600);
        assert_eq!(info.expire, 604_800);
        assert!(info.expire_option.is_none());
        assert!(soa_info(&a("example.com.", "192.0.2.1")).is_none());
    }
}

//! DHCPv4 server (RFC 2131/2132 subset).
//!
//! Scopes are configured in the `[dhcp]` section of the main configuration.
//! Every enabled scope is served on its own UDP socket; leases live in memory
//! and, when `leases_file` is set, are mirrored to a JSON file so they survive
//! restarts. Acknowledged leases optionally publish A/PTR records into the
//! authoritative [`ZoneStore`] (only for zones that are already loaded).

use std::{
    collections::{HashMap, HashSet},
    io::Write,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use hickory_proto::rr::Name;
use serde::{Deserialize, Serialize};
use tdns_proto::name::NameExt;
use tokio::{net::UdpSocket, task::JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::{
    config::{DhcpConfig, DhcpScopeConfig},
    control::ServerControl,
    error::{Error, Result},
    zone::{self, ZoneKind, ZoneStore},
};

/// BOOTP fixed header, without the magic cookie.
const HEADER_LEN: usize = 236;
/// RFC 1048 magic cookie: 99.130.83.99.
const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
/// BOOTP requires messages to be at least 300 bytes long.
const MIN_MESSAGE_LEN: usize = 300;
/// DHCP client port (RFC 2131).
const CLIENT_PORT: u16 = 68;
/// DHCP server/relay port (RFC 2131).
const SERVER_PORT: u16 = 67;
/// Largest DHCP packet we are willing to receive.
const MAX_PACKET_LEN: usize = 2048;
/// How long an OFFER reserves an address for the client that got it.
const OFFER_TTL_SECS: u64 = 60;
/// How long a DECLINEd address is kept out of the pool.
const DECLINE_TTL: Duration = Duration::from_secs(60);
/// How often the lease table is swept while no packets arrive.
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);
/// `flags` bit 15: the client cannot receive unicast replies (RFC 2131 §4.1).
const BROADCAST_FLAG: u16 = 0x8000;

const BOOTREQUEST: u8 = 1;
const BOOTREPLY: u8 = 2;

const DHCPDISCOVER: u8 = 1;
const DHCPOFFER: u8 = 2;
const DHCPREQUEST: u8 = 3;
const DHCPDECLINE: u8 = 4;
const DHCPACK: u8 = 5;
const DHCPNAK: u8 = 6;
const DHCPRELEASE: u8 = 7;
const DHCPINFORM: u8 = 8;

const OPT_PAD: u8 = 0;
const OPT_END: u8 = 255;
const OPT_SUBNET_MASK: u8 = 1;
const OPT_ROUTER: u8 = 3;
const OPT_DNS_SERVERS: u8 = 6;
const OPT_HOSTNAME: u8 = 12;
const OPT_DOMAIN_NAME: u8 = 15;
const OPT_REQUESTED_IP: u8 = 50;
const OPT_LEASE_TIME: u8 = 51;
const OPT_MESSAGE_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_PARAMETER_REQUEST_LIST: u8 = 55;
const OPT_MAX_MESSAGE_SIZE: u8 = 57;
const OPT_DOMAIN_SEARCH: u8 = 119;
/// RFC 3442 classless static routes (option 121).
const OPT_BROADCAST_ADDRESS: u8 = 28;
const OPT_NTP_SERVERS: u8 = 42;
const OPT_WINS_SERVERS: u8 = 44;
const OPT_NETBIOS_NODE_TYPE: u8 = 46;
const OPT_RENEWAL_TIME: u8 = 58;
const OPT_REBINDING_TIME: u8 = 59;
const OPT_BOOT_FILE: u8 = 67;
const OPT_CLASSLESS_STATIC_ROUTES: u8 = 121;

// ---------------------------------------------------------------------------
// Wire codec
// ---------------------------------------------------------------------------

/// Errors produced while decoding DHCP packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DhcpError {
    #[error("DHCP packet is truncated")]
    Truncated,
    #[error("DHCP packet has no magic cookie")]
    BadCookie,
}

/// A decoded BOOTP/DHCP message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpMessage {
    pub op: u8,
    pub htype: u8,
    pub hlen: u8,
    pub hops: u8,
    pub xid: u32,
    pub secs: u16,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub siaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub chaddr: [u8; 16],
    pub sname: [u8; 64],
    pub file: [u8; 128],
    /// Options as (code, value) pairs in wire order.
    pub options: Vec<(u8, Vec<u8>)>,
}

impl DhcpMessage {
    /// Decode a DHCP packet, validating the magic cookie.
    pub fn parse(data: &[u8]) -> std::result::Result<Self, DhcpError> {
        if data.len() < HEADER_LEN + MAGIC_COOKIE.len() {
            return Err(DhcpError::Truncated);
        }
        if data[HEADER_LEN..HEADER_LEN + 4] != MAGIC_COOKIE {
            return Err(DhcpError::BadCookie);
        }
        let mut chaddr = [0u8; 16];
        chaddr.copy_from_slice(&data[28..44]);
        let mut sname = [0u8; 64];
        sname.copy_from_slice(&data[44..108]);
        let mut file = [0u8; 128];
        file.copy_from_slice(&data[108..236]);
        Ok(Self {
            op: data[0],
            htype: data[1],
            hlen: data[2],
            hops: data[3],
            xid: be_u32(data, 4),
            secs: be_u16(data, 8),
            flags: be_u16(data, 10),
            ciaddr: ipv4_at(data, 12),
            yiaddr: ipv4_at(data, 16),
            siaddr: ipv4_at(data, 20),
            giaddr: ipv4_at(data, 24),
            chaddr,
            sname,
            file,
            options: parse_options(&data[HEADER_LEN + 4..])?,
        })
    }

    /// Serialize this message (header, cookie, options, padding).
    pub fn encode(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(MIN_MESSAGE_LEN.max(HEADER_LEN + 4 + self.options.len() * 6));
        out.push(self.op);
        out.push(self.htype);
        out.push(self.hlen);
        out.push(self.hops);
        out.extend_from_slice(&self.xid.to_be_bytes());
        out.extend_from_slice(&self.secs.to_be_bytes());
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&self.ciaddr.octets());
        out.extend_from_slice(&self.yiaddr.octets());
        out.extend_from_slice(&self.siaddr.octets());
        out.extend_from_slice(&self.giaddr.octets());
        out.extend_from_slice(&self.chaddr);
        out.extend_from_slice(&self.sname);
        out.extend_from_slice(&self.file);
        out.extend_from_slice(&MAGIC_COOKIE);
        for (code, value) in &self.options {
            if *code == OPT_PAD || *code == OPT_END {
                continue;
            }
            // RFC 3396: a value longer than 255 bytes is split into
            // consecutive options with the same code; the receiver
            // concatenates them in wire order.
            if value.is_empty() {
                out.push(*code);
                out.push(0);
                continue;
            }
            for chunk in value.chunks(255) {
                out.push(*code);
                out.push(chunk.len() as u8);
                out.extend_from_slice(chunk);
            }
        }
        out.push(OPT_END);
        while out.len() < MIN_MESSAGE_LEN {
            out.push(OPT_PAD);
        }
        out
    }

    /// First value for option `code`, if present.
    pub fn option(&self, code: u8) -> Option<&[u8]> {
        self.options
            .iter()
            .find(|(option, _)| *option == code)
            .map(|(_, value)| value.as_slice())
    }

    /// All values for `code` concatenated in wire order (RFC 3396), for
    /// options whose value was split across repeated option headers.
    pub fn option_concatenated(&self, code: u8) -> Option<Vec<u8>> {
        let mut value: Option<Vec<u8>> = None;
        for (option, chunk) in &self.options {
            if *option == code {
                value.get_or_insert_with(Vec::new).extend_from_slice(chunk);
            }
        }
        value
    }

    /// Option 53 message type.
    pub fn message_type(&self) -> Option<u8> {
        self.option(OPT_MESSAGE_TYPE)
            .and_then(|value| value.first().copied())
    }

    /// Option 61 client identifier, when the client sent one.
    pub fn client_id(&self) -> Option<&[u8]> {
        self.option(OPT_CLIENT_ID)
    }

    /// Option 12 host name, when it is valid UTF-8.
    pub fn hostname(&self) -> Option<&str> {
        self.option(OPT_HOSTNAME)
            .and_then(|value| std::str::from_utf8(value).ok())
    }

    /// Requested address: option 50 per RFC 2132, falling back to option 51
    /// for clients that (incorrectly) put the address there.
    pub fn requested_ip(&self) -> Option<Ipv4Addr> {
        self.ipv4_option(OPT_REQUESTED_IP)
            .or_else(|| self.ipv4_option(OPT_LEASE_TIME))
    }

    /// Option 54 server identifier.
    pub fn server_id(&self) -> Option<Ipv4Addr> {
        self.ipv4_option(OPT_SERVER_ID)
    }

    /// Option 55 parameter request list.
    pub fn parameter_request_list(&self) -> Option<&[u8]> {
        self.option(OPT_PARAMETER_REQUEST_LIST)
    }

    /// Option 57 maximum DHCP message size.
    pub fn max_message_size(&self) -> Option<u16> {
        let value = self.option(OPT_MAX_MESSAGE_SIZE)?;
        Some(u16::from_be_bytes([*value.first()?, *value.get(1)?]))
    }

    /// The address the client asks for in a REQUEST: option 50, then a
    /// non-zero `ciaddr`, then option 51.
    fn desired_ip(&self) -> Option<Ipv4Addr> {
        self.ipv4_option(OPT_REQUESTED_IP)
            .or_else(|| (!self.ciaddr.is_unspecified()).then_some(self.ciaddr))
            .or_else(|| self.ipv4_option(OPT_LEASE_TIME))
    }

    fn ipv4_option(&self, code: u8) -> Option<Ipv4Addr> {
        let value = self.option(code)?;
        let value = value.get(..4)?;
        Some(Ipv4Addr::new(value[0], value[1], value[2], value[3]))
    }

    /// Hardware address, truncated to the 6 bytes reservations use.
    pub fn mac(&self) -> [u8; 6] {
        let mut mac = [0u8; 6];
        let len = (self.hlen as usize).min(6);
        mac[..len].copy_from_slice(&self.chaddr[..len]);
        mac
    }

    /// Stable lease key: hex client-id when present, MAC address otherwise.
    pub fn client_key(&self) -> String {
        match self.client_id() {
            Some(client_id) if !client_id.is_empty() => hex::encode(client_id),
            _ => hex::encode(self.mac()),
        }
    }
}

// Option 61 shares the code with the client identifier accessor.
const OPT_CLIENT_ID: u8 = 61;

fn be_u16(data: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([data[offset], data[offset + 1]])
}

fn be_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

fn ipv4_at(data: &[u8], offset: usize) -> Ipv4Addr {
    Ipv4Addr::new(
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    )
}

fn parse_options(data: &[u8]) -> std::result::Result<Vec<(u8, Vec<u8>)>, DhcpError> {
    let mut options = Vec::new();
    let mut rest = data;
    while let Some((&code, tail)) = rest.split_first() {
        rest = tail;
        match code {
            OPT_PAD => continue,
            OPT_END => break,
            _ => {
                let Some((&len, tail)) = rest.split_first() else {
                    return Err(DhcpError::Truncated);
                };
                let len = len as usize;
                if tail.len() < len {
                    return Err(DhcpError::Truncated);
                }
                let (value, tail) = tail.split_at(len);
                options.push((code, value.to_vec()));
                rest = tail;
            }
        }
    }
    Ok(options)
}

/// Options eligible for parameter-request-list filtering (RFC 2132 §9.8).
/// Message type, server identifier and lease time are always included.
const FILTERABLE_OPTIONS: [u8; 14] = [
    OPT_SUBNET_MASK,
    OPT_ROUTER,
    OPT_DNS_SERVERS,
    OPT_DOMAIN_NAME,
    OPT_DOMAIN_SEARCH,
    OPT_CLASSLESS_STATIC_ROUTES,
    OPT_HOSTNAME,
    OPT_BROADCAST_ADDRESS,
    OPT_NTP_SERVERS,
    OPT_WINS_SERVERS,
    OPT_NETBIOS_NODE_TYPE,
    OPT_RENEWAL_TIME,
    OPT_REBINDING_TIME,
    OPT_BOOT_FILE,
];

/// Encode option 119 (RFC 3397 domain search list).
///
/// The configured list is assumed to be short: names are simply concatenated
/// and the value is not split across multiple options (RFC 3396).
fn encode_domain_search(domains: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    for domain in domains {
        let domain = domain.trim().trim_end_matches('.');
        for label in domain.split('.').filter(|label| !label.is_empty()) {
            let bytes = label.as_bytes();
            let len = bytes.len().min(63);
            out.push(len as u8);
            out.extend_from_slice(&bytes[..len]);
        }
        out.push(0);
    }
    out
}

/// Encode option 121 (RFC 3442 classless static routes): for each route a
/// prefix length, the destination's `ceil(prefix/8)` significant octets, and
/// the 4-byte router. Encoded as one value so RFC 3396 chunking in
/// [`DhcpMessage::encode`] can split long lists safely.
fn encode_classless_static_routes(routes: &[DhcpStaticRoute]) -> Vec<u8> {
    let mut out = Vec::with_capacity(routes.len() * 9);
    for route in routes {
        let prefix = route.prefix_length.min(32);
        out.push(prefix);
        let significant = usize::from(prefix).div_ceil(8);
        out.extend_from_slice(&route.destination.octets()[..significant]);
        out.extend_from_slice(&route.router.octets());
    }
    out
}

/// One classless static route in the form the reply builder needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DhcpStaticRoute {
    pub destination: Ipv4Addr,
    pub prefix_length: u8,
    pub router: Ipv4Addr,
}

/// Options the server may include in a reply.
#[derive(Debug, Clone)]
pub struct ReplyOptions {
    pub message_type: u8,
    pub server_id: Ipv4Addr,
    /// Option 51; omitted for NAK replies.
    pub lease_time: Option<u32>,
    pub subnet_mask: Option<Ipv4Addr>,
    pub router: Option<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub domain_name: Option<String>,
    pub domain_search: Vec<String>,
    /// Option 121 classless static routes.
    pub static_routes: Vec<DhcpStaticRoute>,
    /// Option 28 broadcast address.
    pub broadcast_address: Option<Ipv4Addr>,
    /// Option 42 NTP servers.
    pub ntp_servers: Vec<Ipv4Addr>,
    /// Option 44 NetBIOS name servers.
    pub wins_servers: Vec<Ipv4Addr>,
    /// Option 46 NetBIOS node type.
    pub netbios_node_type: Option<u8>,
    /// Option 58 renewal time (T1).
    pub renewal_time: Option<u32>,
    /// Option 59 rebinding time (T2).
    pub rebinding_time: Option<u32>,
    /// Option 67 boot file name.
    pub boot_file: Option<String>,
}

impl Default for ReplyOptions {
    fn default() -> Self {
        Self {
            message_type: 0,
            server_id: Ipv4Addr::UNSPECIFIED,
            lease_time: None,
            subnet_mask: None,
            router: None,
            dns_servers: Vec::new(),
            domain_name: None,
            domain_search: Vec::new(),
            static_routes: Vec::new(),
            broadcast_address: None,
            ntp_servers: Vec::new(),
            wins_servers: Vec::new(),
            netbios_node_type: None,
            renewal_time: None,
            rebinding_time: None,
            boot_file: None,
        }
    }
}

/// Build an OFFER/ACK/NAK reply for `request`.
pub fn build_reply(
    request: &DhcpMessage,
    yiaddr: Ipv4Addr,
    siaddr: Ipv4Addr,
    options: &ReplyOptions,
) -> Vec<u8> {
    let prl = request.parameter_request_list();
    let wanted = |code: u8| {
        !FILTERABLE_OPTIONS.contains(&code) || prl.is_none_or(|list| list.contains(&code))
    };

    let mut reply_options: Vec<(u8, Vec<u8>)> = Vec::new();
    reply_options.push((OPT_MESSAGE_TYPE, vec![options.message_type]));
    reply_options.push((OPT_SERVER_ID, options.server_id.octets().to_vec()));
    if let Some(lease_time) = options.lease_time {
        reply_options.push((OPT_LEASE_TIME, lease_time.to_be_bytes().to_vec()));
    }
    if wanted(OPT_SUBNET_MASK)
        && let Some(mask) = options.subnet_mask
    {
        reply_options.push((OPT_SUBNET_MASK, mask.octets().to_vec()));
    }
    if wanted(OPT_ROUTER)
        && let Some(router) = options.router
    {
        reply_options.push((OPT_ROUTER, router.octets().to_vec()));
    }
    if wanted(OPT_DNS_SERVERS) && !options.dns_servers.is_empty() {
        let servers: Vec<u8> = options
            .dns_servers
            .iter()
            .flat_map(|server| server.octets())
            .collect();
        reply_options.push((OPT_DNS_SERVERS, servers));
    }
    if wanted(OPT_DOMAIN_NAME)
        && let Some(domain) = &options.domain_name
    {
        reply_options.push((OPT_DOMAIN_NAME, domain.as_bytes().to_vec()));
    }
    if wanted(OPT_DOMAIN_SEARCH) && !options.domain_search.is_empty() {
        reply_options.push((
            OPT_DOMAIN_SEARCH,
            encode_domain_search(&options.domain_search),
        ));
    }
    if wanted(OPT_CLASSLESS_STATIC_ROUTES) && !options.static_routes.is_empty() {
        reply_options.push((
            OPT_CLASSLESS_STATIC_ROUTES,
            encode_classless_static_routes(&options.static_routes),
        ));
    }
    if wanted(OPT_BROADCAST_ADDRESS)
        && let Some(broadcast) = options.broadcast_address
    {
        reply_options.push((OPT_BROADCAST_ADDRESS, broadcast.octets().to_vec()));
    }
    if wanted(OPT_NTP_SERVERS) && !options.ntp_servers.is_empty() {
        reply_options.push((
            OPT_NTP_SERVERS,
            options
                .ntp_servers
                .iter()
                .flat_map(|server| server.octets())
                .collect(),
        ));
    }
    if wanted(OPT_WINS_SERVERS) && !options.wins_servers.is_empty() {
        reply_options.push((
            OPT_WINS_SERVERS,
            options
                .wins_servers
                .iter()
                .flat_map(|server| server.octets())
                .collect(),
        ));
    }
    if wanted(OPT_NETBIOS_NODE_TYPE)
        && let Some(node_type) = options.netbios_node_type
    {
        reply_options.push((OPT_NETBIOS_NODE_TYPE, vec![node_type]));
    }
    if wanted(OPT_RENEWAL_TIME)
        && let Some(renewal) = options.renewal_time
    {
        reply_options.push((OPT_RENEWAL_TIME, renewal.to_be_bytes().to_vec()));
    }
    if wanted(OPT_REBINDING_TIME)
        && let Some(rebinding) = options.rebinding_time
    {
        reply_options.push((OPT_REBINDING_TIME, rebinding.to_be_bytes().to_vec()));
    }
    if wanted(OPT_BOOT_FILE)
        && let Some(boot_file) = &options.boot_file
        && !boot_file.is_empty()
    {
        reply_options.push((OPT_BOOT_FILE, boot_file.as_bytes().to_vec()));
    }

    DhcpMessage {
        op: BOOTREPLY,
        htype: request.htype,
        hlen: request.hlen,
        hops: request.hops,
        xid: request.xid,
        secs: request.secs,
        flags: request.flags,
        ciaddr: Ipv4Addr::UNSPECIFIED,
        yiaddr,
        siaddr,
        giaddr: request.giaddr,
        chaddr: request.chaddr,
        sname: request.sname,
        file: request.file,
        options: reply_options,
    }
    .encode()
}

/// Parse a hardware address with `:`, `-` or no separators.
pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    if digits.len() != 12 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (index, pair) in digits.chunks(2).enumerate() {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        mac[index] = ((high << 4) | low) as u8;
    }
    Some(mac)
}

/// Reduce a client-supplied host name to a safe DNS label.
///
/// Only `a-z`, `0-9` and `-` survive, the result is lower-cased, truncated to
/// 63 characters and stripped of leading/trailing separators. An empty result
/// means the client sent nothing usable.
pub fn sanitize_hostname(hostname: Option<&str>) -> Option<String> {
    let hostname = hostname?;
    let cleaned: String = hostname
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '-')
        .take(63)
        .collect::<String>()
        .to_ascii_lowercase();
    let cleaned = cleaned.trim_matches('-').trim_matches('.').to_owned();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

// ---------------------------------------------------------------------------
// Leases
// ---------------------------------------------------------------------------

/// One address assignment (an OFFER in flight or an acknowledged lease).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    /// Client-id hex when option 61 was sent, MAC hex otherwise.
    pub client_key: String,
    #[serde(with = "mac_hex")]
    pub mac: [u8; 6],
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
    /// Absolute expiry, seconds since the Unix epoch.
    pub expires_unix: u64,
    /// True while this is a 60-second OFFER reservation.
    pub offered: bool,
}

impl Lease {
    fn expired(&self, now_unix: u64) -> bool {
        self.expires_unix <= now_unix
    }
}

mod mac_hex {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        mac: &[u8; 6],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(mac))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<[u8; 6], D::Error> {
        let text = String::deserialize(deserializer)?;
        super::parse_mac(&text).ok_or_else(|| serde::de::Error::custom("invalid MAC address"))
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

// ---------------------------------------------------------------------------
// Scope runtime
// ---------------------------------------------------------------------------

/// A configured scope plus pre-computed lookup structures.
#[derive(Debug)]
struct ScopeRuntime {
    config: DhcpScopeConfig,
    start: u32,
    end: u32,
    exclusions: HashSet<Ipv4Addr>,
    reservations: HashMap<[u8; 6], Ipv4Addr>,
}

impl ScopeRuntime {
    fn new(config: DhcpScopeConfig) -> Self {
        let exclusions = config.exclusions.iter().copied().collect();
        let reservations = config
            .reservations
            .iter()
            .filter_map(|(mac, address)| parse_mac(mac).map(|mac| (mac, *address)))
            .collect();
        Self {
            start: u32::from(config.starting_address),
            end: u32::from(config.ending_address),
            exclusions,
            reservations,
            config,
        }
    }

    fn contains(&self, address: Ipv4Addr) -> bool {
        let value = u32::from(address);
        value >= self.start && value <= self.end
    }

    fn is_excluded(&self, address: Ipv4Addr) -> bool {
        self.exclusions.contains(&address)
    }

    fn reserved_for(&self, mac: [u8; 6]) -> Option<Ipv4Addr> {
        self.reservations.get(&mac).copied()
    }

    fn reserved_for_other(&self, address: Ipv4Addr, mac: [u8; 6]) -> bool {
        self.reservations
            .iter()
            .any(|(other, reserved)| *reserved == address && *other != mac)
    }

    /// Server identifier (option 54 / `siaddr`).
    fn server_id(&self) -> Ipv4Addr {
        if let Some(address) = self.config.server_address {
            return address;
        }
        match self.config.bind.ip() {
            std::net::IpAddr::V4(address) => address,
            std::net::IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
        }
    }

    fn reply_options(&self, message_type: u8, server_id: Ipv4Addr) -> ReplyOptions {
        ReplyOptions {
            message_type,
            server_id,
            lease_time: Some(u32::try_from(self.config.lease_time_secs).unwrap_or(u32::MAX)),
            subnet_mask: Some(self.config.subnet_mask),
            router: self.config.router,
            dns_servers: self.config.dns_servers.clone(),
            domain_name: self.config.domain_name.clone(),
            domain_search: self.config.domain_search_list.clone(),
            static_routes: self
                .config
                .static_routes
                .iter()
                .filter_map(|route| {
                    Some(DhcpStaticRoute {
                        destination: route.destination,
                        prefix_length: crate::config::mask_prefix_length(route.subnet_mask)?,
                        router: route.router,
                    })
                })
                .collect(),
            broadcast_address: self.broadcast_address(),
            ntp_servers: self.config.ntp_servers.clone(),
            wins_servers: self.config.wins_servers.clone(),
            netbios_node_type: self.config.netbios_node_type,
            renewal_time: Some(self.renewal_time()),
            rebinding_time: Some(self.rebinding_time()),
            boot_file: self.config.boot_file.clone(),
        }
    }

    /// Broadcast address of the scope: configured value, else the pool's
    /// network with the host bits set for the configured mask.
    fn broadcast_address(&self) -> Option<Ipv4Addr> {
        if let Some(configured) = self.config.broadcast_address {
            return Some(configured);
        }
        let mask = u32::from(self.config.subnet_mask);
        let network = u32::from(self.config.starting_address) & mask;
        Some(Ipv4Addr::from(network | !mask))
    }

    /// Renewal time (T1): configured value, else half the lease time.
    fn renewal_time(&self) -> u32 {
        seconds_u32(
            self.config
                .renewal_time_secs
                .unwrap_or(self.config.lease_time_secs / 2),
        )
    }

    /// Rebinding time (T2): configured value, else 87.5 % of the lease time.
    fn rebinding_time(&self) -> u32 {
        seconds_u32(
            self.config
                .rebinding_time_secs
                .unwrap_or(self.config.lease_time_secs * 7 / 8),
        )
    }
}

/// Clamp a configured duration into the 32-bit field DHCP uses.
fn seconds_u32(seconds: u64) -> u32 {
    u32::try_from(seconds).unwrap_or(u32::MAX)
}

// ---------------------------------------------------------------------------
// Allocation
// ---------------------------------------------------------------------------

/// Everything address selection needs, snapshotted under the lease locks.
struct OfferContext<'a> {
    scope: &'a ScopeRuntime,
    mac: [u8; 6],
    client_key: &'a str,
    requested: Option<Ipv4Addr>,
    leases: &'a HashMap<String, Lease>,
    declined: &'a HashMap<Ipv4Addr, Instant>,
    last_offered: &'a HashMap<String, Ipv4Addr>,
    now: Instant,
    now_unix: u64,
}

fn is_declined(declined: &HashMap<Ipv4Addr, Instant>, address: Ipv4Addr, now: Instant) -> bool {
    declined.get(&address).is_some_and(|until| *until > now)
}

fn leased_to_other(
    leases: &HashMap<String, Lease>,
    address: Ipv4Addr,
    client_key: &str,
    now_unix: u64,
) -> bool {
    leases.iter().any(|(key, lease)| {
        lease.ip == address && lease.expires_unix > now_unix && key != client_key
    })
}

/// Pick an address for a DISCOVER, honouring reservations, the client's
/// request and a round-robin cursor.
fn select_offer(context: &OfferContext<'_>) -> Option<Ipv4Addr> {
    let scope = context.scope;
    let reserved = scope.reserved_for(context.mac);
    if scope.config.allow_only_reserved_leases && reserved.is_none() {
        return None;
    }

    let usable = |address: Ipv4Addr| {
        scope.contains(address)
            && !scope.is_excluded(address)
            && !scope.reserved_for_other(address, context.mac)
            && !is_declined(context.declined, address, context.now)
            && !leased_to_other(
                context.leases,
                address,
                context.client_key,
                context.now_unix,
            )
    };

    if let Some(address) = reserved.filter(|address| usable(*address)) {
        return Some(address);
    }
    if scope.config.allow_only_reserved_leases {
        return None;
    }
    if let Some(address) = context.requested.filter(|address| usable(*address)) {
        return Some(address);
    }

    // Round robin from the address after the last one offered on this scope.
    let span = u64::from(scope.end) - u64::from(scope.start) + 1;
    let begin = match context.last_offered.get(&scope.config.name) {
        Some(last) => (u64::from(u32::from(*last).wrapping_sub(scope.start)) + 1) % span,
        None => 0,
    };
    for offset in 0..span {
        let address = Ipv4Addr::from(scope.start + ((begin + offset) % span) as u32);
        if usable(address) {
            return Some(address);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

/// A DHCPv4 server serving every enabled configured scope.
#[derive(Debug)]
pub struct DhcpServer {
    scopes: Vec<ScopeRuntime>,
    leases: Mutex<HashMap<String, Lease>>,
    declined: Mutex<HashMap<Ipv4Addr, Instant>>,
    last_offered: Mutex<HashMap<String, Ipv4Addr>>,
    /// Provides the [`ZoneStore`] used for dynamic DNS updates. The parent
    /// server owns the store, so the DHCP task keeps the whole control handle.
    control: Option<Arc<ServerControl>>,
    leases_file: Option<PathBuf>,
}

/// One UDP socket serving one scope.
pub struct BoundScope {
    index: usize,
    socket: UdpSocket,
}

impl BoundScope {
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

#[derive(Debug)]
struct Reply {
    bytes: Vec<u8>,
    destination: SocketAddr,
}

impl DhcpServer {
    /// Create the server and load persisted leases.
    pub fn new(config: DhcpConfig, control: Option<Arc<ServerControl>>) -> Result<Arc<Self>> {
        let scopes = config
            .scopes
            .iter()
            .filter(|scope| scope.enabled)
            .map(|scope| ScopeRuntime::new(scope.clone()))
            .collect();
        let server = Arc::new(Self {
            scopes,
            leases: Mutex::new(HashMap::new()),
            declined: Mutex::new(HashMap::new()),
            last_offered: Mutex::new(HashMap::new()),
            control,
            leases_file: config.leases_file.clone(),
        });
        server.load_leases()?;
        Ok(server)
    }

    /// Snapshot of the current lease table (offers included).
    pub fn leases(&self) -> Vec<Lease> {
        self.leases
            .lock()
            .map(|leases| leases.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Release the lease held by `client_key` on behalf of the API.
    ///
    /// Removes the lease and the DNS records published for it, exactly like a
    /// DHCP RELEASE or an expired lease. Returns whether a lease existed.
    pub async fn release_by_client_key(&self, key: &str) -> bool {
        let removed = match self.leases.lock() {
            Ok(mut leases) => leases.remove(key),
            Err(_) => None,
        };
        let Some(lease) = removed else {
            return false;
        };
        if let Some(scope) = self.scope_for_ip(lease.ip) {
            self.remove_dns(scope, &lease);
        }
        self.persist();
        true
    }

    /// Bind one UDP socket per enabled scope.
    pub async fn bind(&self) -> Result<Vec<BoundScope>> {
        let mut sockets = Vec::with_capacity(self.scopes.len());
        for (index, scope) in self.scopes.iter().enumerate() {
            let address = scope.config.bind;
            let socket = UdpSocket::bind(address)
                .await
                .map_err(|source| Error::Bind { address, source })?;
            if let Err(error) = socket.set_broadcast(true) {
                warn!(%error, scope = %scope.config.name, "cannot enable DHCP broadcast sends");
            }
            let local = socket.local_addr()?;
            info!(address = %local, scope = %scope.config.name, "DHCP scope listening");
            if local.ip().is_unspecified() && scope.config.server_address.is_none() {
                warn!(
                    scope = %scope.config.name,
                    "DHCP scope binds an unspecified address without server_address; replies advertise 0.0.0.0"
                );
            }
            sockets.push(BoundScope { index, socket });
        }
        Ok(sockets)
    }

    /// Serve already-bound sockets until `shutdown` is cancelled.
    pub async fn serve(
        self: Arc<Self>,
        sockets: Vec<BoundScope>,
        shutdown: CancellationToken,
    ) -> Result<()> {
        let mut tasks: JoinSet<Result<()>> = JoinSet::new();
        for bound in sockets {
            let server = Arc::clone(&self);
            tasks.spawn(async move { server.scope_loop(bound).await });
        }
        let result = tokio::select! {
            _ = shutdown.cancelled() => Ok(()),
            joined = tasks.join_next() => match joined {
                Some(Ok(Ok(()))) | None => Ok(()),
                Some(Ok(Err(error))) => Err(error),
                Some(Err(error)) => Err(Error::internal(format!("DHCP task failed: {error}"))),
            },
        };
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        result
    }

    /// Bind every scope and serve until `shutdown` is cancelled.
    pub async fn run(self: Arc<Self>, shutdown: CancellationToken) -> Result<()> {
        if self.scopes.is_empty() {
            // Nothing to serve: stay alive so the parent does not treat this
            // task ending as a request to stop the whole server.
            shutdown.cancelled().await;
            return Ok(());
        }
        let sockets = self.bind().await?;
        self.serve(sockets, shutdown).await
    }

    async fn scope_loop(self: Arc<Self>, bound: BoundScope) -> Result<()> {
        let BoundScope { index, socket } = bound;
        let mut buffer = [0u8; MAX_PACKET_LEN];
        loop {
            match tokio::time::timeout(SWEEP_INTERVAL, socket.recv_from(&mut buffer)).await {
                Ok(Ok((len, sender))) => {
                    self.sweep();
                    if let Some(reply) = self.process_index(index, &buffer[..len], sender)
                        && let Err(error) = socket.send_to(&reply.bytes, reply.destination).await
                    {
                        warn!(%error, destination = %reply.destination, "cannot send DHCP reply");
                    }
                }
                Ok(Err(error)) => return Err(error.into()),
                Err(_elapsed) => self.sweep(),
            }
        }
    }

    fn process_index(&self, index: usize, data: &[u8], sender: SocketAddr) -> Option<Reply> {
        let scope = self.scopes.get(index)?;
        let request = match DhcpMessage::parse(data) {
            Ok(request) => request,
            Err(error) => {
                debug!(%error, %sender, "ignoring malformed DHCP packet");
                return None;
            }
        };
        self.process(scope, &request, sender)
    }

    fn process(
        &self,
        scope: &ScopeRuntime,
        request: &DhcpMessage,
        sender: SocketAddr,
    ) -> Option<Reply> {
        if request.op != BOOTREQUEST {
            return None;
        }
        let message_type = request.message_type()?;
        let mac = request.mac();
        let client_key = request.client_key();
        let server_id = scope.server_id();

        match message_type {
            DHCPDISCOVER => {
                let address = self.record_offer(scope, mac, &client_key, request.requested_ip())?;
                debug!(%address, mac = %hex::encode(mac), "DHCP OFFER");
                let options = scope.reply_options(DHCPOFFER, server_id);
                Some(Reply {
                    bytes: build_reply(request, address, server_id, &options),
                    destination: reply_destination(request, sender, address, false),
                })
            }
            DHCPREQUEST => {
                // The client is answering another server's OFFER.
                if let Some(chosen) = request.server_id()
                    && chosen != server_id
                {
                    return None;
                }
                let desired = request.desired_ip().unwrap_or(Ipv4Addr::UNSPECIFIED);
                if !self.request_valid(scope, desired, &client_key, mac) {
                    debug!(%desired, mac = %hex::encode(mac), "DHCP NAK");
                    let options = ReplyOptions {
                        message_type: DHCPNAK,
                        server_id,
                        ..ReplyOptions::default()
                    };
                    return Some(Reply {
                        bytes: build_reply(
                            request,
                            Ipv4Addr::UNSPECIFIED,
                            Ipv4Addr::UNSPECIFIED,
                            &options,
                        ),
                        destination: reply_destination(
                            request,
                            sender,
                            Ipv4Addr::UNSPECIFIED,
                            true,
                        ),
                    });
                }
                let lease = self.record_ack(scope, request, mac, &client_key, desired);
                self.publish_dns(scope, &lease);
                debug!(address = %desired, mac = %hex::encode(mac), "DHCP ACK");
                let options = scope.reply_options(DHCPACK, server_id);
                Some(Reply {
                    bytes: build_reply(request, desired, server_id, &options),
                    destination: reply_destination(request, sender, desired, false),
                })
            }
            DHCPDECLINE => {
                self.decline(request);
                None
            }
            DHCPRELEASE => {
                self.release(request);
                None
            }
            DHCPINFORM => {
                // RFC 2131 §4.3.5: the client already has an address (in
                // `ciaddr`) and only asks for configuration parameters. The
                // reply is an ACK carrying the scope options, without an
                // address assignment or a lease time.
                let mut options = scope.reply_options(DHCPACK, server_id);
                options.lease_time = None;
                options.subnet_mask = None;
                debug!(
                    ciaddr = %request.ciaddr,
                    mac = %hex::encode(mac),
                    "DHCP INFORM"
                );
                Some(Reply {
                    bytes: build_reply(request, Ipv4Addr::UNSPECIFIED, server_id, &options),
                    destination: reply_destination(request, sender, request.ciaddr, false),
                })
            }
            _ => None,
        }
    }

    /// Reserve an address for 60 seconds and remember the round-robin cursor.
    fn record_offer(
        &self,
        scope: &ScopeRuntime,
        mac: [u8; 6],
        client_key: &str,
        requested: Option<Ipv4Addr>,
    ) -> Option<Ipv4Addr> {
        let now_unix = unix_now();
        let now = Instant::now();
        let address = {
            let mut leases = self.leases.lock().ok()?;
            let declined = self.declined.lock().ok()?;
            let mut last_offered = self.last_offered.lock().ok()?;
            let address = select_offer(&OfferContext {
                scope,
                mac,
                client_key,
                requested,
                leases: &leases,
                declined: &declined,
                last_offered: &last_offered,
                now,
                now_unix,
            })?;
            last_offered.insert(scope.config.name.clone(), address);
            leases.insert(
                client_key.to_owned(),
                Lease {
                    client_key: client_key.to_owned(),
                    mac,
                    ip: address,
                    hostname: None,
                    expires_unix: now_unix + OFFER_TTL_SECS,
                    offered: true,
                },
            );
            address
        };
        self.persist();
        Some(address)
    }

    /// Whether a REQUEST for `address` may be acknowledged.
    fn request_valid(
        &self,
        scope: &ScopeRuntime,
        address: Ipv4Addr,
        client_key: &str,
        mac: [u8; 6],
    ) -> bool {
        let Ok(leases) = self.leases.lock() else {
            return false;
        };
        scope.contains(address)
            && !scope.is_excluded(address)
            && !scope.reserved_for_other(address, mac)
            && !leased_to_other(&leases, address, client_key, unix_now())
            && !(scope.config.allow_only_reserved_leases && scope.reserved_for(mac).is_none())
    }

    /// Commit an ACK lease and drop conflicting entries for the same client.
    fn record_ack(
        &self,
        scope: &ScopeRuntime,
        request: &DhcpMessage,
        mac: [u8; 6],
        client_key: &str,
        address: Ipv4Addr,
    ) -> Lease {
        let lease = Lease {
            client_key: client_key.to_owned(),
            mac,
            ip: address,
            hostname: sanitize_hostname(request.hostname()),
            expires_unix: unix_now() + scope.config.lease_time_secs,
            offered: false,
        };
        let replaced: Vec<Lease> = match self.leases.lock() {
            Ok(mut leases) => {
                let mut replaced = Vec::new();
                leases.retain(|key, existing| {
                    let keep = key == client_key || (existing.ip != address && existing.mac != mac);
                    if !keep {
                        replaced.push(existing.clone());
                    }
                    keep
                });
                leases.insert(client_key.to_owned(), lease.clone());
                replaced
            }
            Err(_) => Vec::new(),
        };
        for old in replaced.into_iter().filter(|old| !old.offered) {
            if let Some(old_scope) = self.scope_for_ip(old.ip) {
                self.remove_dns(old_scope, &old);
            }
        }
        self.persist();
        lease
    }

    fn release(&self, request: &DhcpMessage) {
        let client_key = request.client_key();
        let mac = request.mac();
        let removed = {
            let Ok(mut leases) = self.leases.lock() else {
                return;
            };
            let key = leases
                .iter()
                .find(|(key, lease)| {
                    key.as_str() == client_key
                        || (lease.mac == mac
                            && lease.ip == request.ciaddr
                            && !request.ciaddr.is_unspecified())
                })
                .map(|(key, _)| key.clone());
            key.and_then(|key| leases.remove(&key))
        };
        if let Some(lease) = removed {
            if let Some(scope) = self.scope_for_ip(lease.ip) {
                self.remove_dns(scope, &lease);
            }
            self.persist();
        }
    }

    fn decline(&self, request: &DhcpMessage) {
        let client_key = request.client_key();
        let mac = request.mac();
        let address = request.requested_ip();
        let removed = {
            let Ok(mut leases) = self.leases.lock() else {
                return;
            };
            let key = leases
                .iter()
                .find(|(key, lease)| {
                    key.as_str() == client_key || (lease.mac == mac && Some(lease.ip) == address)
                })
                .map(|(key, _)| key.clone());
            key.and_then(|key| leases.remove(&key))
        };
        if let Some(address) = address
            && let Ok(mut declined) = self.declined.lock()
        {
            declined.insert(address, Instant::now() + DECLINE_TTL);
        }
        if let Some(lease) = removed {
            if let Some(scope) = self.scope_for_ip(lease.ip) {
                self.remove_dns(scope, &lease);
            }
            self.persist();
        }
    }

    fn scope_for_ip(&self, address: Ipv4Addr) -> Option<&ScopeRuntime> {
        self.scopes.iter().find(|scope| scope.contains(address))
    }

    /// Drop expired offers/leases and quarantine entries.
    fn sweep(&self) {
        let now_unix = unix_now();
        let mut expired = Vec::new();
        let mut changed = false;
        if let Ok(mut leases) = self.leases.lock() {
            leases.retain(|_, lease| {
                let live = !lease.expired(now_unix);
                if !live {
                    changed = true;
                    if !lease.offered {
                        expired.push(lease.clone());
                    }
                }
                live
            });
        }
        for lease in expired {
            if let Some(scope) = self.scope_for_ip(lease.ip) {
                self.remove_dns(scope, &lease);
            }
        }
        if let Ok(mut declined) = self.declined.lock() {
            let now = Instant::now();
            let before = declined.len();
            declined.retain(|_, until| *until > now);
            changed |= declined.len() != before;
        }
        if changed {
            self.persist();
        }
    }

    // -- persistence --------------------------------------------------------

    fn load_leases(&self) -> Result<()> {
        let Some(path) = &self.leases_file else {
            return Ok(());
        };
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(Error::config(format!(
                    "cannot read DHCP leases {}: {error}",
                    path.display()
                )));
            }
        };
        let leases: Vec<Lease> = serde_json::from_str(&text).map_err(|error| {
            Error::config(format!(
                "invalid DHCP leases file {}: {error}",
                path.display()
            ))
        })?;
        let now = unix_now();
        let mut table = self
            .leases
            .lock()
            .map_err(|_| Error::internal("DHCP lease lock poisoned"))?;
        for lease in leases.into_iter().filter(|lease| !lease.expired(now)) {
            table.insert(lease.client_key.clone(), lease);
        }
        Ok(())
    }

    fn persist(&self) {
        let Some(path) = &self.leases_file else {
            return;
        };
        let mut leases = self.leases();
        leases.sort_by(|a, b| a.client_key.cmp(&b.client_key));
        if let Err(error) = write_leases(path, &leases) {
            warn!(%error, path = %path.display(), "cannot save DHCP leases");
        }
    }
}

fn write_leases(path: &Path, leases: &[Lease]) -> Result<()> {
    let json = serde_json::to_vec_pretty(leases)
        .map_err(|error| Error::internal(format!("cannot serialize DHCP leases: {error}")))?;
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)?;
    }
    let temp = path.with_extension(format!("tmp-{}", std::process::id()));
    {
        let mut handle = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temp)?;
        handle.write_all(&json)?;
        handle.sync_all()?;
    }
    std::fs::rename(&temp, path).map_err(|error| {
        let _ = std::fs::remove_file(&temp);
        Error::internal(format!(
            "cannot write DHCP leases {}: {error}",
            path.display()
        ))
    })
}

// ---------------------------------------------------------------------------
// Reply routing
// ---------------------------------------------------------------------------

/// Where a reply for `request` (received from `sender`) is sent.
///
/// Relayed requests go back to the relay on port 67. Clients that cannot
/// handle unicast before configuring their address get a broadcast to port 68.
/// Loopback senders (tests, local tooling) always receive a direct unicast:
/// broadcasts are not delivered reliably on Windows loopback and the assigned
/// address is not routable there.
fn reply_destination(
    request: &DhcpMessage,
    sender: SocketAddr,
    assigned: Ipv4Addr,
    force_broadcast: bool,
) -> SocketAddr {
    if !request.giaddr.is_unspecified() {
        return SocketAddr::from((request.giaddr, SERVER_PORT));
    }
    if sender.ip().is_loopback() {
        return sender;
    }
    if force_broadcast || (request.flags & BROADCAST_FLAG) != 0 || assigned.is_unspecified() {
        // Sent from the bound server socket; the destination is the client
        // port, matching the upstream server.
        return SocketAddr::from((Ipv4Addr::BROADCAST, CLIENT_PORT));
    }
    SocketAddr::from((assigned, CLIENT_PORT))
}

// ---------------------------------------------------------------------------
// DNS updates
// ---------------------------------------------------------------------------

/// Forward zone and fully-qualified owner name for a lease host name.
fn forward_target(scope: &ScopeRuntime, hostname: &str) -> Option<(Name, String)> {
    let zone = scope
        .config
        .dns_zone
        .as_deref()
        .or(scope.config.domain_name.as_deref())?;
    let absolute = if zone.trim().ends_with('.') {
        zone.trim().to_owned()
    } else {
        format!("{}.", zone.trim())
    };
    let zone_name = match Name::from_ascii(&absolute) {
        Ok(name) => name,
        Err(error) => {
            warn!(zone, %error, "invalid DHCP DNS zone name");
            return None;
        }
    };
    let owner = format!("{hostname}.{}.", zone_name.to_ascii().trim_end_matches('.'));
    Some((zone_name, owner))
}

fn zone_is_primary(zones: &ZoneStore, name: &Name) -> bool {
    zones
        .find_zone(name)
        .is_some_and(|zone| zone.info().kind == ZoneKind::Primary)
}

fn longest_primary_zone(zones: &ZoneStore, name: &Name) -> Option<Name> {
    zones
        .list()
        .into_iter()
        .filter(|info| info.kind == ZoneKind::Primary && name.is_subdomain_of(&info.name))
        .max_by_key(|info| info.name.num_labels())
        .map(|info| info.name)
}

fn ptr_record(
    zones: &ZoneStore,
    address: Ipv4Addr,
    target: &str,
    ttl: u32,
) -> Option<(Name, String)> {
    let [a, b, c, d] = address.octets();
    let reverse = format!("{d}.{c}.{b}.{a}.in-addr.arpa.");
    let reverse_name = Name::from_ascii(&reverse).ok()?;
    let zone_name = longest_primary_zone(zones, &reverse_name)?;
    Some((zone_name, format!("{reverse} {ttl} IN PTR {target}")))
}

fn add_line(zones: &ZoneStore, zone_name: &Name, line: &str) {
    let records = match zone::parse_records(zone_name, line) {
        Ok(records) => records,
        Err(error) => {
            warn!(%error, line, "cannot parse DHCP DNS record");
            return;
        }
    };
    match zones.add_records(zone_name, &records) {
        Ok(added) => debug!(zone = %zone_name, added, line, "DHCP DNS record added"),
        Err(error) => warn!(%error, zone = %zone_name, line, "cannot add DHCP DNS record"),
    }
}

fn remove_line(zones: &ZoneStore, zone_name: &Name, line: &str) {
    if zones.find_zone(zone_name).is_none() {
        return;
    }
    let records = match zone::parse_records(zone_name, line) {
        Ok(records) => records,
        Err(error) => {
            warn!(%error, line, "cannot parse DHCP DNS record");
            return;
        }
    };
    match zones.remove_records(zone_name, &records) {
        Ok(removed) => debug!(zone = %zone_name, removed, line, "DHCP DNS record removed"),
        Err(error) => warn!(%error, zone = %zone_name, line, "cannot remove DHCP DNS record"),
    }
}

/// Publish A and PTR records for an acknowledged lease (best effort).
fn publish_records(zones: &ZoneStore, scope: &ScopeRuntime, lease: &Lease) {
    let Some(hostname) = lease.hostname.as_deref() else {
        return;
    };
    let Some((zone_name, owner)) = forward_target(scope, hostname) else {
        return;
    };
    if zone_is_primary(zones, &zone_name) {
        add_line(
            zones,
            &zone_name,
            &format!("{owner} {} IN A {}", scope.config.dns_ttl, lease.ip),
        );
    }
    if let Some((reverse_zone, line)) = ptr_record(zones, lease.ip, &owner, scope.config.dns_ttl) {
        add_line(zones, &reverse_zone, &line);
    }
}

/// Remove the records [`publish_records`] would have added.
fn remove_records_for(zones: &ZoneStore, scope: &ScopeRuntime, lease: &Lease) {
    let Some(hostname) = lease.hostname.as_deref() else {
        return;
    };
    let Some((zone_name, owner)) = forward_target(scope, hostname) else {
        return;
    };
    remove_line(
        zones,
        &zone_name,
        &format!("{owner} {} IN A {}", scope.config.dns_ttl, lease.ip),
    );
    if let Some((reverse_zone, line)) = ptr_record(zones, lease.ip, &owner, scope.config.dns_ttl) {
        remove_line(zones, &reverse_zone, &line);
    }
}

impl DhcpServer {
    fn publish_dns(&self, scope: &ScopeRuntime, lease: &Lease) {
        let Some(control) = &self.control else {
            return;
        };
        if !scope.config.dns_updates {
            return;
        }
        publish_records(control.zones(), scope, lease);
    }

    fn remove_dns(&self, scope: &ScopeRuntime, lease: &Lease) {
        let Some(control) = &self.control else {
            return;
        };
        if !scope.config.dns_updates {
            return;
        }
        remove_records_for(control.zones(), scope, lease);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::RecordType;
    use tokio::time::timeout;

    const MAC_A: [u8; 6] = [0x02, 0, 0, 0, 0, 1];
    const MAC_B: [u8; 6] = [0x02, 0, 0, 0, 0, 2];

    fn test_scope() -> DhcpScopeConfig {
        DhcpScopeConfig {
            name: "test".into(),
            bind: "127.0.0.1:0".parse().unwrap(),
            starting_address: "192.168.1.100".parse().unwrap(),
            ending_address: "192.168.1.102".parse().unwrap(),
            subnet_mask: "255.255.255.0".parse().unwrap(),
            ..DhcpScopeConfig::default()
        }
    }

    fn test_server(scope: DhcpScopeConfig) -> Arc<DhcpServer> {
        DhcpServer::new(
            DhcpConfig {
                enabled: true,
                scopes: vec![scope],
                leases_file: None,
            },
            None,
        )
        .unwrap()
    }

    fn request(message_type: u8, xid: u32, mac: [u8; 6], extra: &[(u8, Vec<u8>)]) -> DhcpMessage {
        let mut chaddr = [0u8; 16];
        chaddr[..6].copy_from_slice(&mac);
        let mut options = vec![(OPT_MESSAGE_TYPE, vec![message_type])];
        options.extend_from_slice(extra);
        DhcpMessage {
            op: BOOTREQUEST,
            htype: 1,
            hlen: 6,
            hops: 0,
            xid,
            secs: 0,
            flags: BROADCAST_FLAG,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            siaddr: Ipv4Addr::UNSPECIFIED,
            giaddr: Ipv4Addr::UNSPECIFIED,
            chaddr,
            sname: [0; 64],
            file: [0; 128],
            options,
        }
    }

    fn ip(text: &str) -> Ipv4Addr {
        text.parse().unwrap()
    }

    // -- codec ---------------------------------------------------------------

    #[test]
    fn reply_roundtrip_and_prl_filter() {
        let mac = MAC_A;
        let prl_request = request(
            DHCPDISCOVER,
            7,
            mac,
            &[(OPT_PARAMETER_REQUEST_LIST, vec![OPT_SUBNET_MASK])],
        );
        let options = ReplyOptions {
            message_type: DHCPOFFER,
            server_id: ip("127.0.0.1"),
            lease_time: Some(3600),
            subnet_mask: Some(ip("255.255.255.0")),
            router: Some(ip("192.168.1.1")),
            dns_servers: vec![ip("192.168.1.1")],
            domain_name: Some("example.test".into()),
            domain_search: vec!["example.test".into()],
            static_routes: Vec::new(),
            ..ReplyOptions::default()
        };
        let bytes = build_reply(&prl_request, ip("192.168.1.100"), ip("127.0.0.1"), &options);
        let reply = DhcpMessage::parse(&bytes).unwrap();
        assert_eq!(reply.op, BOOTREPLY);
        assert_eq!(reply.xid, 7);
        assert_eq!(reply.chaddr, prl_request.chaddr);
        assert_eq!(reply.message_type(), Some(DHCPOFFER));
        assert_eq!(reply.yiaddr, ip("192.168.1.100"));
        assert_eq!(reply.siaddr, ip("127.0.0.1"));
        // Always present.
        assert!(reply.option(OPT_SERVER_ID).is_some());
        assert!(reply.option(OPT_LEASE_TIME).is_some());
        // Only option 1 was requested.
        assert!(reply.option(OPT_SUBNET_MASK).is_some());
        assert!(reply.option(OPT_ROUTER).is_none());
        assert!(reply.option(OPT_DNS_SERVERS).is_none());
        assert!(reply.option(OPT_DOMAIN_NAME).is_none());
        assert!(reply.option(OPT_DOMAIN_SEARCH).is_none());

        // Without a PRL everything configured is included.
        let plain_request = request(DHCPDISCOVER, 8, mac, &[]);
        let bytes = build_reply(
            &plain_request,
            ip("192.168.1.100"),
            ip("127.0.0.1"),
            &options,
        );
        let reply = DhcpMessage::parse(&bytes).unwrap();
        assert!(reply.option(OPT_ROUTER).is_some());
        assert!(reply.option(OPT_DNS_SERVERS).is_some());
        assert_eq!(
            reply.option(OPT_DOMAIN_NAME),
            Some(b"example.test".as_slice())
        );
        // example.test = 7 "example" 4 "test" 0
        assert_eq!(
            reply.option(OPT_DOMAIN_SEARCH),
            Some(
                [
                    7u8, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 4, b't', b'e', b's', b't', 0
                ]
                .as_slice()
            )
        );
    }

    /// Option 121 bytes for /24, /0 and /32 routes, PRL gating included.
    #[test]
    fn classless_static_routes_encode_and_respect_prl() {
        let routes = vec![
            DhcpStaticRoute {
                destination: ip("10.20.0.0"),
                prefix_length: 24,
                router: ip("192.168.1.1"),
            },
            DhcpStaticRoute {
                destination: ip("0.0.0.0"),
                prefix_length: 0,
                router: ip("192.168.1.254"),
            },
            DhcpStaticRoute {
                destination: ip("203.0.113.7"),
                prefix_length: 32,
                router: ip("192.168.1.1"),
            },
        ];
        let options = ReplyOptions {
            message_type: DHCPOFFER,
            server_id: ip("127.0.0.1"),
            lease_time: Some(3600),
            static_routes: routes,
            ..ReplyOptions::default()
        };

        // No PRL: the option is included, one route triple per entry.
        let plain = request(DHCPDISCOVER, 9, MAC_A, &[]);
        let bytes = build_reply(&plain, ip("192.168.1.100"), ip("127.0.0.1"), &options);
        let reply = DhcpMessage::parse(&bytes).unwrap();
        let value = reply
            .option(OPT_CLASSLESS_STATIC_ROUTES)
            .expect("option 121");
        assert_eq!(
            value,
            [
                24u8, 10, 20, 0, 192, 168, 1, 1, // /24 keeps three octets
                0, 192, 168, 1, 254, // /0 keeps none
                32, 203, 0, 113, 7, 192, 168, 1, 1, // /32 keeps all four
            ]
            .as_slice()
        );

        // A PRL without 121 suppresses it; one that lists 121 keeps it.
        let without = request(
            DHCPDISCOVER,
            10,
            MAC_A,
            &[(OPT_PARAMETER_REQUEST_LIST, vec![OPT_ROUTER])],
        );
        let bytes = build_reply(&without, ip("192.168.1.100"), ip("127.0.0.1"), &options);
        assert!(
            DhcpMessage::parse(&bytes)
                .unwrap()
                .option(OPT_CLASSLESS_STATIC_ROUTES)
                .is_none()
        );
        let with = request(
            DHCPDISCOVER,
            11,
            MAC_A,
            &[(
                OPT_PARAMETER_REQUEST_LIST,
                vec![OPT_CLASSLESS_STATIC_ROUTES],
            )],
        );
        let bytes = build_reply(&with, ip("192.168.1.100"), ip("127.0.0.1"), &options);
        assert!(
            DhcpMessage::parse(&bytes)
                .unwrap()
                .option(OPT_CLASSLESS_STATIC_ROUTES)
                .is_some()
        );
    }

    /// A long route list is split into 255-byte option chunks (RFC 3396) and
    /// reassembles to the same bytes.
    #[test]
    fn long_option_values_are_chunked_per_rfc3396() {
        // 60 /24 routes = 60 * 8 = 480 bytes of option 121 payload.
        let routes: Vec<DhcpStaticRoute> = (0..60)
            .map(|index| DhcpStaticRoute {
                destination: Ipv4Addr::new(10, index as u8, 0, 0),
                prefix_length: 24,
                router: ip("192.168.1.1"),
            })
            .collect();
        let mut value = Vec::new();
        for route in &routes {
            value.push(route.prefix_length);
            value.extend_from_slice(&route.destination.octets()[..3]);
            value.extend_from_slice(&route.router.octets());
        }
        let message = request(
            DHCPDISCOVER,
            12,
            MAC_A,
            &[(OPT_CLASSLESS_STATIC_ROUTES, value.clone())],
        );
        let encoded = message.encode();
        let parsed = DhcpMessage::parse(&encoded).unwrap();
        // Split across three options of at most 255 bytes...
        let chunks: Vec<usize> = parsed
            .options
            .iter()
            .filter(|(code, _)| *code == OPT_CLASSLESS_STATIC_ROUTES)
            .map(|(_, chunk)| chunk.len())
            .collect();
        assert_eq!(chunks, vec![255, 225]);
        assert!(
            chunks.iter().all(|length| *length <= 255),
            "no chunk may exceed 255 bytes"
        );
        // ...and reassembling yields the original value byte for byte.
        assert_eq!(
            parsed.option_concatenated(OPT_CLASSLESS_STATIC_ROUTES),
            Some(value)
        );
    }

    #[test]
    fn bad_cookie_is_rejected() {
        let bytes = request(DHCPDISCOVER, 1, MAC_A, &[]).encode();
        assert!(DhcpMessage::parse(&bytes).is_ok());
        let mut bad = bytes;
        bad[HEADER_LEN] ^= 0xff;
        assert_eq!(DhcpMessage::parse(&bad), Err(DhcpError::BadCookie));
        assert_eq!(DhcpMessage::parse(&[]), Err(DhcpError::Truncated));
    }

    #[test]
    fn options_tolerate_padding_and_end() {
        let mut bytes = request(DHCPDISCOVER, 1, MAC_A, &[]).encode();
        // Replace the trailing padding/end with pad + a real option + end.
        bytes.truncate(HEADER_LEN + 4);
        bytes.extend_from_slice(&[OPT_PAD, OPT_MESSAGE_TYPE, 1, DHCPDISCOVER, OPT_END]);
        let parsed = DhcpMessage::parse(&bytes).unwrap();
        assert_eq!(parsed.message_type(), Some(DHCPDISCOVER));
    }

    // -- helpers -------------------------------------------------------------

    #[test]
    fn mac_addresses_parse() {
        assert_eq!(
            parse_mac("aa:bb:cc:dd:ee:ff"),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
        );
        assert_eq!(
            parse_mac("AABBCCDDEEFF"),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
        );
        assert_eq!(
            parse_mac("aa-bb-cc-dd-ee-ff"),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
        );
        assert_eq!(parse_mac("aa:bb"), None);
        assert_eq!(parse_mac("zz:bb:cc:dd:ee:ff"), None);
    }

    #[test]
    fn hostnames_are_sanitized() {
        assert_eq!(sanitize_hostname(Some("My-PC")), Some("my-pc".into()));
        assert_eq!(
            sanitize_hostname(Some("bad_name.example.")),
            Some("badnameexample".into())
        );
        assert_eq!(sanitize_hostname(Some("---")), None);
        assert_eq!(sanitize_hostname(Some("")), None);
        assert_eq!(sanitize_hostname(None), None);
        let long = "a".repeat(100);
        assert_eq!(sanitize_hostname(Some(&long)).unwrap().len(), 63);
    }

    // -- configuration -------------------------------------------------------

    #[test]
    fn dhcp_config_parses_and_validates() {
        let text = r#"
[dhcp]
enabled = true
leases_file = "data/leases.json"

[[dhcp.scopes]]
name = "lan"
bind = "127.0.0.1:6767"
starting_address = "192.168.1.100"
ending_address = "192.168.1.200"
subnet_mask = "255.255.255.0"
dns_servers = ["192.168.1.1"]
router = "192.168.1.1"
domain_name = "lan.test"

[dhcp.scopes.reservations]
"aa:bb:cc:dd:ee:ff" = "192.168.1.150"
"#;
        let config: crate::config::Config = toml::from_str(text).unwrap();
        config.validate().unwrap();
        let scope = &config.dhcp.scopes[0];
        assert_eq!(scope.lease_time_secs, 86_400);
        assert_eq!(scope.dns_ttl, 900);
        assert!(scope.dns_updates);
        assert!(scope.enabled);
        assert_eq!(scope.reservations.len(), 1);

        // Defaults keep DHCP off with no scopes.
        let defaults = DhcpConfig::default();
        assert!(!defaults.enabled);
        assert!(defaults.scopes.is_empty());
        assert_eq!(defaults.leases_file, None);

        let mut bad = config.clone();
        bad.dhcp.scopes[0].starting_address = ip("192.168.1.201");
        assert!(bad.validate().is_err());

        let mut bad = config.clone();
        bad.dhcp.scopes[0].subnet_mask = Ipv4Addr::UNSPECIFIED;
        assert!(bad.validate().is_err());

        let mut bad = config.clone();
        bad.dhcp.scopes[0]
            .reservations
            .insert("not-a-mac".into(), ip("192.168.1.150"));
        assert!(bad.validate().is_err());

        let mut bad = config.clone();
        bad.dhcp.scopes[0]
            .reservations
            .insert("aa:bb:cc:dd:ee:01".into(), ip("10.0.0.1"));
        assert!(bad.validate().is_err());

        let mut bad = config;
        bad.dhcp.scopes[0].bind = "127.0.0.1:0".parse().unwrap();
        assert!(bad.validate().is_err());
    }

    // -- allocation ----------------------------------------------------------

    #[test]
    fn allocator_skips_excluded_and_reserved() {
        let mut scope = test_scope();
        scope.exclusions = vec![ip("192.168.1.100")];
        scope
            .reservations
            .insert("02:00:00:00:00:99".into(), ip("192.168.1.101"));
        let server = test_server(scope);
        let scope = &server.scopes[0];
        assert_eq!(
            server.record_offer(scope, MAC_A, "a", None),
            Some(ip("192.168.1.102"))
        );
    }

    #[test]
    fn allocator_round_robins() {
        let server = test_server(test_scope());
        let scope = &server.scopes[0];
        assert_eq!(
            server.record_offer(scope, MAC_A, "a", None),
            Some(ip("192.168.1.100"))
        );
        assert_eq!(
            server.record_offer(scope, MAC_B, "b", None),
            Some(ip("192.168.1.101"))
        );
    }

    #[test]
    fn offer_blocks_other_clients() {
        let server = test_server(test_scope());
        let scope = &server.scopes[0];
        let offered = server.record_offer(scope, MAC_A, "a", None).unwrap();
        // B explicitly asks for A's offered address and must not get it.
        let other = server.record_offer(scope, MAC_B, "b", Some(offered));
        assert_ne!(other, Some(offered));
        assert!(other.is_some());
        // A may ask for its own offered address again.
        assert_eq!(
            server.record_offer(scope, MAC_A, "a", Some(offered)),
            Some(offered)
        );
    }

    #[test]
    fn allow_only_reserved_leases() {
        let mut scope_config = test_scope();
        scope_config.allow_only_reserved_leases = true;
        let server = test_server(scope_config);
        let scope = &server.scopes[0];
        assert_eq!(server.record_offer(scope, MAC_A, "a", None), None);

        let reserved = ip("192.168.1.101");
        let mut scope_config = test_scope();
        scope_config.allow_only_reserved_leases = true;
        scope_config
            .reservations
            .insert("02:00:00:00:00:01".into(), reserved);
        let server = test_server(scope_config);
        let scope = &server.scopes[0];
        assert_eq!(server.record_offer(scope, MAC_A, "a", None), Some(reserved));
    }

    #[test]
    fn declined_addresses_are_skipped() {
        let server = test_server(test_scope());
        let scope = &server.scopes[0];
        server
            .declined
            .lock()
            .unwrap()
            .insert(ip("192.168.1.100"), Instant::now() + DECLINE_TTL);
        assert_eq!(
            server.record_offer(scope, MAC_A, "a", None),
            Some(ip("192.168.1.101"))
        );
    }

    #[test]
    fn request_acks_and_records_lease() {
        let server = test_server(test_scope());
        let scope = &server.scopes[0];
        let sender: SocketAddr = "127.0.0.1:4000".parse().unwrap();
        let discover = request(DHCPDISCOVER, 0x42, MAC_A, &[]);
        let reply = server.process(scope, &discover, sender).unwrap();
        let offer = DhcpMessage::parse(&reply.bytes).unwrap();
        assert_eq!(offer.message_type(), Some(DHCPOFFER));
        assert_eq!(reply.destination, sender);

        let request_msg = request(
            DHCPREQUEST,
            0x42,
            MAC_A,
            &[(OPT_REQUESTED_IP, offer.yiaddr.octets().to_vec())],
        );
        let reply = server.process(scope, &request_msg, sender).unwrap();
        let ack = DhcpMessage::parse(&reply.bytes).unwrap();
        assert_eq!(ack.message_type(), Some(DHCPACK));
        assert_eq!(ack.yiaddr, offer.yiaddr);
        let leases = server.leases();
        assert!(
            leases
                .iter()
                .any(|lease| lease.ip == offer.yiaddr && !lease.offered)
        );
    }

    #[test]
    fn request_outside_range_is_naked() {
        let server = test_server(test_scope());
        let scope = &server.scopes[0];
        let sender: SocketAddr = "127.0.0.1:4000".parse().unwrap();
        let request_msg = request(
            DHCPREQUEST,
            0x43,
            MAC_A,
            &[(OPT_REQUESTED_IP, ip("10.9.9.9").octets().to_vec())],
        );
        let reply = server.process(scope, &request_msg, sender).unwrap();
        let nak = DhcpMessage::parse(&reply.bytes).unwrap();
        assert_eq!(nak.message_type(), Some(DHCPNAK));
    }

    #[test]
    fn inform_acks_with_options_and_no_lease() {
        let mut config = test_scope();
        config.router = Some(ip("192.168.1.1"));
        config.dns_servers = vec![ip("192.168.1.53")];
        let server = test_server(config);
        let scope = &server.scopes[0];
        let sender: SocketAddr = "192.168.1.2:68".parse().unwrap();

        // The client already owns an address and just wants parameters.
        let mut inform = request(DHCPINFORM, 0x55, MAC_A, &[]);
        inform.ciaddr = ip("192.168.1.50");
        inform.flags = 0;
        let reply = server.process(scope, &inform, sender).unwrap();
        assert_eq!(
            reply.destination,
            SocketAddr::from((ip("192.168.1.50"), 68))
        );

        let ack = DhcpMessage::parse(&reply.bytes).unwrap();
        assert_eq!(ack.message_type(), Some(DHCPACK));
        // RFC 2131 §4.3.5: no address assignment and no lease timing.
        assert_eq!(ack.yiaddr, Ipv4Addr::UNSPECIFIED);
        assert!(ack.option(OPT_LEASE_TIME).is_none());
        assert!(ack.option(OPT_SUBNET_MASK).is_none());
        // The configuration parameters are still there.
        assert!(ack.option(OPT_SERVER_ID).is_some());
        assert!(ack.option(OPT_ROUTER).is_some());
        assert!(ack.option(OPT_DNS_SERVERS).is_some());
        // An INFORM never allocates a lease.
        assert!(server.leases().is_empty());
    }

    #[test]
    fn extended_options_encode_and_respect_the_prl() {
        let mut config = test_scope();
        config.broadcast_address = Some(ip("192.168.1.255"));
        config.ntp_servers = vec![ip("192.168.1.10"), ip("192.168.1.11")];
        config.wins_servers = vec![ip("192.168.1.20")];
        config.netbios_node_type = Some(8);
        config.renewal_time_secs = Some(1800);
        config.rebinding_time_secs = Some(3150);
        config.boot_file = Some("pxelinux.0".into());
        let server = test_server(config);
        let scope = &server.scopes[0];
        let sender: SocketAddr = "127.0.0.1:4000".parse().unwrap();

        // Without a PRL every configured option is sent.
        let discover = request(DHCPDISCOVER, 0x60, MAC_A, &[]);
        let reply = server.process(scope, &discover, sender).unwrap();
        let offer = DhcpMessage::parse(&reply.bytes).unwrap();
        assert_eq!(
            offer.option(OPT_BROADCAST_ADDRESS),
            Some(ip("192.168.1.255").octets().as_slice())
        );
        assert_eq!(
            offer.option(OPT_NTP_SERVERS),
            Some([192u8, 168, 1, 10, 192, 168, 1, 11].as_slice())
        );
        assert_eq!(
            offer.option(OPT_WINS_SERVERS),
            Some([192u8, 168, 1, 20].as_slice())
        );
        assert_eq!(offer.option(OPT_NETBIOS_NODE_TYPE), Some([8u8].as_slice()));
        assert_eq!(
            offer.option(OPT_RENEWAL_TIME),
            Some(1800u32.to_be_bytes().as_slice())
        );
        assert_eq!(
            offer.option(OPT_REBINDING_TIME),
            Some(3150u32.to_be_bytes().as_slice())
        );
        assert_eq!(offer.option(OPT_BOOT_FILE), Some(b"pxelinux.0".as_slice()));

        // A PRL naming one option suppresses the others.
        let discover = request(
            DHCPDISCOVER,
            0x61,
            MAC_A,
            &[(OPT_PARAMETER_REQUEST_LIST, vec![OPT_NTP_SERVERS])],
        );
        let reply = server.process(scope, &discover, sender).unwrap();
        let offer = DhcpMessage::parse(&reply.bytes).unwrap();
        assert!(offer.option(OPT_NTP_SERVERS).is_some());
        for code in [
            OPT_BROADCAST_ADDRESS,
            OPT_WINS_SERVERS,
            OPT_NETBIOS_NODE_TYPE,
            OPT_RENEWAL_TIME,
            OPT_REBINDING_TIME,
            OPT_BOOT_FILE,
        ] {
            assert!(
                offer.option(code).is_none(),
                "option {code} was sent without being requested"
            );
        }
    }

    #[test]
    fn broadcast_and_timers_are_derived_when_unset() {
        // test_scope(): 192.168.1.100/24 with the default 86400 s lease.
        let server = test_server(test_scope());
        let scope = &server.scopes[0];
        let sender: SocketAddr = "127.0.0.1:4000".parse().unwrap();
        let discover = request(DHCPDISCOVER, 0x62, MAC_A, &[]);
        let reply = server.process(scope, &discover, sender).unwrap();
        let offer = DhcpMessage::parse(&reply.bytes).unwrap();
        assert_eq!(
            offer.option(OPT_BROADCAST_ADDRESS),
            Some(ip("192.168.1.255").octets().as_slice())
        );
        assert_eq!(
            offer.option(OPT_RENEWAL_TIME),
            Some(43_200u32.to_be_bytes().as_slice())
        );
        // 86400 * 7 / 8 = 75600.
        assert_eq!(
            offer.option(OPT_REBINDING_TIME),
            Some(75_600u32.to_be_bytes().as_slice())
        );
    }

    #[test]
    fn reply_routing() {
        let mut message = request(DHCPDISCOVER, 1, MAC_A, &[]);
        let loopback: SocketAddr = "127.0.0.1:4000".parse().unwrap();
        assert_eq!(
            reply_destination(&message, loopback, ip("192.168.1.5"), false),
            loopback
        );

        message.giaddr = ip("10.0.0.1");
        assert_eq!(
            reply_destination(&message, loopback, ip("192.168.1.5"), false),
            "10.0.0.1:67".parse().unwrap()
        );

        message.giaddr = Ipv4Addr::UNSPECIFIED;
        let client: SocketAddr = "192.168.1.20:68".parse().unwrap();
        assert_eq!(
            reply_destination(&message, client, Ipv4Addr::UNSPECIFIED, false),
            "255.255.255.255:68".parse().unwrap()
        );

        message.flags = 0;
        assert_eq!(
            reply_destination(&message, client, ip("192.168.1.100"), false),
            "192.168.1.100:68".parse().unwrap()
        );
    }

    // -- persistence ---------------------------------------------------------

    #[test]
    fn leases_survive_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("leases.json");
        let config = DhcpConfig {
            enabled: true,
            scopes: vec![test_scope()],
            leases_file: Some(path.clone()),
        };
        let mac = [2, 0, 0, 0, 0, 9];
        let key = hex::encode(mac);
        {
            let server = DhcpServer::new(config.clone(), None).unwrap();
            let scope = &server.scopes[0];
            server.record_ack(
                scope,
                &request(DHCPREQUEST, 1, mac, &[(OPT_HOSTNAME, b"Host-1".to_vec())]),
                mac,
                &key,
                ip("192.168.1.100"),
            );
        }
        assert!(path.exists());

        let server = DhcpServer::new(config, None).unwrap();
        let leases = server.leases();
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].ip, ip("192.168.1.100"));
        assert_eq!(leases[0].hostname.as_deref(), Some("host-1"));
        assert!(!leases[0].offered);
    }

    // -- DNS integration -----------------------------------------------------

    #[test]
    fn dns_records_are_published_and_removed() {
        let dir = tempfile::tempdir().unwrap();
        let zones = ZoneStore::new(
            dir.path().to_path_buf(),
            300,
            Name::from_ascii("dns-server.").unwrap(),
        );
        let forward = Name::from_ascii("example.test.").unwrap();
        let reverse = Name::from_ascii("0.0.10.in-addr.arpa.").unwrap();
        zones.create(&forward).unwrap();
        zones.create(&reverse).unwrap();

        let mut scope_config = test_scope();
        scope_config.domain_name = Some("example.test".into());
        scope_config.dns_ttl = 120;
        let scope = ScopeRuntime::new(scope_config);
        let lease = Lease {
            client_key: hex::encode(MAC_A),
            mac: MAC_A,
            ip: ip("10.0.0.10"),
            hostname: Some("host1".into()),
            expires_unix: unix_now() + 600,
            offered: false,
        };

        publish_records(&zones, &scope, &lease);
        assert!(
            zones
                .records(&forward)
                .unwrap()
                .iter()
                .any(|record| record.record_type() == RecordType::A)
        );
        assert!(
            zones
                .records(&reverse)
                .unwrap()
                .iter()
                .any(|record| record.record_type() == RecordType::PTR)
        );

        remove_records_for(&zones, &scope, &lease);
        assert!(
            !zones
                .records(&forward)
                .unwrap()
                .iter()
                .any(|record| record.record_type() == RecordType::A)
        );
        assert!(
            !zones
                .records(&reverse)
                .unwrap()
                .iter()
                .any(|record| record.record_type() == RecordType::PTR)
        );
    }

    // -- UDP integration -----------------------------------------------------

    #[tokio::test]
    async fn udp_discover_and_request() {
        let server = test_server(test_scope());
        let sockets = server.bind().await.unwrap();
        let address = sockets[0].local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(Arc::clone(&server).serve(sockets, shutdown.clone()));

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buffer = [0u8; MAX_PACKET_LEN];

        client
            .send_to(&request(DHCPDISCOVER, 0x1234, MAC_A, &[]).encode(), address)
            .await
            .unwrap();
        let (len, _) = timeout(Duration::from_secs(5), client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        let offer = DhcpMessage::parse(&buffer[..len]).unwrap();
        assert_eq!(offer.message_type(), Some(DHCPOFFER));
        assert!(server.scopes[0].contains(offer.yiaddr));

        client
            .send_to(
                &request(
                    DHCPREQUEST,
                    0x1234,
                    MAC_A,
                    &[(OPT_REQUESTED_IP, offer.yiaddr.octets().to_vec())],
                )
                .encode(),
                address,
            )
            .await
            .unwrap();
        let (len, _) = timeout(Duration::from_secs(5), client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        let ack = DhcpMessage::parse(&buffer[..len]).unwrap();
        assert_eq!(ack.message_type(), Some(DHCPACK));
        assert_eq!(ack.yiaddr, offer.yiaddr);
        assert!(
            server
                .leases()
                .iter()
                .any(|lease| lease.ip == offer.yiaddr && !lease.offered)
        );

        shutdown.cancel();
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

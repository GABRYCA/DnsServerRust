//! Iterative recursive resolver.
//!
//! Starts at the root hints, follows referrals downward and returns the final
//! authoritative response. DNSSEC validation is not implemented yet: the DO
//! bit is passed through so validating clients can check the data themselves.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    path::Path,
    time::Duration,
};

use hickory_proto::{
    op::{Query, ResponseCode},
    rr::{Name, RData, Record, RecordType},
    serialize::txt::Parser,
};
use tdns_proto::{
    dns::{Edns, Message},
    name::NameExt,
};
use tracing::{debug, trace};

use crate::{
    client,
    config::RecursionConfig,
    error::{Error, Result},
};

const MAX_DEPTH: usize = 32;
const MAX_CNAME_HOPS: usize = 8;
const MAX_NS_RESOLUTION_DEPTH: u8 = 4;
const ROOT_HINTS: &str = include_str!("../assets/root.hints");

/// Iterative resolver using the root hints (or a configured hints file).
#[derive(Debug, Clone)]
pub struct Recursor {
    root_servers: Vec<SocketAddr>,
    timeout: Duration,
    retries: u8,
    prefer_ipv6: bool,
    default_port: u16,
}

impl Recursor {
    pub fn new(config: &RecursionConfig) -> Result<Self> {
        let hints = match &config.root_hints {
            Some(path) => std::fs::read_to_string(path).map_err(|error| {
                Error::Config(format!(
                    "cannot read root hints {}: {error}",
                    path.display()
                ))
            })?,
            None => ROOT_HINTS.to_owned(),
        };
        let root_servers = parse_root_hints(&hints)?;
        Self::from_servers(
            root_servers,
            Duration::from_millis(config.timeout_ms.max(1)),
            config.retries,
            config.prefer_ipv6,
        )
    }

    /// Build a resolver from explicit root server addresses. The port of the
    /// first server is used as the default port for delegated nameservers.
    pub fn from_servers(
        mut root_servers: Vec<SocketAddr>,
        timeout: Duration,
        retries: u8,
        prefer_ipv6: bool,
    ) -> Result<Self> {
        root_servers.retain(|address| address.port() != 0);
        root_servers.sort_unstable();
        root_servers.dedup();
        if root_servers.is_empty() {
            return Err(Error::Config("no root server addresses available".into()));
        }
        if prefer_ipv6 {
            root_servers.sort_by_key(|address| !address.is_ipv6());
        }
        let default_port = root_servers[0].port();
        Ok(Self {
            root_servers,
            timeout,
            retries,
            prefer_ipv6,
            default_port,
        })
    }

    pub fn root_servers(&self) -> &[SocketAddr] {
        &self.root_servers
    }

    /// Resolve a client request iteratively, starting at the root hints.
    pub async fn resolve(&self, request: &Message) -> Result<Message> {
        let servers = self.root_servers.clone();
        self.resolve_from(request, &servers, &Name::root()).await
    }

    /// Resolve a client request iteratively, starting at `servers` as the
    /// nameservers of `zone` (used by stub zones).
    pub async fn resolve_from(
        &self,
        request: &Message,
        servers: &[SocketAddr],
        zone: &Name,
    ) -> Result<Message> {
        if request.queries.len() != 1 {
            return Err(Error::Upstream(
                "recursive resolution requires exactly one question".into(),
            ));
        }
        let initial_servers = servers.to_vec();
        let initial_zone = zone.canonical();
        let question = &request.queries[0];
        let qtype = question.query_type();
        let mut current = question.name().canonical();
        let mut visited = HashSet::new();
        let mut answers = Vec::new();
        let mut authorities = Vec::new();
        let mut additionals = Vec::new();
        let mut rcode = ResponseCode::ServFail;

        for _ in 0..MAX_CNAME_HOPS {
            if !visited.insert(current.clone()) {
                break;
            }
            let response = self
                .resolve_name(&current, qtype, request, 0, &initial_servers, &initial_zone)
                .await?;
            rcode = response.metadata.response_code;
            for record in &response.answers {
                if !answers.contains(record) {
                    answers.push(record.clone());
                }
            }
            authorities = response.authorities.clone();
            additionals = response.additionals.clone();

            if qtype == RecordType::ANY
                || response
                    .answers
                    .iter()
                    .any(|record| record.record_type() == qtype)
            {
                break;
            }
            match response
                .answers
                .iter()
                .find(|record| record.name.canonical() == current)
                .and_then(crate::util::cname_target)
            {
                Some(target) => current = target.canonical(),
                None => break,
            }
        }

        Ok(final_message(
            request,
            rcode,
            answers,
            authorities,
            additionals,
        ))
    }

    async fn resolve_name(
        &self,
        qname: &Name,
        qtype: RecordType,
        request: &Message,
        depth: u8,
        initial_servers: &[SocketAddr],
        initial_zone: &Name,
    ) -> Result<Message> {
        let mut servers = initial_servers.to_vec();
        let mut zone = initial_zone.clone();
        let mut visited_zones = HashSet::new();

        for _ in 0..MAX_DEPTH {
            if servers.is_empty() {
                return Err(Error::Upstream("no nameservers left to query".into()));
            }
            let query = build_query(request, qname, qtype);
            let response = self.query_servers(&servers, &query).await?;
            trace!(
                qname = %qname,
                qtype = ?qtype,
                zone = %zone,
                rcode = ?response.metadata.response_code,
                answers = response.answers.len(),
                "recursion step"
            );

            match response.metadata.response_code {
                ResponseCode::NXDomain => return Ok(self.sanitize(response, &zone, qname)),
                ResponseCode::ServFail | ResponseCode::Refused | ResponseCode::NotImp => {
                    return Err(Error::Upstream(format!(
                        "authoritative server returned {:?}",
                        response.metadata.response_code
                    )));
                }
                _ => {}
            }

            if qtype == RecordType::ANY
                || response.answers.iter().any(|record| {
                    record.record_type() == qtype || record.record_type() == RecordType::CNAME
                })
            {
                return Ok(self.sanitize(response, &zone, qname));
            }

            let Some((child, ns_records)) = find_delegation(&response, &zone, qname) else {
                // NODATA or a lame response: return it sanitized.
                return Ok(self.sanitize(response, &zone, qname));
            };

            if qtype == RecordType::DS && child == *qname {
                let mut response = self.sanitize(response, &zone, qname);
                let ds: Vec<Record> = response
                    .authorities
                    .iter()
                    .filter(|record| {
                        record.record_type() == RecordType::DS && record.name.canonical() == *qname
                    })
                    .cloned()
                    .collect();
                if !ds.is_empty() {
                    response.authorities.retain(|record| {
                        !(record.record_type() == RecordType::DS
                            && record.name.canonical() == *qname)
                    });
                    response.answers.extend(ds);
                }
                return Ok(response);
            }

            if !visited_zones.insert(child.clone()) {
                return Err(Error::Upstream(format!("delegation loop at {child}")));
            }

            let mut addresses = glue_addresses(&response, &ns_records, self.default_port, &child);
            if addresses.is_empty() && depth < MAX_NS_RESOLUTION_DEPTH {
                for target in ns_records.iter().filter_map(ns_target).take(2) {
                    debug!(%target, "resolving nameserver address");
                    // Nameserver addresses are resolved from the root hints,
                    // even when the caller started at a stub zone.
                    if let Ok(ns_response) = Box::pin(self.resolve_name(
                        &target,
                        RecordType::A,
                        request,
                        depth + 1,
                        &self.root_servers,
                        &Name::root(),
                    ))
                    .await
                    {
                        addresses.extend(addresses_for_name(
                            &target,
                            &ns_response.answers,
                            self.default_port,
                        ));
                    }
                }
            }
            addresses.sort_unstable();
            addresses.dedup();
            if addresses.is_empty() {
                return Err(Error::Upstream(format!(
                    "delegation for {child} has no usable nameserver addresses"
                )));
            }
            if self.prefer_ipv6 {
                addresses.sort_by_key(|address| !address.is_ipv6());
            }
            servers = addresses;
            zone = child;
        }

        Err(Error::Upstream("maximum recursion depth reached".into()))
    }

    async fn query_servers(&self, servers: &[SocketAddr], query: &Message) -> Result<Message> {
        let start = if servers.len() > 1 {
            rand::random_range(0..servers.len())
        } else {
            0
        };
        let mut last_error = None;
        for _ in 0..=self.retries {
            for offset in 0..servers.len() {
                let server = servers[(start + offset) % servers.len()];
                match client::exchange_udp(query, server, self.timeout).await {
                    Ok(response) => match response.metadata.response_code {
                        ResponseCode::ServFail | ResponseCode::Refused | ResponseCode::NotImp => {
                            last_error = Some(Error::Upstream(format!(
                                "{server} returned {:?}",
                                response.metadata.response_code
                            )));
                        }
                        _ => return Ok(response),
                    },
                    Err(error) => {
                        debug!(%server, %error, "nameserver query failed");
                        last_error = Some(error);
                    }
                }
            }
        }
        Err(last_error.unwrap_or_else(|| Error::Upstream("no nameserver answered".into())))
    }

    /// Remove records outside the bailiwick of the final authoritative zone.
    fn sanitize(&self, mut response: Message, zone: &Name, qname: &Name) -> Message {
        let zone = zone.canonical();
        response.answers =
            crate::util::filter_answer_chain(qname, std::mem::take(&mut response.answers));
        let referenced: HashSet<Name> = response
            .answers
            .iter()
            .chain(response.authorities.iter())
            .flat_map(crate::util::referenced_names)
            .map(|name| name.canonical())
            .collect();

        response
            .authorities
            .retain(|record| record.name.canonical().is_subdomain_of(&zone));
        response.additionals.retain(|record| {
            if !matches!(record.record_type(), RecordType::A | RecordType::AAAA) {
                return false;
            }
            let owner = record.name.canonical();
            owner.is_subdomain_of(&zone) || referenced.contains(&owner)
        });
        response
    }
}

fn build_query(request: &Message, qname: &Name, qtype: RecordType) -> Message {
    let mut query = Message::query();
    query.metadata.recursion_desired = false;
    query.metadata.checking_disabled = request.metadata.checking_disabled;
    query.add_query(Query::query(qname.clone(), qtype));
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    edns.set_dnssec_ok(
        request
            .edns
            .as_ref()
            .map(|edns| edns.flags().dnssec_ok)
            .unwrap_or(false),
    );
    query.set_edns(edns);
    query
}

fn final_message(
    request: &Message,
    rcode: ResponseCode,
    answers: Vec<Record>,
    authorities: Vec<Record>,
    additionals: Vec<Record>,
) -> Message {
    let mut message = Message::response(request.metadata.id, request.metadata.op_code);
    for question in &request.queries {
        message.add_query(question.clone());
    }
    message.metadata.recursion_available = true;
    message.metadata.recursion_desired = request.metadata.recursion_desired;
    message.metadata.checking_disabled = request.metadata.checking_disabled;
    message.metadata.response_code = rcode;
    for record in answers {
        message.add_answer(record);
    }
    for record in authorities {
        message.add_authority(record);
    }
    for record in additionals {
        message.add_additional(record);
    }
    message
}

fn find_delegation(response: &Message, zone: &Name, qname: &Name) -> Option<(Name, Vec<Record>)> {
    let zone = zone.canonical();
    let qname = qname.canonical();
    let mut groups: HashMap<Name, Vec<Record>> = HashMap::new();
    for record in &response.authorities {
        if record.record_type() != RecordType::NS {
            continue;
        }
        let owner = record.name.canonical();
        if owner == zone {
            continue;
        }
        if owner.is_subdomain_of(&zone) && qname.is_subdomain_of(&owner) {
            groups.entry(owner).or_default().push(record.clone());
        }
    }
    groups
        .into_iter()
        .max_by_key(|(owner, _)| owner.num_labels())
}

fn glue_addresses(
    response: &Message,
    ns_records: &[Record],
    port: u16,
    child: &Name,
) -> Vec<SocketAddr> {
    let child = child.canonical();
    let targets: HashSet<Name> = ns_records
        .iter()
        .filter_map(ns_target)
        .filter(|target| target.is_subdomain_of(&child))
        .map(|name| name.canonical())
        .collect();
    response
        .additionals
        .iter()
        .filter(|record| targets.contains(&record.name.canonical()))
        .filter_map(|record| address_of(record, port))
        .collect()
}

fn address_of(record: &Record, port: u16) -> Option<SocketAddr> {
    match &record.data {
        RData::A(address) => Some(SocketAddr::new(IpAddr::V4(address.0), port)),
        RData::AAAA(address) => Some(SocketAddr::new(IpAddr::V6(address.0), port)),
        _ => None,
    }
}

/// Addresses for `name`, following any CNAME chain in `answers`.
fn addresses_for_name(name: &Name, answers: &[Record], port: u16) -> Vec<SocketAddr> {
    let mut current = name.canonical();
    let mut seen = HashSet::new();
    let mut addresses = Vec::new();
    while seen.insert(current.clone()) {
        let mut next = None;
        for record in answers {
            if record.name.canonical() != current {
                continue;
            }
            if let Some(address) = address_of(record, port) {
                addresses.push(address);
            }
            if let Some(target) = crate::util::cname_target(record) {
                next = Some(target.canonical());
            }
        }
        match next {
            Some(target) => current = target,
            None => break,
        }
    }
    addresses
}

fn ns_target(record: &Record) -> Option<Name> {
    match &record.data {
        RData::NS(ns) => Some(ns.0.clone()),
        _ => None,
    }
}

fn parse_root_hints(text: &str) -> Result<Vec<SocketAddr>> {
    let (_, record_map) = Parser::new(text, Option::<std::path::PathBuf>::None, Some(Name::root()))
        .parse()
        .map_err(|error| Error::Config(format!("cannot parse root hints: {error}")))?;

    let mut root_ns = HashSet::new();
    let mut addresses: HashMap<Name, Vec<IpAddr>> = HashMap::new();
    for set in record_map.values() {
        for record in set.records_without_rrsigs() {
            match &record.data {
                RData::NS(ns) if record.name.is_root() => {
                    root_ns.insert(ns.0.canonical());
                }
                RData::A(address) => addresses
                    .entry(record.name.canonical())
                    .or_default()
                    .push(IpAddr::V4(address.0)),
                RData::AAAA(address) => addresses
                    .entry(record.name.canonical())
                    .or_default()
                    .push(IpAddr::V6(address.0)),
                _ => {}
            }
        }
    }

    let mut servers = Vec::new();
    for name in root_ns {
        if let Some(ips) = addresses.get(&name) {
            for ip in ips {
                servers.push(SocketAddr::new(*ip, 53));
            }
        }
    }
    if servers.is_empty() {
        return Err(Error::Config(
            "root hints contain no usable root server addresses".into(),
        ));
    }
    servers.sort_unstable();
    servers.dedup();
    Ok(servers)
}

/// Load root hints from an explicit path (used by tests and tooling).
pub fn load_root_hints(path: &Path) -> Result<Vec<SocketAddr>> {
    let text = std::fs::read_to_string(path).map_err(|error| {
        Error::Config(format!(
            "cannot read root hints {}: {error}",
            path.display()
        ))
    })?;
    parse_root_hints(&text)
}

#[cfg(test)]
mod tests {
    use std::{net::IpAddr, sync::Arc};

    use hickory_proto::op::Query;
    use tdns_proto::{dns::Message, record as rr, wire};
    use tokio::{net::UdpSocket, task::JoinHandle};

    use super::*;

    type Handler = Arc<dyn Fn(&Message) -> Option<Message> + Send + Sync>;

    fn name(value: &str) -> Name {
        Name::from_ascii(value).unwrap()
    }

    fn query(qname: &str, qtype: RecordType) -> Message {
        let mut message = Message::query();
        message.metadata.recursion_desired = true;
        message.add_query(Query::query(name(qname), qtype));
        message
    }

    async fn serve(socket: UdpSocket, handler: Handler) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            loop {
                let Ok((received, peer)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                let Ok(query) = wire::decode(&buffer[..received]) else {
                    continue;
                };
                if let Some(response) = handler(&query) {
                    let _ = socket
                        .send_to(&wire::encode(&response).unwrap(), peer)
                        .await;
                }
            }
        })
    }

    fn response_base(query: &Message) -> Message {
        let mut response = Message::response(query.metadata.id, query.metadata.op_code);
        for question in &query.queries {
            response.add_query(question.clone());
        }
        response
    }

    fn referral(query: &Message, zone: &Name, ns: &Name, glue: IpAddr) -> Message {
        let mut response = response_base(query);
        response.add_authority(rr::ns(zone.clone(), 300, ns.clone()));
        match glue {
            IpAddr::V4(address) => {
                response.add_additional(rr::a(ns.clone(), 300, address));
            }
            IpAddr::V6(address) => {
                response.add_additional(rr::aaaa(ns.clone(), 300, address));
            }
        }
        response
    }

    fn answer_a(query: &Message, owner: &Name, address: &str) -> Message {
        let mut response = response_base(query);
        response.metadata.authoritative = true;
        response.add_answer(rr::a(owner.clone(), 60, address.parse().unwrap()));
        response
    }

    fn nxdomain(query: &Message, zone: &Name) -> Message {
        let mut response = response_base(query);
        response.metadata.authoritative = true;
        response.metadata.response_code = ResponseCode::NXDomain;
        response.add_authority(rr::soa(
            zone.clone(),
            300,
            name("ns.example.test."),
            name("hostmaster.example.test."),
            1,
            3600,
            600,
            604800,
            300,
        ));
        response
    }

    struct Hierarchy {
        recursor: Recursor,
        tasks: Vec<JoinHandle<()>>,
    }

    impl Drop for Hierarchy {
        fn drop(&mut self) {
            for task in &self.tasks {
                task.abort();
            }
        }
    }

    async fn hierarchy(
        authority: impl Fn(&Message) -> Option<Message> + Send + Sync + 'static,
    ) -> Hierarchy {
        // One shared port on distinct loopback addresses, so delegation glue
        // (which only carries an IP) can reach the right mock server.
        let auth_socket = UdpSocket::bind("127.0.0.4:0").await.unwrap();
        let port = auth_socket.local_addr().unwrap().port();
        let tld_socket = UdpSocket::bind(("127.0.0.3", port)).await.unwrap();
        let root_socket = UdpSocket::bind(("127.0.0.2", port)).await.unwrap();
        let auth_address = auth_socket.local_addr().unwrap();
        let tld_address = tld_socket.local_addr().unwrap();
        let root_address = root_socket.local_addr().unwrap();

        let auth_task = serve(auth_socket, Arc::new(authority)).await;
        let tld_task = serve(
            tld_socket,
            Arc::new(move |q: &Message| {
                Some(referral(
                    q,
                    &name("example.test."),
                    &name("ns.example.test."),
                    auth_address.ip(),
                ))
            }),
        )
        .await;
        let root_task = serve(
            root_socket,
            Arc::new(move |q: &Message| {
                Some(referral(
                    q,
                    &name("test."),
                    &name("ns.test."),
                    tld_address.ip(),
                ))
            }),
        )
        .await;

        let recursor =
            Recursor::from_servers(vec![root_address], Duration::from_millis(500), 0, false)
                .unwrap();
        Hierarchy {
            recursor,
            tasks: vec![auth_task, tld_task, root_task],
        }
    }

    #[tokio::test]
    async fn resolves_through_a_mock_hierarchy() {
        let hierarchy =
            hierarchy(|q: &Message| Some(answer_a(q, &name("www.example.test."), "192.0.2.7")))
                .await;
        let response = hierarchy
            .recursor
            .resolve(&query("www.example.test.", RecordType::A))
            .await
            .unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert!(response.metadata.recursion_available);
        assert!(
            response
                .answers
                .iter()
                .any(|record| record.record_type() == RecordType::A)
        );
    }

    #[tokio::test]
    async fn follows_cname_chains() {
        let hierarchy = hierarchy(|q: &Message| {
            let qname = q.queries[0].name().canonical();
            if qname == name("alias.example.test.") {
                let mut response = response_base(q);
                response.metadata.authoritative = true;
                response.add_answer(rr::cname(qname, 60, name("www.example.test.")));
                Some(response)
            } else {
                Some(answer_a(q, &name("www.example.test."), "192.0.2.8"))
            }
        })
        .await;
        let response = hierarchy
            .recursor
            .resolve(&query("alias.example.test.", RecordType::A))
            .await
            .unwrap();
        assert!(
            response
                .answers
                .iter()
                .any(|record| record.record_type() == RecordType::CNAME)
        );
        assert!(
            response
                .answers
                .iter()
                .any(|record| record.record_type() == RecordType::A)
        );
    }

    #[tokio::test]
    async fn returns_nxdomain() {
        let hierarchy = hierarchy(|q: &Message| Some(nxdomain(q, &name("example.test.")))).await;
        let response = hierarchy
            .recursor
            .resolve(&query("missing.example.test.", RecordType::A))
            .await
            .unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
        assert!(
            response
                .authorities
                .iter()
                .any(|record| record.record_type() == RecordType::SOA)
        );
    }

    #[tokio::test]
    async fn filters_out_of_bailiwick_records() {
        let hierarchy = hierarchy(|q: &Message| {
            let mut response = answer_a(q, &name("www.example.test."), "192.0.2.9");
            response.add_authority(rr::ns(name("other."), 300, name("ns.other.")));
            response.add_additional(rr::a(
                name("evil.other."),
                300,
                "203.0.113.5".parse().unwrap(),
            ));
            Some(response)
        })
        .await;
        let response = hierarchy
            .recursor
            .resolve(&query("www.example.test.", RecordType::A))
            .await
            .unwrap();
        assert!(response.authorities.is_empty());
        assert!(
            response
                .additionals
                .iter()
                .all(|record| record.name.canonical() != name("evil.other."))
        );
    }

    #[test]
    fn parses_root_hints() {
        let hints = r"
. 3600 IN NS a.root-servers.net.
a.root-servers.net. 3600 IN A 192.0.2.1
a.root-servers.net. 3600 IN AAAA 2001:db8::1
";
        let servers = parse_root_hints(hints).unwrap();
        assert_eq!(servers.len(), 2);
        assert!(servers.iter().all(|server| server.port() == 53));
    }

    #[test]
    fn embedded_root_hints_are_usable() {
        let recursor = Recursor::new(&RecursionConfig::default()).unwrap();
        assert!(recursor.root_servers().len() >= 13);
    }

    #[test]
    fn prefers_ipv6_when_requested() {
        let recursor = Recursor::from_servers(
            vec![
                "192.0.2.1:53".parse().unwrap(),
                "[2001:db8::1]:53".parse().unwrap(),
            ],
            Duration::from_millis(100),
            0,
            true,
        )
        .unwrap();
        assert!(recursor.root_servers()[0].is_ipv6());
    }
}

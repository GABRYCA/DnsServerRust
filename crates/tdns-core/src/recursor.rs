//! Iterative recursive resolver.
//!
//! Starts at the root hints, follows referrals downward and returns the final
//! authoritative response. With DNSSEC validation enabled (the default) the
//! resolver builds a chain of trust from the configured trust anchors,
//! validates every delegation (DS / DNSKEY) and every answer RRset, and
//! reports the [`SecurityStatus`] of the result so the pipeline can set the AD
//! bit. Validation state is threaded through the resolution; the pure
//! cryptographic checks live in [`crate::dnssec_validate`].

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

use hickory_proto::{
    dnssec::rdata::{DNSSECRData, DS},
    op::{Query, ResponseCode},
    rr::rdata::opt::{ClientSubnet, EdnsOption},
    rr::{DNSClass, LowerName, Name, RData, Record, RecordType},
    serialize::txt::Parser,
};
use tdns_proto::{
    dns::{Edns, Message},
    name::NameExt,
};
use tracing::{debug, trace, warn};

use crate::{
    client,
    config::RecursionConfig,
    dnssec_validate::{
        self, SecurityStatus, TrustAnchorMap, validate_dnskey_rrset, validate_nodata,
        validate_nxdomain, validate_rrset,
    },
    error::{Error, Result},
};

const MAX_DEPTH: usize = 32;
const MAX_CNAME_HOPS: usize = 8;
const MAX_NS_RESOLUTION_DEPTH: u8 = 4;
/// Outbound queries allowed for one top-level resolution when validating
/// (RFC 4035 asks validators to bound the work a response can cause).
const MAX_VALIDATION_QUERIES: u32 = 100;
const ROOT_HINTS: &str = include_str!("../assets/root.hints");

/// Iterative resolver using the root hints (or a configured hints file).
#[derive(Debug, Clone)]
pub struct Recursor {
    root_servers: Vec<SocketAddr>,
    timeout: Duration,
    retries: u8,
    prefer_ipv6: bool,
    default_port: u16,
    dnssec_validation: bool,
    trust_anchors: TrustAnchorMap,
    /// QNAME minimisation (RFC 9156) while descending the delegation tree.
    qname_minimisation: bool,
    /// Randomise the case of upstream query names (0x20 encoding).
    randomize_name: bool,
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
        let mut recursor = Self::from_servers(
            root_servers,
            Duration::from_millis(config.timeout_ms.max(1)),
            config.retries,
            config.prefer_ipv6,
        )?;
        recursor.dnssec_validation = config.dnssec_validation;
        recursor.trust_anchors = dnssec_validate::anchors_for_config(&config.trust_anchors)?;
        recursor.qname_minimisation = config.qname_minimisation;
        recursor.randomize_name = config.randomize_name;
        Ok(recursor)
    }

    /// Build a resolver from explicit root server addresses. The port of the
    /// first server is used as the default port for delegated nameservers.
    ///
    /// DNSSEC validation is off: this constructor is used by tests and
    /// tooling that drive unsigned mock hierarchies. [`Recursor::new`] reads
    /// the validation settings from the configuration.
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
            dnssec_validation: false,
            trust_anchors: TrustAnchorMap::new(),
            // Upstream defaults: minimisation on, 0x20 off.
            qname_minimisation: true,
            randomize_name: false,
        })
    }

    pub fn root_servers(&self) -> &[SocketAddr] {
        &self.root_servers
    }

    /// Whether DNSSEC validation is enabled for this resolver.
    pub fn dnssec_validation(&self) -> bool {
        self.dnssec_validation
    }

    /// Trust anchors currently configured (root anchors or explicit ones).
    pub fn trust_anchors(&self) -> &TrustAnchorMap {
        &self.trust_anchors
    }

    /// Add a DS trust anchor (used for locally signed zones).
    pub fn add_trust_anchor(&mut self, name: &Name, records: impl IntoIterator<Item = DS>) {
        let entry = self.trust_anchors.entry(LowerName::new(name)).or_default();
        entry.extend(records);
    }

    /// Resolve a client request iteratively, starting at the root hints.
    pub async fn resolve(&self, request: &Message) -> Result<Message> {
        Ok(self.resolve_validated(request).await?.0)
    }

    /// Like [`resolve`](Self::resolve), also returning the security status of
    /// the answer (for the AD bit and the cache).
    pub async fn resolve_validated(&self, request: &Message) -> Result<(Message, SecurityStatus)> {
        self.resolve_validated_with_ecs(request, None).await
    }

    /// Like [`resolve_validated`](Self::resolve_validated), attaching EDNS
    /// Client Subnet (RFC 7871) to every upstream query when `ecs` is `Some`.
    pub async fn resolve_validated_with_ecs(
        &self,
        request: &Message,
        ecs: Option<ClientSubnet>,
    ) -> Result<(Message, SecurityStatus)> {
        let servers = self.root_servers.clone();
        self.resolve_from_validated_with_ecs(request, &servers, &Name::root(), ecs)
            .await
    }

    /// Resolve a client request iteratively, starting at `servers` as the
    /// nameservers of `zone` (used by stub zones).
    pub async fn resolve_from(
        &self,
        request: &Message,
        servers: &[SocketAddr],
        zone: &Name,
    ) -> Result<Message> {
        Ok(self.resolve_from_validated(request, servers, zone).await?.0)
    }

    /// Like [`resolve_from`](Self::resolve_from), also returning the security
    /// status of the answer.
    pub async fn resolve_from_validated(
        &self,
        request: &Message,
        servers: &[SocketAddr],
        zone: &Name,
    ) -> Result<(Message, SecurityStatus)> {
        self.resolve_from_validated_with_ecs(request, servers, zone, None)
            .await
    }

    /// Like [`resolve_from_validated`](Self::resolve_from_validated),
    /// attaching EDNS Client Subnet to upstream queries when `ecs` is `Some`.
    pub async fn resolve_from_validated_with_ecs(
        &self,
        request: &Message,
        servers: &[SocketAddr],
        zone: &Name,
        ecs: Option<ClientSubnet>,
    ) -> Result<(Message, SecurityStatus)> {
        if request.queries.len() != 1 {
            return Err(Error::Upstream(
                "recursive resolution requires exactly one question".into(),
            ));
        }
        let client_dnssec_ok = request
            .edns
            .as_ref()
            .map(|edns| edns.flags().dnssec_ok)
            .unwrap_or(false);
        let validation = self.dnssec_validation && !request.metadata.checking_disabled;
        let state = ResolveState::new(
            validation,
            client_dnssec_ok || validation,
            dnssec_validate::now_unix(),
        )
        .with_upstream_options(ecs, self.randomize_name);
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
        let mut security = SecurityStatus::Secure;

        for _ in 0..MAX_CNAME_HOPS {
            if !visited.insert(current.clone()) {
                break;
            }
            let (response, status) = self
                .resolve_name(
                    &current,
                    qtype,
                    request,
                    0,
                    &initial_servers,
                    &initial_zone,
                    &state,
                )
                .await?;
            security = security.combine(status);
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

        Ok((
            final_message(request, rcode, answers, authorities, additionals),
            security,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_name(
        &self,
        qname: &Name,
        qtype: RecordType,
        request: &Message,
        depth: u8,
        initial_servers: &[SocketAddr],
        initial_zone: &Name,
        state: &ResolveState,
    ) -> Result<(Message, SecurityStatus)> {
        let mut servers = initial_servers.to_vec();
        let mut zone = initial_zone.canonical();
        let mut visited_zones = HashSet::new();
        let mut chain = self.initial_keys(&zone, &servers, state).await?;
        let qname = qname.canonical();
        // QNAME minimisation (RFC 9156): while descending, ask for the NS
        // set of the next label below the current cut instead of the full
        // name. `minimise` is cleared for the rest of this resolution once a
        // server fails to handle an intermediate query.
        let mut minimise = self.qname_minimisation;
        let mut query_name = if minimise {
            minimised_query_name(&zone, &qname)
        } else {
            qname.clone()
        };

        for _ in 0..MAX_DEPTH {
            if servers.is_empty() {
                return Err(Error::Upstream("no nameservers left to query".into()));
            }
            let at_target = query_name == qname;
            let query_type = if at_target { qtype } else { RecordType::NS };
            let query = build_query(
                &query_name,
                query_type,
                state.dnssec_ok,
                state.ecs,
                state.randomize,
            );
            let response = self.query_servers(&servers, &query, state).await?;
            trace!(
                qname = %qname,
                query_name = %query_name,
                qtype = ?qtype,
                zone = %zone,
                rcode = ?response.metadata.response_code,
                answers = response.answers.len(),
                "recursion step"
            );

            if !at_target {
                // A server that answers NXDOMAIN/NODATA to the minimised
                // name (or ignores it) gets one full-name query; if that
                // works, minimisation stays off for this resolution.
                let usable = match response.metadata.response_code {
                    ResponseCode::NoError => {
                        find_delegation(&response, &zone, &qname).is_some()
                            || response.answers.iter().any(|record| {
                                record.record_type() == RecordType::NS
                                    && record.name.canonical() == query_name
                            })
                    }
                    ResponseCode::NXDomain => false,
                    // Errors keep the normal retry/failover path below.
                    _ => true,
                };
                if !usable {
                    debug!(
                        %qname,
                        %query_name,
                        rcode = ?response.metadata.response_code,
                        "minimised query unusable, retrying with the full name"
                    );
                    minimise = false;
                    query_name = qname.clone();
                    continue;
                }
            }

            match response.metadata.response_code {
                ResponseCode::NXDomain => {
                    let response = self.sanitize(response, &zone, &qname);
                    let status = self.validate_negative(&response, &qname, &chain, state)?;
                    return Ok((response, status));
                }
                ResponseCode::ServFail | ResponseCode::Refused | ResponseCode::NotImp => {
                    return Err(Error::Upstream(format!(
                        "authoritative server returned {:?}",
                        response.metadata.response_code
                    )));
                }
                _ => {}
            }

            if at_target
                && (qtype == RecordType::ANY
                    || response.answers.iter().any(|record| {
                        record.record_type() == qtype || record.record_type() == RecordType::CNAME
                    }))
            {
                let response = self.sanitize(response, &zone, &qname);
                let status = self.validate_answer(&response, &qname, qtype, &chain, state)?;
                return Ok((response, status));
            }

            let delegation = match find_delegation(&response, &zone, &qname) {
                Some(found) => Some(found),
                None if !at_target => {
                    // Delegation-owned NS answer for the minimised name: the
                    // server itself is authoritative for the parent, so the
                    // NS RRset in the answer section names the child.
                    let ns_records: Vec<Record> = response
                        .answers
                        .iter()
                        .filter(|record| {
                            record.record_type() == RecordType::NS
                                && record.name.canonical() == query_name
                        })
                        .cloned()
                        .collect();
                    if ns_records.is_empty() {
                        debug!(
                            %qname,
                            %query_name,
                            "no delegation for the minimised name, retrying with the full name"
                        );
                        minimise = false;
                        query_name = qname.clone();
                        continue;
                    }
                    Some((query_name.clone(), ns_records))
                }
                None => None,
            };
            let Some((child, ns_records)) = delegation else {
                // NODATA or a lame response: return it sanitized.
                let response = self.sanitize(response, &zone, &qname);
                let status = self.validate_answer(&response, &qname, qtype, &chain, state)?;
                return Ok((response, status));
            };

            if qtype == RecordType::DS && child == qname {
                let mut response = self.sanitize(response, &zone, &qname);
                let ds: Vec<Record> = response
                    .authorities
                    .iter()
                    .filter(|record| {
                        record.record_type() == RecordType::DS && record.name.canonical() == qname
                    })
                    .cloned()
                    .collect();
                if !ds.is_empty() {
                    response.authorities.retain(|record| {
                        !(record.record_type() == RecordType::DS
                            && record.name.canonical() == qname)
                    });
                    response.answers.extend(ds);
                }
                let status = self.validate_ds_answer(&response, &child, &chain, state)?;
                return Ok((response, status));
            }

            if !visited_zones.insert(child.clone()) {
                return Err(Error::Upstream(format!("delegation loop at {child}")));
            }

            let mut addresses =
                glue_addresses(&response, &ns_records, self.default_port, &child, &zone);
            if addresses.is_empty() && depth < MAX_NS_RESOLUTION_DEPTH {
                for target in ns_records.iter().filter_map(ns_target).take(4) {
                    debug!(%target, "resolving nameserver address");
                    // Nameserver addresses are resolved from the root hints,
                    // even when the caller started at a stub zone. Ask for
                    // both families so an IPv6-only host still finds a server.
                    for qtype in [RecordType::A, RecordType::AAAA] {
                        if let Ok((ns_response, _)) = Box::pin(self.resolve_name(
                            &target,
                            qtype,
                            request,
                            depth + 1,
                            &self.root_servers,
                            &Name::root(),
                            state,
                        ))
                        .await
                        {
                            addresses.extend(addresses_for_name(
                                &target,
                                &ns_response.answers,
                                self.default_port,
                            ));
                        }
                        if !addresses.is_empty() {
                            break;
                        }
                    }
                    if !addresses.is_empty() {
                        break;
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
            let next = self
                .delegation_keys(&child, &chain, &servers, &addresses, state)
                .await?;
            chain = next;
            servers = addresses;
            zone = child;
            if minimise {
                query_name = minimised_query_name(&zone, &qname);
            }
        }

        Err(Error::Upstream("maximum recursion depth reached".into()))
    }

    /// Trust state at the starting zone: validate its DNSKEY RRset against an
    /// exact trust anchor, or start Insecure when there is none.
    async fn initial_keys(
        &self,
        zone: &Name,
        servers: &[SocketAddr],
        state: &ResolveState,
    ) -> Result<ZoneKeys> {
        if !state.validation() {
            return Ok(ZoneKeys::insecure(zone));
        }
        let zone = zone.canonical();
        let Some(ds) = self.trust_anchors.get(&LowerName::new(&zone)) else {
            return Ok(ZoneKeys::insecure(&zone));
        };
        let ds = ds.clone();
        self.validate_zone_keys(&zone, servers, &ds, state).await
    }

    /// Fetch the DNSKEY RRset of `zone` from `servers` and validate it against
    /// `ds` trust anchors (Secure or Bogus; a DS set with only unsupported
    /// algorithms yields Insecure).
    async fn validate_zone_keys(
        &self,
        zone: &Name,
        servers: &[SocketAddr],
        ds: &[DS],
        state: &ResolveState,
    ) -> Result<ZoneKeys> {
        let zone = zone.canonical();
        let query = build_query(&zone, RecordType::DNSKEY, true, state.ecs, state.randomize);
        let response = self.query_servers(servers, &query, state).await?;
        let keys: Vec<Record> = response
            .answers
            .iter()
            .filter(|record| {
                record.name.canonical() == zone
                    && matches!(record.record_type(), RecordType::DNSKEY | RecordType::RRSIG)
            })
            .cloned()
            .collect();
        let anchors: Vec<Record> = ds
            .iter()
            .map(|ds| {
                Record::from_rdata(
                    zone.clone(),
                    3600,
                    RData::DNSSEC(DNSSECRData::DS(ds.clone())),
                )
            })
            .collect();
        match validate_dnskey_rrset(&zone, &keys, &anchors, state.now) {
            SecurityStatus::Secure => Ok(ZoneKeys::secure(zone, keys)),
            SecurityStatus::Insecure => Ok(ZoneKeys::insecure(&zone)),
            SecurityStatus::Bogus => Err(self.bogus(
                &zone,
                "DNSKEY RRset does not validate against the trust anchor",
            )),
        }
    }

    /// Validate the delegation to `child`: DS at the parent, then the child's
    /// DNSKEY RRset. Insecure delegations return an Insecure subtree state.
    /// A configured anchor for the child itself takes precedence.
    #[allow(clippy::too_many_arguments)]
    async fn delegation_keys(
        &self,
        child: &Name,
        chain: &ZoneKeys,
        parent_servers: &[SocketAddr],
        child_servers: &[SocketAddr],
        state: &ResolveState,
    ) -> Result<ZoneKeys> {
        if state.validation()
            && let Some(ds) = self.trust_anchors.get(&LowerName::new(child))
        {
            // An explicit anchor for this zone restarts the chain of trust
            // here, whatever the parent's state (operator override).
            let ds = ds.clone();
            return self
                .validate_zone_keys(child, child_servers, &ds, state)
                .await;
        }
        if !chain.status.is_secure() {
            // Below an insecure delegation everything stays insecure.
            return Ok(ZoneKeys::insecure(child));
        }
        let ds_query = build_query(child, RecordType::DS, true, state.ecs, state.randomize);
        let ds_response = self.query_servers(parent_servers, &ds_query, state).await?;
        let ds_rrset: Vec<Record> = ds_response
            .answers
            .iter()
            .filter(|record| {
                record.record_type() == RecordType::DS
                    && record.name.canonical() == child.canonical()
            })
            .cloned()
            .collect();
        if ds_rrset.is_empty() {
            match validate_nodata(
                child,
                RecordType::DS,
                &ds_response.authorities,
                &chain.keys,
                state.now,
            ) {
                SecurityStatus::Secure | SecurityStatus::Insecure => {
                    debug!(zone = %child, "insecure delegation (no DS)");
                    return Ok(ZoneKeys::insecure(child));
                }
                SecurityStatus::Bogus => {
                    return Err(
                        self.bogus(child, "missing authenticated denial of DS for a delegation")
                    );
                }
            }
        }
        let ds_sigs = dnssec_validate::rrsigs_covering(&ds_response.answers, child, RecordType::DS);
        match validate_rrset(
            child,
            DNSClass::IN,
            &ds_rrset,
            &ds_sigs,
            &chain.keys,
            state.now,
        ) {
            SecurityStatus::Secure => {}
            SecurityStatus::Insecure | SecurityStatus::Bogus => {
                return Err(self.bogus(child, "DS RRset is not validly signed by the parent"));
            }
        }

        let ds_values: Vec<DS> = ds_rrset
            .iter()
            .filter_map(|record| match &record.data {
                RData::DNSSEC(DNSSECRData::DS(ds)) => Some(ds.clone()),
                _ => None,
            })
            .collect();
        self.validate_zone_keys(child, child_servers, &ds_values, state)
            .await
    }

    /// Validate the answer section (and the denial for NODATA) of a final
    /// response.
    fn validate_answer(
        &self,
        response: &Message,
        qname: &Name,
        qtype: RecordType,
        chain: &ZoneKeys,
        state: &ResolveState,
    ) -> Result<SecurityStatus> {
        if !chain.status.is_secure() {
            return Ok(SecurityStatus::Insecure);
        }
        let mut status = SecurityStatus::Secure;
        for (owner, record_type, rrset) in group_rrsets(&response.answers) {
            let sigs = dnssec_validate::rrsigs_covering(&response.answers, &owner, record_type);
            if !owner.is_subdomain_of(&chain.zone) {
                // Data from another zone (CNAME target): not validated here.
                status = status.combine(SecurityStatus::Insecure);
                continue;
            }
            match validate_rrset(&owner, DNSClass::IN, &rrset, &sigs, &chain.keys, state.now) {
                SecurityStatus::Secure => {}
                SecurityStatus::Insecure => {
                    return Err(self.bogus(
                        &owner,
                        format!("unsigned {record_type} RRset inside a secure zone"),
                    ));
                }
                SecurityStatus::Bogus => {
                    return Err(self.bogus(&owner, format!("{record_type} RRset signature")));
                }
            }
        }

        let answered = response.answers.iter().any(|record| {
            matches!(record.record_type(), RecordType::CNAME) || record.record_type() == qtype
        });
        if response.metadata.response_code == ResponseCode::NoError
            && !answered
            && qtype != RecordType::ANY
        {
            if !qname.is_subdomain_of(&chain.zone) {
                // The denial belongs to a zone we are not validating here.
                return Ok(status.combine(SecurityStatus::Insecure));
            }
            match validate_nodata(qname, qtype, &response.authorities, &chain.keys, state.now) {
                SecurityStatus::Secure => {}
                SecurityStatus::Insecure => status = status.combine(SecurityStatus::Insecure),
                SecurityStatus::Bogus => {
                    return Err(self.bogus(qname, "unproven NODATA in a secure zone"));
                }
            }
        }
        Ok(status)
    }

    /// Validate a NXDOMAIN response: any CNAME chain in the answer plus the
    /// authenticated denial for the final name.
    fn validate_negative(
        &self,
        response: &Message,
        qname: &Name,
        chain: &ZoneKeys,
        state: &ResolveState,
    ) -> Result<SecurityStatus> {
        if !chain.status.is_secure() {
            return Ok(SecurityStatus::Insecure);
        }
        let mut status = SecurityStatus::Secure;
        let mut denial_name = qname.canonical();
        for (owner, record_type, rrset) in group_rrsets(&response.answers) {
            if let Some(target) = rrset.iter().find_map(crate::util::cname_target) {
                denial_name = target.canonical();
            }
            if !owner.is_subdomain_of(&chain.zone) {
                status = status.combine(SecurityStatus::Insecure);
                continue;
            }
            let sigs = dnssec_validate::rrsigs_covering(&response.answers, &owner, record_type);
            match validate_rrset(&owner, DNSClass::IN, &rrset, &sigs, &chain.keys, state.now) {
                SecurityStatus::Secure => {}
                SecurityStatus::Insecure | SecurityStatus::Bogus => {
                    return Err(self.bogus(
                        &owner,
                        format!("unsigned {record_type} RRset in a NXDOMAIN answer"),
                    ));
                }
            }
        }
        if !denial_name.is_subdomain_of(&chain.zone) {
            // The denial belongs to a zone we are not validating here.
            return Ok(status.combine(SecurityStatus::Insecure));
        }
        match validate_nxdomain(&denial_name, &response.authorities, &chain.keys, state.now) {
            SecurityStatus::Secure => Ok(status),
            SecurityStatus::Insecure => Ok(status.combine(SecurityStatus::Insecure)),
            SecurityStatus::Bogus => {
                Err(self.bogus(&denial_name, "unproven NXDOMAIN in a secure zone"))
            }
        }
    }

    /// Validate a DS query answered at a delegation point.
    fn validate_ds_answer(
        &self,
        response: &Message,
        child: &Name,
        chain: &ZoneKeys,
        state: &ResolveState,
    ) -> Result<SecurityStatus> {
        if !chain.status.is_secure() {
            return Ok(SecurityStatus::Insecure);
        }
        let ds_rrset: Vec<Record> = response
            .answers
            .iter()
            .filter(|record| {
                record.record_type() == RecordType::DS
                    && record.name.canonical() == child.canonical()
            })
            .cloned()
            .collect();
        if ds_rrset.is_empty() {
            // The DS RRset is absent: the answer is a authenticated denial
            // (NODATA) when the parent is secure.
            match validate_nodata(
                child,
                RecordType::DS,
                &response.authorities,
                &chain.keys,
                state.now,
            ) {
                SecurityStatus::Secure => Ok(SecurityStatus::Secure),
                SecurityStatus::Insecure => Ok(SecurityStatus::Insecure),
                SecurityStatus::Bogus => Err(self.bogus(child, "unproven DS denial")),
            }
        } else {
            let mut sigs =
                dnssec_validate::rrsigs_covering(&response.answers, child, RecordType::DS);
            sigs.extend(dnssec_validate::rrsigs_covering(
                &response.authorities,
                child,
                RecordType::DS,
            ));
            match validate_rrset(
                child,
                DNSClass::IN,
                &ds_rrset,
                &sigs,
                &chain.keys,
                state.now,
            ) {
                SecurityStatus::Secure => Ok(SecurityStatus::Secure),
                SecurityStatus::Insecure | SecurityStatus::Bogus => {
                    Err(self.bogus(child, "DS RRset is not validly signed"))
                }
            }
        }
    }

    fn bogus(&self, zone: &Name, reason: impl Into<String>) -> Error {
        let reason = reason.into();
        warn!(zone = %zone, reason = %reason, "DNSSEC validation failed");
        Error::Upstream(format!("DNSSEC validation failed for {zone}: {reason}"))
    }

    async fn query_servers(
        &self,
        servers: &[SocketAddr],
        query: &Message,
        state: &ResolveState,
    ) -> Result<Message> {
        state.charge()?;
        // Preferred address family first (randomised inside each family), so
        // a host without IPv6 connectivity does not spend its query budget
        // waiting for unreachable IPv6 roots before trying IPv4.
        let servers = ordered_servers(servers, self.prefer_ipv6);
        let mut last_error = None;
        for _ in 0..=self.retries {
            for server in &servers {
                let server = *server;
                let exchange = if state.randomize {
                    client::exchange_udp_strict_case(query, server, self.timeout).await
                } else {
                    client::exchange_udp(query, server, self.timeout).await
                };
                match exchange {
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

/// Per-resolution state: clock, DNSSEC query budget and outbound options.
struct ResolveState {
    now: u32,
    queries: AtomicU32,
    /// `Some` when validation is active for this request.
    limit: Option<u32>,
    /// Whether upstream queries ask for DNSSEC records.
    dnssec_ok: bool,
    /// EDNS Client Subnet sent with every upstream query (RFC 7871).
    ecs: Option<ClientSubnet>,
    /// Randomise the case of upstream query names (0x20 encoding).
    randomize: bool,
}

impl ResolveState {
    fn new(validation: bool, dnssec_ok: bool, now: u32) -> Self {
        Self {
            now,
            queries: AtomicU32::new(0),
            limit: validation.then_some(MAX_VALIDATION_QUERIES),
            dnssec_ok,
            ecs: None,
            randomize: false,
        }
    }

    fn with_upstream_options(mut self, ecs: Option<ClientSubnet>, randomize: bool) -> Self {
        self.ecs = ecs;
        self.randomize = randomize;
        self
    }

    fn validation(&self) -> bool {
        self.limit.is_some()
    }

    /// Count one outbound query, aborting once the validation budget is spent.
    fn charge(&self) -> Result<()> {
        let used = self
            .queries
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if let Some(limit) = self.limit
            && used > limit
        {
            return Err(Error::Upstream(format!(
                "DNSSEC validation query budget ({limit}) exceeded"
            )));
        }
        Ok(())
    }
}

/// Validation state of the zone the current nameservers are authoritative
/// for: trusted keys when the chain of trust reached it, Insecure below an
/// insecure delegation.
#[derive(Debug, Clone)]
struct ZoneKeys {
    zone: Name,
    status: SecurityStatus,
    /// Validated DNSKEY RRset (DNSKEY and RRSIG records); empty unless Secure.
    keys: Vec<Record>,
}

impl ZoneKeys {
    fn secure(zone: Name, keys: Vec<Record>) -> Self {
        Self {
            zone,
            status: SecurityStatus::Secure,
            keys,
        }
    }

    fn insecure(zone: &Name) -> Self {
        Self {
            zone: zone.canonical(),
            status: SecurityStatus::Insecure,
            keys: Vec::new(),
        }
    }
}

/// Group records into RRsets by (owner, type), skipping RRSIGs.
fn group_rrsets(records: &[Record]) -> Vec<(Name, RecordType, Vec<Record>)> {
    let mut groups: Vec<(Name, RecordType, Vec<Record>)> = Vec::new();
    for record in records {
        let record_type = record.record_type();
        if record_type == RecordType::RRSIG {
            continue;
        }
        let owner = record.name.canonical();
        match groups
            .iter_mut()
            .find(|(name, kind, _)| *name == owner && *kind == record_type)
        {
            Some((_, _, group)) => group.push(record.clone()),
            None => groups.push((owner, record_type, vec![record.clone()])),
        }
    }
    groups
}

fn build_query(
    qname: &Name,
    qtype: RecordType,
    dnssec_ok: bool,
    ecs: Option<ClientSubnet>,
    randomize: bool,
) -> Message {
    let mut query = Message::query();
    query.metadata.recursion_desired = false;
    // This resolver does its own checking: upstreams always see CD=0.
    query.metadata.checking_disabled = false;
    let name = if randomize {
        randomize_case(qname)
    } else {
        qname.clone()
    };
    query.add_query(Query::query(name, qtype));
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    edns.set_dnssec_ok(dnssec_ok);
    if let Some(subnet) = ecs {
        edns.options_mut().insert(EdnsOption::Subnet(subnet));
    }
    query.set_edns(edns);
    query
}

/// Randomly change the case of every ASCII letter of `name` (0x20 encoding,
/// draft-vixie-dnsext-dns0x20). Non-letters are preserved byte for byte, and
/// mixed-case input is normalised: each letter independently becomes upper or
/// lower case.
pub(crate) fn randomize_case(name: &Name) -> Name {
    let labels: Vec<Vec<u8>> = name
        .iter()
        .map(|label| {
            label
                .iter()
                .map(|byte| {
                    if byte.is_ascii_alphabetic() && rand::random_bool(0.5) {
                        byte.to_ascii_uppercase()
                    } else {
                        *byte
                    }
                })
                .collect()
        })
        .collect();
    Name::from_labels(labels).unwrap_or_else(|_| name.clone())
}

/// The next name to ask for while minimising: `cut` plus exactly one label
/// toward `qname`. Returns `qname` when `cut` is not a strict ancestor of it.
pub(crate) fn minimised_query_name(cut: &Name, qname: &Name) -> Name {
    let cut = cut.canonical();
    let qname = qname.canonical();
    if !qname.is_subdomain_of(&cut) {
        return qname;
    }
    let cut_labels = usize::from(cut.num_labels());
    let labels: Vec<&[u8]> = qname.iter().collect();
    if labels.len() <= cut_labels {
        return qname;
    }
    let keep = cut_labels + 1;
    let labels: Vec<Vec<u8>> = labels[labels.len() - keep..]
        .iter()
        .map(|label| label.to_vec())
        .collect();
    Name::from_labels(labels).unwrap_or(qname)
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

/// Glue addresses for a delegation. Glue is accepted when the nameserver
/// name is below the delegated child or below the delegating parent zone
/// (the root delegating `com.` to `a.gtld-servers.net` is the common case),
/// and rejected for unrelated out-of-bailiwick names.
fn glue_addresses(
    response: &Message,
    ns_records: &[Record],
    port: u16,
    child: &Name,
    parent: &Name,
) -> Vec<SocketAddr> {
    let child = child.canonical();
    let parent = parent.canonical();
    let targets: HashSet<Name> = ns_records
        .iter()
        .filter_map(ns_target)
        .filter(|target| target.is_subdomain_of(&child) || target.is_subdomain_of(&parent))
        .map(|name| name.canonical())
        .collect();
    response
        .additionals
        .iter()
        .filter(|record| targets.contains(&record.name.canonical()))
        .filter_map(|record| address_of(record, port))
        .collect()
}

/// Return `servers` grouped by address family: the preferred family first,
/// each group shuffled so retries spread over the available servers.
fn ordered_servers(servers: &[SocketAddr], prefer_ipv6: bool) -> Vec<SocketAddr> {
    let wants = |address: &SocketAddr| address.is_ipv6() == prefer_ipv6;
    let mut primary: Vec<SocketAddr> = servers
        .iter()
        .copied()
        .filter(|address| wants(address))
        .collect();
    let mut fallback: Vec<SocketAddr> = servers
        .iter()
        .copied()
        .filter(|address| !wants(address))
        .collect();
    shuffle(&mut primary);
    shuffle(&mut fallback);
    primary.extend(fallback);
    primary
}

fn shuffle(items: &mut [SocketAddr]) {
    for index in (1..items.len()).rev() {
        let other = rand::random_range(0..=index);
        items.swap(index, other);
    }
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

    use hickory_proto::{
        dnssec::{Algorithm, DigestType},
        op::Query,
    };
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

    /// Mock server that plays the root, TLD and authoritative roles on one
    /// socket. macOS only configures 127.0.0.1 on the loopback interface, so
    /// binding 127.0.0.2/3/4 fails there with EADDRNOTAVAIL. Delegation glue
    /// points back at the same socket and the handler picks the role from the
    /// question: `test.`/`example.test.` NS queries get referrals, everything
    /// else goes to `authority`.
    async fn hierarchy(
        authority: impl Fn(&Message) -> Option<Message> + Send + Sync + 'static,
    ) -> Hierarchy {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();

        let task = serve(
            socket,
            Arc::new(move |q: &Message| {
                let question = q.queries.first()?;
                let qname = question.name().canonical();
                let qtype = question.query_type();
                if qtype == RecordType::NS && qname == name("test.") {
                    return Some(referral(q, &name("test."), &name("ns.test."), address.ip()));
                }
                if qtype == RecordType::NS && qname == name("example.test.") {
                    return Some(referral(
                        q,
                        &name("example.test."),
                        &name("ns.example.test."),
                        address.ip(),
                    ));
                }
                authority(q)
            }),
        )
        .await;

        let recursor =
            Recursor::from_servers(vec![address], Duration::from_millis(500), 0, false).unwrap();
        Hierarchy {
            recursor,
            tasks: vec![task],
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
    fn minimises_one_label_at_a_time() {
        let root = Name::root();
        let qname = name("www.example.com.");
        assert_eq!(minimised_query_name(&root, &qname), name("com."));
        assert_eq!(
            minimised_query_name(&name("com."), &qname),
            name("example.com.")
        );
        assert_eq!(minimised_query_name(&name("example.com."), &qname), qname);
        assert_eq!(minimised_query_name(&qname, &qname), qname);
        // A cut that is not a parent of the name leaves it untouched.
        assert_eq!(minimised_query_name(&name("other.org."), &qname), qname);
        assert_eq!(
            minimised_query_name(&name("a.www.example.com."), &qname),
            qname
        );
    }

    #[test]
    fn randomizes_letter_case_without_changing_the_name() {
        let original = name("WwW.ExAmPlE-1.CoM.");
        for _ in 0..100 {
            let randomized = randomize_case(&original);
            assert_eq!(randomized.canonical(), original.canonical());
            for (out, input) in randomized.iter().zip(original.iter()) {
                assert_eq!(out.len(), input.len());
                for (a, b) in out.iter().zip(input.iter()) {
                    if b.is_ascii_alphabetic() {
                        assert!(a.is_ascii_alphabetic());
                        assert_eq!(a.to_ascii_lowercase(), b.to_ascii_lowercase());
                    } else {
                        assert_eq!(a, b, "non-letters are preserved");
                    }
                }
            }
        }
        // The case must actually vary between draws: for a long name the
        // chance of 200 identical draws is negligible.
        let long = name("abcdefghijklmnop.example.com.");
        let patterns: std::collections::HashSet<Vec<bool>> = (0..200)
            .map(|_| {
                randomize_case(&long)
                    .iter()
                    .flatten()
                    .map(u8::is_ascii_uppercase)
                    .collect()
            })
            .collect();
        assert!(patterns.len() > 1, "0x20 must vary the case");
    }

    #[test]
    fn build_query_carries_ecs_and_keeps_the_name() {
        let subnet = ClientSubnet::new("198.51.100.0".parse().unwrap(), 24, 0);
        let query = build_query(
            &name("example.com."),
            RecordType::A,
            false,
            Some(subnet),
            false,
        );
        let option = query
            .edns
            .as_ref()
            .unwrap()
            .option(hickory_proto::rr::rdata::opt::EdnsCode::Subnet);
        match option {
            Some(EdnsOption::Subnet(seen)) => {
                assert_eq!(seen.source_prefix(), 24);
                assert_eq!(seen.addr(), "198.51.100.0".parse::<IpAddr>().unwrap());
            }
            other => panic!("expected ECS in the upstream query, got {other:?}"),
        }
        let plain = build_query(&name("example.com."), RecordType::A, false, None, false);
        assert!(
            plain
                .edns
                .as_ref()
                .unwrap()
                .option(hickory_proto::rr::rdata::opt::EdnsCode::Subnet)
                .is_none()
        );
    }

    #[tokio::test]
    async fn minimises_queries_while_descending() {
        type Seen = Arc<std::sync::Mutex<Vec<(Name, RecordType)>>>;
        let seen: Seen = Arc::default();

        // Same single-socket mock hierarchy as `hierarchy`, recording every
        // question that arrives.
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();

        let task_seen = Arc::clone(&seen);
        let task = serve(
            socket,
            Arc::new(move |q: &Message| {
                let question = q.queries.first()?;
                let qname = question.name().canonical();
                let qtype = question.query_type();
                task_seen.lock().unwrap().push((qname.clone(), qtype));
                if qtype == RecordType::NS && qname == name("test.") {
                    return Some(referral(q, &name("test."), &name("ns.test."), address.ip()));
                }
                if qtype == RecordType::NS && qname == name("example.test.") {
                    return Some(referral(
                        q,
                        &name("example.test."),
                        &name("ns.example.test."),
                        address.ip(),
                    ));
                }
                Some(answer_a(q, &name("www.example.test."), "192.0.2.7"))
            }),
        )
        .await;

        let recursor =
            Recursor::from_servers(vec![address], Duration::from_millis(1000), 0, false).unwrap();
        let response = recursor
            .resolve(&query("www.example.test.", RecordType::A))
            .await
            .unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);

        let seen = seen.lock().unwrap().clone();
        assert_eq!(
            seen,
            vec![
                (name("test."), RecordType::NS),
                (name("example.test."), RecordType::NS),
                (name("www.example.test."), RecordType::A),
            ],
            "intermediate queries must only ask for the next label"
        );
        task.abort();
    }

    #[tokio::test]
    async fn falls_back_to_the_full_name_after_nxdomain() {
        type Seen = Arc<std::sync::Mutex<Vec<(Name, RecordType)>>>;
        let seen: Seen = Arc::default();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let task_seen = Arc::clone(&seen);
        let task = serve(
            socket,
            Arc::new(move |q: &Message| {
                let qname = q.queries[0].name().canonical();
                task_seen
                    .lock()
                    .unwrap()
                    .push((qname.clone(), q.queries[0].query_type()));
                if qname == name("www.example.test.") {
                    Some(answer_a(q, &qname, "192.0.2.8"))
                } else {
                    Some(nxdomain(q, &name("test.")))
                }
            }),
        )
        .await;

        let recursor =
            Recursor::from_servers(vec![address], Duration::from_millis(1000), 0, false).unwrap();
        let response = recursor
            .resolve(&query("www.example.test.", RecordType::A))
            .await
            .unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1);

        let seen = seen.lock().unwrap().clone();
        assert_eq!(
            seen,
            vec![
                (name("test."), RecordType::NS),
                (name("www.example.test."), RecordType::A),
            ],
            "one fallback to the full name, then no more minimisation"
        );
        task.abort();
    }

    #[test]
    fn glue_accepts_parent_bailiwick_and_rejects_unrelated_names() {
        let query = query("www.example.com.", RecordType::A);
        let mut response = response_base(&query);
        let ns = name("a.gtld-servers.net.");
        response.add_authority(rr::ns(name("com."), 300, ns.clone()));
        response.add_additional(rr::a(ns.clone(), 300, "192.5.6.30".parse().unwrap()));
        let unrelated = name("ns.evil.example.");
        response.add_additional(rr::a(
            unrelated.clone(),
            300,
            "203.0.113.7".parse().unwrap(),
        ));
        let ns_records: Vec<Record> = response
            .authorities
            .iter()
            .filter(|record| record.record_type() == RecordType::NS)
            .cloned()
            .collect();
        // Root parent: the .com nameserver address is in-bailiwick of the
        // delegating zone, so the glue is used without resolving the name.
        let root_glue = glue_addresses(&response, &ns_records, 53, &name("com."), &Name::root());
        assert!(
            root_glue
                .iter()
                .any(|address| address.to_string() == "192.5.6.30:53")
        );
        // A non-root parent only accepts glue below the child or itself.
        let com_glue = glue_addresses(
            &response,
            &ns_records,
            53,
            &name("com."),
            &name("example.com."),
        );
        assert!(com_glue.is_empty());
        // The unrelated record is never returned, even from the root.
        assert!(
            root_glue
                .iter()
                .all(|address| address.to_string() != "203.0.113.7:53")
        );
    }

    #[test]
    fn ordered_servers_prefers_the_configured_family() {
        let v4: SocketAddr = "192.0.2.1:53".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:53".parse().unwrap();
        let ordered = ordered_servers(&[v6, v4], false);
        assert!(ordered[0].is_ipv4());
        assert!(ordered[1].is_ipv6());
        let ordered = ordered_servers(&[v4, v6], true);
        assert!(ordered[0].is_ipv6());
        assert!(ordered[1].is_ipv4());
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

    #[test]
    fn build_query_requests_dnssec_and_clears_cd() {
        let secure = build_query(&name("example.com."), RecordType::A, true, None, false);
        assert!(secure.edns.as_ref().unwrap().flags().dnssec_ok);
        assert!(
            !secure.metadata.checking_disabled,
            "we do the checking ourselves"
        );
        let plain = build_query(&name("example.com."), RecordType::A, false, None, false);
        assert!(!plain.edns.as_ref().unwrap().flags().dnssec_ok);
    }

    #[test]
    fn validation_query_budget_is_enforced() {
        let state = ResolveState::new(true, true, 0);
        assert!(state.validation());
        for _ in 0..MAX_VALIDATION_QUERIES {
            state.charge().unwrap();
        }
        assert!(state.charge().is_err(), "budget must be capped");

        let unlimited = ResolveState::new(false, false, 0);
        assert!(!unlimited.validation());
        for _ in 0..MAX_VALIDATION_QUERIES + 10 {
            unlimited.charge().unwrap();
        }
    }

    #[test]
    fn config_trust_anchors_apply_to_their_zone() {
        let config = RecursionConfig {
            trust_anchors: vec!["example.com. IN DS 12345 13 2 AB".into()],
            ..RecursionConfig::default()
        };
        let recursor = Recursor::new(&config).unwrap();
        assert!(recursor.dnssec_validation());
        assert!(
            recursor
                .trust_anchors()
                .contains_key(&hickory_proto::rr::LowerName::new(&name("example.com.")))
        );
        assert!(
            !recursor
                .trust_anchors()
                .contains_key(&hickory_proto::rr::LowerName::new(&Name::root()))
        );

        // The test/tooling constructor never validates and has no anchors.
        let plain = Recursor::from_servers(
            vec!["127.0.0.1:53".parse().unwrap()],
            Duration::from_millis(10),
            0,
            false,
        )
        .unwrap();
        assert!(!plain.dnssec_validation());
        assert!(plain.trust_anchors().is_empty());
    }

    #[test]
    fn add_trust_anchor_merges_into_existing_set() {
        let mut recursor = Recursor::new(&RecursionConfig::default()).unwrap();
        let root = hickory_proto::rr::LowerName::new(&Name::root());
        let before = recursor.trust_anchors()[&root].len();
        recursor.add_trust_anchor(
            &Name::root(),
            vec![DS::new(
                1,
                Algorithm::from_u8(8),
                DigestType::SHA256,
                vec![0; 32],
            )],
        );
        assert_eq!(recursor.trust_anchors()[&root].len(), before + 1);
    }
}

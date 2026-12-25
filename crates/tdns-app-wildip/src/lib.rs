//! Wild IP DNS app plugin: `WildIp.App`.
//!
//! A full port of upstream Technitium's WildIpApp (the `tdns-app-example`
//! crate remains a minimal ABI demo with different, data-driven semantics).
//! An APP record at `ip.example.com` answers queries below it with the IP
//! address embedded in the subdomain, sslip.io-style:
//!
//! - dotted or dashed decimal IPv4: `192.168.1.10.ip.example.com`,
//!   `192-168-1-10.ip.example.com`,
//! - compact 8-hex-digit IPv4 label: `c0a8010a.ip.example.com`,
//! - dashed IPv6 label: `2001-db8--1.ip.example.com`,
//! - compact 32-hex-digit IPv6 label.
//!
//! Unparseable subdomains and disallowed networks abstain; a parsed address
//! of the wrong family and non-A/AAAA qtypes get an explicit empty
//! authoritative answer (host NODATA with the zone SOA). The optional APP
//! data `{"allowedNetworks": ["192.168.0.0/16", "::/0"]}` restricts which
//! embedded addresses are answered.
//!
//! One deliberate deviation: upstream tries the IPv6 parse first, which
//! also reads a dashed IPv4 label as IPv6 groups (`192-168-1-10` becomes
//! `192:168:1:10`). This port reads four-group dashed labels as IPv4, per
//! upstream's own README examples.
//!
//! Build with `cargo build -p tdns-app-wildip`; install the resulting
//! shared library in an app folder together with an `app.toml` (see
//! `fixture/`).

use core::net::IpAddr;

use tdns_app_abi::plugin::{App, AppReply, AppRequest, address_record};

fn normalize(name: &str) -> &str {
    name.trim().trim_end_matches('.')
}

fn same_name(left: &str, right: &str) -> bool {
    normalize(left).eq_ignore_ascii_case(normalize(right))
}

/// The part of `qname` below `owner` (both presentation form). Wildcard
/// owners match on the part below the `*.` prefix.
fn subdomain_of(qname: &str, owner: &str) -> Option<String> {
    let qname = normalize(qname);
    let owner = normalize(owner);
    let suffix = owner.strip_prefix("*.").unwrap_or(owner);
    let tail_len = suffix.len() + 1;
    if qname.len() > tail_len && qname[qname.len() - suffix.len()..].eq_ignore_ascii_case(suffix) {
        Some(qname[..qname.len() - tail_len].to_owned())
    } else {
        None
    }
}

fn parse_ipv6_from_subdomain(subdomain: &str) -> Option<IpAddr> {
    for part in subdomain.split('.').filter(|part| !part.is_empty()) {
        if part.contains('-') {
            // Dashed IPv6 text. Four non-empty decimal groups are read as
            // dashed IPv4 instead (see module docs).
            let groups = part.split('-').filter(|group| !group.is_empty()).count();
            if groups != 4
                && let Ok(address) = part.replace('-', ":").parse::<IpAddr>()
                && address.is_ipv6()
            {
                return Some(address);
            }
        }
        if part.len() == 32 && part.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            let mut text = String::with_capacity(39);
            for (index, chunk) in part.as_bytes().chunks(4).enumerate() {
                let _ = index;
                if !text.is_empty() {
                    text.push(':');
                }
                text.push_str(core::str::from_utf8(chunk).ok()?);
            }
            if let Ok(address) = text.parse::<IpAddr>()
                && address.is_ipv6()
            {
                return Some(address);
            }
        }
    }
    None
}

fn parse_ipv4_from_subdomain(subdomain: &str) -> Option<IpAddr> {
    let parts: Vec<&str> = subdomain
        .split(['.', '-'])
        .filter(|part| !part.is_empty())
        .collect();
    let mut octets = [0u8; 4];
    let mut count = 0;
    for part in &parts {
        if count == 4 {
            break;
        }
        if let Ok(octet) = part.parse::<u8>() {
            octets[count] = octet;
            count += 1;
        }
    }
    if count == 4 {
        return Some(IpAddr::V4(octets.into()));
    }
    // Compact 8-hex-digit IPv4 label.
    for part in subdomain.split('.').filter(|part| !part.is_empty()) {
        if part.len() == 8
            && let Ok(value) = u32::from_str_radix(part, 16)
        {
            return Some(IpAddr::V4(value.to_be_bytes().into()));
        }
    }
    None
}

fn parse_embedded_address(subdomain: &str) -> Option<IpAddr> {
    parse_ipv6_from_subdomain(subdomain).or_else(|| parse_ipv4_from_subdomain(subdomain))
}

fn networks_allow(data: &str, address: IpAddr) -> Option<bool> {
    if data.trim().is_empty() {
        return Some(true);
    }
    let value: serde_json::Value = serde_json::from_str(data).ok()?;
    let entries = value.get("allowedNetworks")?.as_array()?;
    let mut any_parseable = false;
    for entry in entries {
        let Some(text) = entry.as_str() else { continue };
        let network = match text.trim().parse::<ipnet::IpNet>() {
            Ok(network) => network,
            Err(_) => match text.trim().parse::<IpAddr>() {
                Ok(ip) => ipnet::IpNet::from(ip),
                Err(_) => continue,
            },
        };
        any_parseable = true;
        let matches = match (network.addr(), address) {
            (IpAddr::V4(net_addr), IpAddr::V4(addr)) => {
                ipnet::Ipv4Net::new(net_addr, network.prefix_len())
                    .is_ok_and(|net| net.contains(&addr))
            }
            (IpAddr::V6(net_addr), IpAddr::V6(addr)) => {
                ipnet::Ipv6Net::new(net_addr, network.prefix_len())
                    .is_ok_and(|net| net.contains(&addr))
            }
            _ => false,
        };
        if matches {
            return Some(true);
        }
    }
    // A present but fully unparseable list restricts nothing (the entries
    // are operator typos; upstream would fail the query outright).
    Some(!any_parseable)
}

#[derive(Debug)]
struct WildIp;

impl App for WildIp {
    const NAME: &'static str = "Wild IP";
    const CLASS_PATH: &'static str = "WildIp.App";
    const DESCRIPTION: &'static str = "Returns the IP address that was embedded in the subdomain name for A and AAAA queries, including compact hexadecimal IPv4 labels. It works similar to sslip.io.";
    const VERSION: &'static str = "9.0";

    fn new(_config: &str) -> Result<Self, String> {
        // No global configuration; allowedNetworks is per APP record.
        Ok(Self)
    }

    fn process_app_record(&self, request: &AppRequest) -> Option<AppReply> {
        // Upstream falls through for queries at the APP record itself.
        if same_name(&request.qname, &request.app_record_name) {
            return None;
        }
        if !matches!(request.qtype, 1 | 28) {
            return Some(AppReply::authoritative());
        }
        let subdomain = subdomain_of(&request.qname, &request.app_record_name)?;
        let address = parse_embedded_address(&subdomain)?;
        if !networks_allow(&request.app_data, address)? {
            return None;
        }
        let family_matches = matches!(
            (request.qtype, address),
            (1, IpAddr::V4(_)) | (28, IpAddr::V6(_))
        );
        if !family_matches {
            return Some(AppReply::authoritative());
        }
        let answer = address_record(&request.qname, request.app_record_ttl, address);
        Some(AppReply::authoritative().answer(answer))
    }
}

tdns_app_abi::export_app!(WildIp);

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::{Ipv4Addr, Ipv6Addr};

    fn request(qname: &str, qtype: u16, owner: &str, data: &str) -> AppRequest {
        AppRequest {
            qname: qname.to_owned(),
            qtype,
            app_record_name: owner.to_owned(),
            app_record_ttl: 60,
            app_data: data.to_owned(),
            ..AppRequest::default()
        }
    }

    const OWNER: &str = "ip.example.com";

    #[test]
    fn parses_dotted_dashed_and_hex_ipv4() {
        for qname in [
            "192.168.1.10.ip.example.com",
            "192-168-1-10.ip.example.com",
            "c0a8010a.ip.example.com",
            "web.c0a8010a.ip.example.com",
        ] {
            let app = WildIp::new("").unwrap();
            let reply = app
                .process_app_record(&request(qname, 1, OWNER, ""))
                .unwrap_or_else(|| panic!("{qname}"));
            assert_eq!(reply.answers.len(), 1, "{qname}");
            assert_eq!(reply.answers[0].record_type, 1);
            assert_eq!(
                reply.answers[0].rdata,
                Ipv4Addr::new(192, 168, 1, 10).octets().to_vec()
            );
        }
    }

    #[test]
    fn parses_dashed_and_compact_ipv6() {
        let expected = Ipv6Addr::from([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        for qname in [
            "2001-db8--1.ip.example.com",
            "2001-0db8-0000-0000-0000-0000-0000-0001.ip.example.com",
            "20010db8000000000000000000000001.ip.example.com",
        ] {
            let app = WildIp::new("").unwrap();
            let reply = app
                .process_app_record(&request(qname, 28, OWNER, ""))
                .unwrap_or_else(|| panic!("{qname}"));
            assert_eq!(reply.answers.len(), 1, "{qname}");
            assert_eq!(reply.answers[0].record_type, 28);
            assert_eq!(reply.answers[0].rdata, expected.octets().to_vec());
        }
    }

    #[test]
    fn unparseable_and_owner_queries_abstain() {
        let app = WildIp::new("").unwrap();
        assert!(
            app.process_app_record(&request("hello.ip.example.com", 1, OWNER, ""))
                .is_none()
        );
        assert!(
            app.process_app_record(&request("ip.example.com.", 1, OWNER, ""))
                .is_none()
        );
    }

    #[test]
    fn family_mismatch_and_other_qtypes_are_explicit_empty() {
        let app = WildIp::new("").unwrap();
        // IPv6 embedded, A asked.
        let reply = app
            .process_app_record(&request("2001-db8--1.ip.example.com", 1, OWNER, ""))
            .expect("explicit empty");
        assert!(reply.authoritative);
        assert!(reply.answers.is_empty());
        // TXT asked.
        let reply = app
            .process_app_record(&request("192.168.1.10.ip.example.com", 16, OWNER, ""))
            .expect("explicit empty");
        assert!(reply.answers.is_empty());
    }

    #[test]
    fn allowed_networks_restrict_embedded_addresses() {
        let app = WildIp::new("").unwrap();
        let data = r#"{"allowedNetworks":["192.168.0.0/16"]}"#;
        assert!(
            app.process_app_record(&request("192.168.1.10.ip.example.com", 1, OWNER, data))
                .is_some()
        );
        assert!(
            app.process_app_record(&request("10.0.0.1.ip.example.com", 1, OWNER, data))
                .is_none()
        );
        // Wildcard owner works too.
        assert!(
            app.process_app_record(&request(
                "192.168.1.10.ip.example.com",
                1,
                "*.ip.example.com",
                ""
            ))
            .is_some()
        );
    }
}

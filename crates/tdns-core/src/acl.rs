//! Network ACLs used for recursion and zone-transfer policy.

use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Allow,
    Deny,
}

#[derive(Debug, Clone)]
struct Rule {
    action: Action,
    network: IpNet,
}

/// An ordered allow/deny list. The first matching rule wins; unmatched
/// addresses are denied.
#[derive(Debug, Clone, Default)]
pub struct NetworkAcl {
    rules: Vec<Rule>,
}

impl NetworkAcl {
    /// Parse entries such as `192.168.0.0/16`, `10.0.0.5`, `!10.0.0.0/8`.
    /// A leading `!` denies. Bare IPs are treated as host prefixes.
    pub fn parse(entries: &[String]) -> Result<Self> {
        let mut rules = Vec::with_capacity(entries.len());
        for entry in entries {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let (action, network) = match entry.strip_prefix('!') {
                Some(rest) => (Action::Deny, rest.trim()),
                None => (Action::Allow, entry),
            };
            let network: IpNet = if network.contains('/') {
                network
                    .parse()
                    .map_err(|err| Error::Config(format!("invalid network {network:?}: {err}")))?
            } else {
                let ip: IpAddr = network
                    .parse()
                    .map_err(|err| Error::Config(format!("invalid address {network:?}: {err}")))?;
                IpNet::from(ip)
            };
            rules.push(Rule { action, network });
        }
        Ok(Self { rules })
    }

    pub fn is_allowed(&self, address: IpAddr) -> bool {
        for rule in &self.rules {
            if rule.network.contains(&address) {
                return rule.action == Action::Allow;
            }
        }
        false
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }
}

/// True for loopback, RFC 1918, link-local, CGNAT, ULA and other
/// non-globally-routable addresses.
pub fn is_private_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]) // CGNAT
                || v4.octets()[0] == 198 && (v4.octets()[1] == 18 || v4.octets()[1] == 19)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                // IPv4-mapped addresses follow the IPv4 rules.
                || v6
                    .to_ipv4_mapped()
                    .map(|v4| is_private_address(IpAddr::V4(v4)))
                    .unwrap_or(false)
        }
    }
}

/// Serialized form of an ACL, used in API payloads.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AclConfig {
    pub entries: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acl(entries: &[&str]) -> NetworkAcl {
        NetworkAcl::parse(&entries.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn first_match_wins() {
        let acl = acl(&["192.168.1.5", "!192.168.1.0/24", "192.168.0.0/16"]);
        assert!(acl.is_allowed("192.168.2.1".parse().unwrap()));
        assert!(!acl.is_allowed("192.168.1.1".parse().unwrap()));
        assert!(acl.is_allowed("192.168.1.5".parse().unwrap()));
        assert!(!acl.is_allowed("10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn defaults_to_deny() {
        assert!(!NetworkAcl::default().is_allowed("127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn ipv6_and_host_entries() {
        let acl = acl(&["::1", "!fd00:dead::/32", "fd00::/8"]);
        assert!(acl.is_allowed("::1".parse().unwrap()));
        assert!(acl.is_allowed("fd00::1".parse().unwrap()));
        assert!(!acl.is_allowed("fd00:dead::1".parse().unwrap()));
    }

    #[test]
    fn rejects_garbage() {
        assert!(NetworkAcl::parse(&["not-an-ip".to_string()]).is_err());
        assert!(NetworkAcl::parse(&["10.0.0.0/99".to_string()]).is_err());
    }

    #[test]
    fn private_address_detection() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
        ] {
            assert!(
                is_private_address(ip.parse().unwrap()),
                "{ip} should be private"
            );
        }
        for ip in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            assert!(
                !is_private_address(ip.parse().unwrap()),
                "{ip} should be public"
            );
        }
    }
}

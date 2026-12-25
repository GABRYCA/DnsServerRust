//! What Is My Dns DNS app plugin: `WhatIsMyDns.App`.
//!
//! A port of upstream Technitium's WhatIsMyDnsApp. An APP record answers
//! A queries with the client's IPv4 address, AAAA queries with its IPv6
//! address, and TXT queries with the address as text — the classic
//! "what is my IP" pages over DNS. The APP record data is unused.
//!
//! Upstream only answers when the qname equals the APP owner or the owner
//! is a wildcard; this port keeps that rule (an ancestor APP record does
//! not claim deeper names).
//!
//! Build with `cargo build -p tdns-app-whatismydns`; install the resulting
//! shared library in an app folder together with an `app.toml` (see
//! `fixture/`).

use core::net::IpAddr;

use tdns_app_abi::plugin::{App, AppReply, AppRequest, address_record};

fn same_name(left: &str, right: &str) -> bool {
    left.trim_end_matches('.')
        .eq_ignore_ascii_case(right.trim_end_matches('.'))
}

#[derive(Debug)]
struct WhatIsMyDns;

impl App for WhatIsMyDns {
    const NAME: &'static str = "What Is My Dns";
    const CLASS_PATH: &'static str = "WhatIsMyDns.App";
    const DESCRIPTION: &'static str =
        "Returns the IP address of the user's DNS Server for A, AAAA, and TXT queries.";
    const VERSION: &'static str = "1.0";

    fn new(_config: &str) -> Result<Self, String> {
        // No configuration; the APP record data is unused.
        Ok(Self)
    }

    fn process_app_record(&self, request: &AppRequest) -> Option<AppReply> {
        let owner = request.app_record_name.trim_end_matches('.');
        if !same_name(&request.qname, owner) && !owner.starts_with('*') {
            return None;
        }
        let client: IpAddr = request.client_ip.trim().parse().ok()?;
        let answer = match (request.qtype, client) {
            (1, IpAddr::V4(_)) | (28, IpAddr::V6(_)) => {
                address_record(&request.qname, request.app_record_ttl, client)
            }
            (16, _) => tdns_app_abi::plugin::AppRecord::txt(
                &request.qname,
                request.app_record_ttl,
                &client.to_string(),
            ),
            _ => return None,
        };
        Some(AppReply::authoritative().answer(answer))
    }
}

tdns_app_abi::export_app!(WhatIsMyDns);

#[cfg(test)]
mod tests {
    use super::*;
    use tdns_app_abi::plugin::AppRecord;

    fn request(qname: &str, qtype: u16, owner: &str, client_ip: &str) -> AppRequest {
        AppRequest {
            qname: qname.to_owned(),
            qtype,
            client_ip: client_ip.to_owned(),
            app_record_name: owner.to_owned(),
            app_record_ttl: 120,
            ..AppRequest::default()
        }
    }

    #[test]
    fn answers_client_addresses_at_the_owner() {
        let app = WhatIsMyDns::new("").unwrap();

        let reply = app
            .process_app_record(&request(
                "myip.example.com.",
                1,
                "myip.example.com.",
                "192.0.2.5",
            ))
            .expect("A reply");
        assert_eq!(reply.answers.len(), 1);
        assert_eq!(reply.answers[0].record_type, 1);
        assert_eq!(reply.answers[0].ttl, 120);
        assert_eq!(
            reply.answers[0].rdata,
            AppRecord::a("x", 0, "192.0.2.5".parse().unwrap()).rdata
        );

        let reply = app
            .process_app_record(&request(
                "myip.example.com.",
                28,
                "myip.example.com.",
                "2001:db8::5",
            ))
            .expect("AAAA reply");
        assert_eq!(reply.answers[0].record_type, 28);

        let reply = app
            .process_app_record(&request(
                "myip.example.com.",
                16,
                "myip.example.com.",
                "192.0.2.5",
            ))
            .expect("TXT reply");
        assert_eq!(reply.answers[0].record_type, 16);
        assert_eq!(
            reply.answers[0].rdata,
            AppRecord::txt("x", 0, "192.0.2.5").rdata
        );
    }

    #[test]
    fn abstains_for_family_mismatch_other_types_and_deeper_names() {
        let app = WhatIsMyDns::new("").unwrap();
        // IPv6 client asking A (and vice versa).
        assert!(
            app.process_app_record(&request(
                "myip.example.com.",
                1,
                "myip.example.com.",
                "2001:db8::5"
            ))
            .is_none()
        );
        assert!(
            app.process_app_record(&request(
                "myip.example.com.",
                28,
                "myip.example.com.",
                "192.0.2.5"
            ))
            .is_none()
        );
        // Unsupported qtype.
        assert!(
            app.process_app_record(&request(
                "myip.example.com.",
                15,
                "myip.example.com.",
                "192.0.2.5"
            ))
            .is_none()
        );
        // Ancestor APP at a non-wildcard owner does not claim deeper names.
        assert!(
            app.process_app_record(&request(
                "sub.myip.example.com.",
                1,
                "myip.example.com.",
                "192.0.2.5"
            ))
            .is_none()
        );
        // Wildcard owners claim the names below them.
        assert!(
            app.process_app_record(&request(
                "sub.myip.example.com.",
                1,
                "*.myip.example.com.",
                "192.0.2.5"
            ))
            .is_some()
        );
    }
}

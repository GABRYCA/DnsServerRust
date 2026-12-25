//! Auto PTR DNS app plugin: `AutoPtr.App`.
//!
//! A port of upstream Technitium's AutoPtrApp. An APP record in a reverse
//! zone (for example at `168.192.in-addr.arpa`) answers PTR queries below it
//! by parsing the IP address out of the reverse qname and formatting it with
//! the JSON template carried in the APP record data:
//!
//! ```json
//! {"prefix": "", "suffix": ".example.com", "ipSeparator": "-"}
//! ```
//!
//! A PTR query for `1.0.168.192.in-addr.arpa` then answers
//! `192-168-0-1.example.com`. Non-PTR queries get an explicit empty
//! authoritative answer, which the host turns into NODATA with the zone SOA.
//! Invalid templates or unparseable reverse names abstain (the host falls
//! back to normal zone behaviour), exactly like upstream returning `null`.
//!
//! Build with `cargo build -p tdns-app-autoptr`; install the resulting
//! shared library in an app folder together with an `app.toml` (see
//! `fixture/`).

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::fmt::Write as _;

use tdns_app_abi::plugin::{App, AppRecord, AppReply, AppRequest};

/// Per-record JSON template from the APP record data.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Template {
    prefix: String,
    suffix: String,
    ip_separator: String,
}

fn template_field(
    object: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<String> {
    match object.get(key) {
        None | Some(serde_json::Value::Null) => Some(String::new()),
        Some(serde_json::Value::String(value)) => Some(value.clone()),
        Some(_) => None,
    }
}

fn parse_template(data: &str) -> Option<Template> {
    let value: serde_json::Value = serde_json::from_str(data).ok()?;
    let object = value.as_object()?;
    Some(Template {
        prefix: template_field(object, "prefix")?,
        suffix: template_field(object, "suffix")?,
        ip_separator: template_field(object, "ipSeparator")?,
    })
}

/// Parse an IPv4 (`a.b.c.d.in-addr.arpa`) or IPv6 (32 nibbles under
/// `ip6.arpa`) reverse name, mirroring upstream's `TryParseReverseDomain`.
fn parse_reverse_domain(qname: &str) -> Option<IpAddr> {
    let name = qname.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(rest) = name.strip_suffix(".in-addr.arpa") {
        let octets: Vec<&str> = rest.split('.').collect();
        if octets.len() != 4 {
            return None;
        }
        let mut parsed = [0u8; 4];
        for (index, label) in octets.iter().enumerate() {
            if label.is_empty() || !label.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            parsed[3 - index] = label.parse().ok()?;
        }
        return Some(IpAddr::V4(Ipv4Addr::from(parsed)));
    }
    if let Some(rest) = name.strip_suffix(".ip6.arpa") {
        let labels: Vec<&str> = rest.split('.').collect();
        if labels.len() != 32 {
            return None;
        }
        let mut nibbles = [0u8; 32];
        for (index, label) in labels.iter().enumerate() {
            let bytes = label.as_bytes();
            if bytes.len() != 1 {
                return None;
            }
            nibbles[31 - index] = (bytes[0] as char).to_digit(16)? as u8;
        }
        let mut octets = [0u8; 16];
        for index in 0..16 {
            octets[index] = (nibbles[2 * index] << 4) | nibbles[2 * index + 1];
        }
        return Some(IpAddr::V6(Ipv6Addr::from(octets)));
    }
    None
}

fn format_domain(address: IpAddr, template: &Template) -> String {
    let mut domain = template.prefix.clone();
    match address {
        IpAddr::V4(address) => {
            for (index, octet) in address.octets().iter().enumerate() {
                if index > 0 {
                    domain.push_str(&template.ip_separator);
                }
                let _ = write!(domain, "{octet}");
            }
        }
        IpAddr::V6(address) => {
            let octets = address.octets();
            for index in (0..16).step_by(2) {
                if index > 0 {
                    domain.push_str(&template.ip_separator);
                }
                let _ = write!(domain, "{:02x}{:02x}", octets[index], octets[index + 1]);
            }
        }
    }
    domain.push_str(&template.suffix);
    domain
}

fn same_name(left: &str, right: &str) -> bool {
    left.trim_end_matches('.')
        .eq_ignore_ascii_case(right.trim_end_matches('.'))
}

#[derive(Debug)]
struct AutoPtr;

impl App for AutoPtr {
    const NAME: &'static str = "Auto PTR";
    const CLASS_PATH: &'static str = "AutoPtr.App";
    const DESCRIPTION: &'static str =
        "Returns automatically generated response for a PTR request for both IPv4 and IPv6.";
    const VERSION: &'static str = "1.0";

    fn new(_config: &str) -> Result<Self, String> {
        // No global configuration: the template is per APP record.
        Ok(Self)
    }

    fn process_app_record(&self, request: &AppRequest) -> Option<AppReply> {
        // Upstream falls through for queries at the APP record itself.
        if same_name(&request.qname, &request.app_record_name) {
            return None;
        }
        if request.qtype != 12 {
            // Explicit empty authoritative answer: the host answers NODATA
            // with the zone SOA.
            return Some(AppReply::authoritative());
        }
        let address = parse_reverse_domain(&request.qname)?;
        let template = parse_template(&request.app_data)?;
        let domain = format_domain(address, &template);
        let answer = AppRecord::ptr(&request.qname, request.app_record_ttl, &domain).ok()?;
        Some(AppReply::authoritative().answer(answer))
    }
}

tdns_app_abi::export_app!(AutoPtr);

#[cfg(test)]
mod tests {
    use super::*;

    fn request(qname: &str, qtype: u16, owner: &str, data: &str) -> AppRequest {
        AppRequest {
            qname: qname.to_owned(),
            qtype,
            app_record_name: owner.to_owned(),
            app_record_ttl: 300,
            app_data: data.to_owned(),
            ..AppRequest::default()
        }
    }

    const TEMPLATE: &str = r#"{"prefix":"","suffix":".example.com","ipSeparator":"-"}"#;

    #[test]
    fn parses_ipv4_reverse_names() {
        assert_eq!(
            parse_reverse_domain("1.0.168.192.in-addr.arpa"),
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)))
        );
        assert_eq!(
            parse_reverse_domain("1.0.168.192.IN-ADDR.ARPA."),
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)))
        );
    }

    #[test]
    fn parses_ipv6_reverse_names() {
        // Reverse of 2001:db8::1: 32 nibbles, least significant first.
        let qname = format!("1{}.8.b.d.0.1.0.0.2.ip6.arpa", ".0".repeat(23));
        assert_eq!(
            parse_reverse_domain(&qname),
            Some(IpAddr::V6(Ipv6Addr::from([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
            ])))
        );
    }

    #[test]
    fn rejects_malformed_reverse_names() {
        for name in [
            "host.example.com",
            "1.2.3.in-addr.arpa",
            "999.0.168.192.in-addr.arpa",
            "a.b.c.d.e.in-addr.arpa",
            "zz.ip6.arpa",
            "in-addr.arpa",
        ] {
            assert_eq!(parse_reverse_domain(name), None, "{name}");
        }
    }

    #[test]
    fn formats_domains_from_templates() {
        let template = Template {
            prefix: String::new(),
            suffix: ".example.com".to_owned(),
            ip_separator: "-".to_owned(),
        };
        assert_eq!(
            format_domain(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)), &template),
            "192-168-0-1.example.com"
        );
        let template = Template {
            prefix: "v6-".to_owned(),
            suffix: ".ip6.example.org".to_owned(),
            ip_separator: "-".to_owned(),
        };
        assert_eq!(
            format_domain(
                IpAddr::V6(Ipv6Addr::from([
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
                ])),
                &template
            ),
            "v6-2001-0db8-0000-0000-0000-0000-0000-0001.ip6.example.org"
        );
    }

    #[test]
    fn template_defaults_missing_and_null_fields() {
        let template = parse_template(r#"{"suffix":".example.com"}"#).unwrap();
        assert_eq!(template.prefix, "");
        assert_eq!(template.ip_separator, "");
        let template = parse_template(r#"{"prefix":null,"ipSeparator":null}"#).unwrap();
        assert_eq!(template, Template::default());
        assert_eq!(parse_template("not json"), None);
        assert_eq!(parse_template(r#"{"prefix":42}"#), None);
        assert_eq!(parse_template(r#"["x"]"#), None);
        assert_eq!(parse_template(""), None);
    }

    #[test]
    fn answers_ptr_below_the_owner() {
        let app = AutoPtr::new("").unwrap();
        let reply = app
            .process_app_record(&request(
                "1.0.168.192.in-addr.arpa",
                12,
                "168.192.in-addr.arpa",
                TEMPLATE,
            ))
            .expect("reply");
        assert!(reply.authoritative);
        assert_eq!(reply.answers.len(), 1);
        let answer = &reply.answers[0];
        assert_eq!(answer.record_type, 12);
        assert_eq!(answer.ttl, 300);
        // Wire form of 192-168-0-1.example.com.
        let mut expected = vec![11u8];
        expected.extend_from_slice(b"192-168-0-1");
        expected.push(7);
        expected.extend_from_slice(b"example");
        expected.push(3);
        expected.extend_from_slice(b"com");
        expected.push(0);
        assert_eq!(answer.rdata, expected);
    }

    #[test]
    fn non_ptr_is_explicit_empty_and_owner_falls_through() {
        let app = AutoPtr::new("").unwrap();
        let reply = app
            .process_app_record(&request(
                "1.0.168.192.in-addr.arpa",
                1,
                "168.192.in-addr.arpa",
                TEMPLATE,
            ))
            .expect("reply");
        assert!(reply.authoritative);
        assert!(reply.answers.is_empty());

        // At the APP owner itself upstream abstains.
        assert!(
            app.process_app_record(&request(
                "168.192.in-addr.arpa.",
                12,
                "168.192.in-addr.arpa",
                TEMPLATE,
            ))
            .is_none()
        );
        // Unparseable reverse names and bad templates abstain.
        assert!(
            app.process_app_record(&request("host.example.com", 12, "example.com", TEMPLATE,))
                .is_none()
        );
        assert!(
            app.process_app_record(&request(
                "1.0.168.192.in-addr.arpa",
                12,
                "168.192.in-addr.arpa",
                "junk",
            ))
            .is_none()
        );
    }
}

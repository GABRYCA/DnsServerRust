//! NO DATA DNS app plugin: `NoData.App`.
//!
//! A port of upstream Technitium's NoDataApp. An APP record in a conditional
//! forwarder zone carries `{"blockedTypes": ["A", "AAAA", "ANY"]}`; queries
//! for a blocked type (or ANY) get an empty NOERROR answer stamped by the
//! host instead of being forwarded upstream, so unwanted record types never
//! leave the server.
//!
//! Upstream only answers when the qname equals the APP owner or the owner
//! is a wildcard, matching its other APP apps. Unknown type names or a
//! malformed template abstain (fall through to the upstreams) instead of
//! failing the query.
//!
//! Build with `cargo build -p tdns-app-nodata`; install the resulting
//! shared library in an app folder together with an `app.toml` (see
//! `fixture/`).

use tdns_app_abi::plugin::{App, AppReply, AppRequest};

fn same_name(left: &str, right: &str) -> bool {
    left.trim_end_matches('.')
        .eq_ignore_ascii_case(right.trim_end_matches('.'))
}

/// Map an upstream `DnsResourceRecordType` name (case-insensitive) or a
/// numeric string to its type code.
fn parse_record_type(value: &str) -> Option<u16> {
    let value = value.trim();
    if let Ok(code) = value.parse::<u16>() {
        return Some(code);
    }
    Some(match value.to_ascii_uppercase().as_str() {
        "A" => 1,
        "NS" => 2,
        "MD" => 3,
        "MF" => 4,
        "CNAME" => 5,
        "SOA" => 6,
        "MB" => 7,
        "MG" => 8,
        "MR" => 9,
        "NULL" => 10,
        "WKS" => 11,
        "PTR" => 12,
        "HINFO" => 13,
        "MINFO" => 14,
        "MX" => 15,
        "TXT" => 16,
        "AAAA" => 28,
        "SRV" => 33,
        "ANY" => 255,
        _ => return None,
    })
}

fn blocked_types(data: &str) -> Option<Vec<u16>> {
    let value: serde_json::Value = serde_json::from_str(data).ok()?;
    let list = value.get("blockedTypes")?.as_array()?;
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        out.push(parse_record_type(item.as_str()?)?);
    }
    Some(out)
}

#[derive(Debug)]
struct NoData;

impl App for NoData {
    const NAME: &'static str = "NO DATA";
    const CLASS_PATH: &'static str = "NoData.App";
    const DESCRIPTION: &'static str = "Returns a NO DATA response for requests that query for the blocked resource record types in Conditional Forwarder zones.";
    const VERSION: &'static str = "1.0";

    fn new(_config: &str) -> Result<Self, String> {
        // No global configuration; the blocked types are per APP record.
        Ok(Self)
    }

    fn process_app_record(&self, request: &AppRequest) -> Option<AppReply> {
        let owner = request.app_record_name.trim_end_matches('.');
        if !same_name(&request.qname, owner) && !owner.starts_with('*') {
            return None;
        }
        let blocked = blocked_types(&request.app_data)?;
        if blocked
            .iter()
            .any(|code| *code == request.qtype || *code == 255)
        {
            // Upstream stamps this datagram non-authoritative; the host
            // turns the explicit empty answer into NODATA (authoritative
            // zones) or returns it as-is (forwarder zones).
            Some(AppReply::noerror())
        } else {
            None
        }
    }
}

tdns_app_abi::export_app!(NoData);

#[cfg(test)]
mod tests {
    use super::*;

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

    const DATA: &str = r#"{"blockedTypes":["A","AAAA","ANY"]}"#;

    #[test]
    fn blocks_configured_types_and_any() {
        let app = NoData::new("").unwrap();
        for qtype in [1u16, 28, 15] {
            let reply = app
                .process_app_record(&request(
                    "app.example.com.",
                    qtype,
                    "app.example.com.",
                    DATA,
                ))
                .expect("blocked");
            assert_eq!(reply.rcode, 0);
            assert!(!reply.authoritative);
            assert!(reply.answers.is_empty());
        }
        // Not blocked: TXT with only A blocked.
        assert!(
            app.process_app_record(&request(
                "app.example.com.",
                16,
                "app.example.com.",
                r#"{"blockedTypes":["A"]}"#
            ))
            .is_none()
        );
        assert!(
            app.process_app_record(&request(
                "app.example.com.",
                16,
                "app.example.com.",
                r#"{"blockedTypes":["TXT"]}"#
            ))
            .is_some()
        );
    }

    #[test]
    fn owner_rule_and_bad_templates_abstain() {
        let app = NoData::new("").unwrap();
        // Deeper name under a non-wildcard owner: abstain.
        assert!(
            app.process_app_record(&request(
                "sub.app.example.com.",
                1,
                "app.example.com.",
                DATA
            ))
            .is_none()
        );
        // Wildcard owners claim deeper names.
        assert!(
            app.process_app_record(&request(
                "sub.app.example.com.",
                1,
                "*.app.example.com.",
                DATA
            ))
            .is_some()
        );
        // Malformed template, missing property, unknown type name: abstain.
        for data in [
            "junk",
            "{}",
            r#"{"blockedTypes":["NOPE"]}"#,
            r#"{"blockedTypes":"A"}"#,
        ] {
            assert!(
                app.process_app_record(&request("app.example.com.", 1, "app.example.com.", data))
                    .is_none(),
                "{data}"
            );
        }
    }
}

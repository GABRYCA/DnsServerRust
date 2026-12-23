//! Example DNS app plugin: "Wild IP".
//!
//! Demonstrates the plugin side of [`tdns_app_abi`]: an APP record whose data
//! is an IP address (or an app-level default) answers A/AAAA queries for the
//! APP record's owner and every name below it.
//!
//! Build with `cargo build -p tdns-app-example`; the resulting shared library
//! (`tdns_app_example.dll` / `libtdns_app_example.so`) is installed in an app
//! folder together with an `app.toml` (see `fixture/`).

use core::net::IpAddr;

use tdns_app_abi::plugin::{App, AppReply, AppRequest, ControllerAction, address_record};

/// Configuration: `ip=192.0.2.1;ttl=60` (`ip` may also be given alone).
#[derive(Debug)]
struct WildIp {
    default_ip: Option<IpAddr>,
    ttl: u32,
}

impl App for WildIp {
    const NAME: &'static str = "Wild IP";
    const CLASS_PATH: &'static str = "WildIp.App";
    const DESCRIPTION: &'static str = "Answers A/AAAA for APP records whose data is an IP address.";
    const VERSION: &'static str = "1.0";

    fn new(config: &str) -> Result<Self, String> {
        let mut app = Self {
            default_ip: None,
            ttl: 60,
        };
        for part in config.split(';') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (key, value) = match part.split_once('=') {
                Some((key, value)) => (key.trim(), value.trim()),
                None => ("ip", part),
            };
            match key.to_ascii_lowercase().as_str() {
                "ip" => {
                    app.default_ip = Some(
                        value
                            .parse()
                            .map_err(|error| format!("invalid IP address {value:?}: {error}"))?,
                    );
                }
                "ttl" => {
                    app.ttl = value
                        .parse()
                        .map_err(|error| format!("invalid TTL {value:?}: {error}"))?;
                }
                other => return Err(format!("unknown config key {other:?}")),
            }
        }
        Ok(app)
    }

    fn process_app_record(&self, request: &AppRequest) -> Option<AppReply> {
        let address = request
            .app_data
            .trim()
            .parse::<IpAddr>()
            .ok()
            .or(self.default_ip)?;
        let matches = match address {
            IpAddr::V4(_) => matches!(request.qtype, 1 | 255),
            IpAddr::V6(_) => matches!(request.qtype, 28 | 255),
        };
        let mut reply = AppReply::authoritative();
        if matches {
            reply
                .answers
                .push(address_record(&request.qname, self.ttl, address));
        }
        Some(reply)
    }

    fn request_controller(&self, _request: &AppRequest) -> ControllerAction {
        ControllerAction::Allow
    }
}

tdns_app_abi::export_app!(WildIp);

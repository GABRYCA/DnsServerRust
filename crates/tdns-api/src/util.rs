//! Small helpers shared by the route modules.

use tdns_proto::dns::{Name, ResponseCode};

use crate::error::ApiError;

/// Parse a user-supplied domain name, making it fully qualified.
pub(crate) fn parse_name(value: &str) -> Result<Name, ApiError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(ApiError::bad_request("name must not be empty"));
    }
    let fqdn = if trimmed.ends_with('.') {
        trimmed.to_owned()
    } else {
        format!("{trimmed}.")
    };
    Name::from_ascii(&fqdn)
        .map_err(|error| ApiError::bad_request(format!("invalid name {trimmed:?}: {error}")))
}

/// Stable uppercase mnemonic for a response code.
pub(crate) fn rcode_label(rcode: ResponseCode) -> String {
    match rcode {
        ResponseCode::NoError => "NOERROR".into(),
        ResponseCode::FormErr => "FORMERR".into(),
        ResponseCode::ServFail => "SERVFAIL".into(),
        ResponseCode::NXDomain => "NXDOMAIN".into(),
        ResponseCode::NotImp => "NOTIMP".into(),
        ResponseCode::Refused => "REFUSED".into(),
        ResponseCode::BADVERS => "BADVERS".into(),
        other => format!("RCODE{}", u16::from(other)),
    }
}

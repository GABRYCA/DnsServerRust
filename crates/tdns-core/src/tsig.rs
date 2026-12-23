//! Transaction SIGnatures (TSIG, RFC 8945) for zone transfers.
//!
//! The cryptographic work is delegated to `hickory-proto`'s TSIG
//! implementation; this module only wraps it in the shapes the server and the
//! transfer client need:
//!
//! - [`TsigKey`] is a configured key (name, algorithm, secret).
//! - [`sign_request`] / [`verify_request`] authenticate a single request.
//! - [`sign_response`] / [`verify_response`] authenticate a (possibly
//!   multi-message) response, chaining the MACs as RFC 8945 §5.3.1 requires.
//!
//! The HMAC algorithms supported are those of hickory: hmac-sha256 (the default
//! used for configured keys), hmac-sha384 and hmac-sha512.

use std::time::{SystemTime, UNIX_EPOCH};

use hickory_proto::{
    rr::{
        Name, TSigResponseContext, TSigner,
        rdata::tsig::{TSIG, TsigAlgorithm, make_tsig_record},
    },
    serialize::binary::BinEncoder,
};
use tdns_proto::{
    dns::{Message, OpCode},
    name::NameExt,
    wire,
};

use crate::error::{Error, Result};

/// Allowed clock skew between the two ends, in seconds.
const FUDGE: u16 = 300;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Parse a key name from configuration/API text, making it fully qualified.
pub fn parse_key_name(value: &str) -> Result<Name> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(Error::Config("TSIG key name must not be empty".into()));
    }
    let absolute = if trimmed.ends_with('.') {
        trimmed.to_owned()
    } else {
        format!("{trimmed}.")
    };
    Name::from_ascii(&absolute)
        .map_err(|error| Error::Config(format!("invalid TSIG key name {value:?}: {error}")))
}

/// Decode a base64 TSIG secret (standard alphabet, padding optional).
pub fn decode_secret(secret_base64: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    let value = secret_base64.trim();
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(value))
        .map_err(|error| Error::Config(format!("invalid TSIG secret (not base64): {error}")))
}

/// One configured TSIG key.
pub struct TsigKey {
    name: Name,
    algorithm: TsigAlgorithm,
    signer: TSigner,
}

impl std::fmt::Debug for TsigKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the secret.
        formatter
            .debug_struct("TsigKey")
            .field("name", &self.name)
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

impl TsigKey {
    /// Build a key from configuration text. hmac-sha256 is used because the
    /// configuration does not select an algorithm (Technitium's recommended
    /// default).
    pub fn from_config(name: &str, secret_base64: &str) -> Result<Self> {
        let name = parse_key_name(name)?;
        let secret = decode_secret(secret_base64)?;
        if secret.len() < 16 {
            return Err(Error::Config(format!(
                "TSIG key {name}: secret must decode to at least 16 bytes"
            )));
        }
        let algorithm = TsigAlgorithm::HmacSha256;
        let signer = TSigner::new(secret, algorithm.clone(), name.clone(), FUDGE)
            .map_err(|error| Error::Config(format!("invalid TSIG key {name}: {error}")))?;
        Ok(Self {
            name,
            algorithm,
            signer,
        })
    }

    pub fn name(&self) -> &Name {
        &self.name
    }

    pub fn algorithm(&self) -> &TsigAlgorithm {
        &self.algorithm
    }

    /// Whether `value` names this key (canonical, case-insensitive comparison).
    pub fn matches_name(&self, value: &str) -> bool {
        parse_key_name(value)
            .map(|name| name.canonical() == self.name.canonical())
            .unwrap_or(false)
    }
}

/// Sign `message` in place and return the encoded wire form (TSIG appended as
/// the last additional record).
pub fn sign_request(message: &mut Message, key: &TsigKey) -> Result<Vec<u8>> {
    let (signature, _verifier) = key
        .signer
        .sign_message(message, unix_now())
        .map_err(|error| Error::Auth(format!("cannot sign TSIG request: {error}")))?;
    message.set_signature(signature);
    Ok(wire::encode(message)?)
}

/// Verify the TSIG of a received request. Returns the request MAC, to be fed
/// back into [`sign_response`].
pub fn verify_request(bytes: &[u8], key: &TsigKey) -> Result<Vec<u8>> {
    verify(bytes, key, None, true)
}

/// Verify one message of a (possibly chained) TSIG-signed response.
///
/// `previous_mac` is the MAC of the preceding message in the chain (the
/// request MAC for the first response message); `first` is true for the first
/// response message, which uses the full TSIG variables in its MAC.
pub fn verify_response(
    bytes: &[u8],
    key: &TsigKey,
    previous_mac: Option<&[u8]>,
    first: bool,
) -> Result<Vec<u8>> {
    verify(bytes, key, previous_mac, first)
}

fn verify(
    bytes: &[u8],
    key: &TsigKey,
    previous_mac: Option<&[u8]>,
    first: bool,
) -> Result<Vec<u8>> {
    let message = wire::decode(bytes)?;
    let signature = message
        .signature()
        .ok_or_else(|| Error::Auth("TSIG signature is missing".into()))?;
    if signature.name.canonical() != key.name.canonical() {
        return Err(Error::Auth(format!(
            "TSIG key name {} does not match configured key {}",
            signature.name, key.name
        )));
    }
    let now = unix_now();
    let tsig = &signature.data;
    // Check the time window ourselves first: hickory computes
    // `time - fudge`, which underflows (and panics in debug builds) for a
    // hostile TSIG with a tiny time value.
    if tsig.time < u64::from(tsig.fudge) || now.abs_diff(tsig.time) > u64::from(tsig.fudge) {
        return Err(Error::Auth(
            "TSIG time is outside the allowed fudge window".into(),
        ));
    }
    let (mac, _time, range) = key
        .signer
        .verify_message_byte(bytes, previous_mac, first)
        .map_err(|error| Error::Auth(format!("TSIG verification failed: {error}")))?;
    if !range.contains(&now) {
        return Err(Error::Auth(
            "TSIG time is outside the allowed fudge window".into(),
        ));
    }
    Ok(mac)
}

/// Sign a response message and return its wire form.
///
/// `previous_mac` is the request MAC for the first response message, then the
/// MAC of the previously sent message. `first` selects the RFC 8945 MAC
/// computation: full TSIG variables for the first message, only time and fudge
/// for chained ones.
pub fn sign_response(
    message: &mut Message,
    key: &TsigKey,
    previous_mac: &[u8],
    first: bool,
) -> Result<Vec<u8>> {
    let now = unix_now();
    let unsigned = wire::encode(message)?;
    let pre_tsig = TSIG::new(
        key.algorithm.clone(),
        now,
        FUDGE,
        Vec::new(),
        message.metadata.id,
        None,
        Vec::new(),
    );

    // TSIG variables of the to-be-signed buffer, for the two MAC flavours.
    let mut variables = Vec::new();
    if first {
        let mut encoder = BinEncoder::new(&mut variables);
        pre_tsig
            .emit_tsig_for_mac(&mut encoder, &key.name)
            .map_err(|error| Error::Auth(format!("cannot encode TSIG variables: {error}")))?;
    } else {
        variables.extend_from_slice(&((now >> 32) as u16).to_be_bytes());
        variables.extend_from_slice(&(now as u32).to_be_bytes());
        variables.extend_from_slice(&FUDGE.to_be_bytes());
    }

    let mut tbs = Vec::with_capacity(previous_mac.len() + unsigned.len() + variables.len() + 2);
    let mac_len = u16::try_from(previous_mac.len())
        .map_err(|_| Error::Auth("TSIG previous MAC is too long".into()))?;
    tbs.extend_from_slice(&mac_len.to_be_bytes());
    tbs.extend_from_slice(previous_mac);
    tbs.extend_from_slice(&unsigned);
    tbs.extend_from_slice(&variables);

    let mac = key
        .signer
        .sign(&tbs)
        .map_err(|error| Error::Auth(format!("cannot sign TSIG response: {error}")))?;
    message.set_signature(Box::new(make_tsig_record(
        key.name.clone(),
        pre_tsig.set_mac(mac),
    )));
    Ok(wire::encode(message)?)
}

/// Build a NOTAUTH response carrying an unsigned TSIG error stub (BADSIG),
/// as RFC 8945 §5.2 prescribes for a request whose MAC did not verify.
pub fn sign_error_response(response: &mut Message, key: &TsigKey) -> Result<Vec<u8>> {
    let unsigned = wire::encode(response)?;
    let context =
        TSigResponseContext::bad_signature(response.metadata.id, unix_now(), key.signer.clone());
    let signature = context
        .sign(&unsigned)
        .map_err(|error| Error::Auth(format!("cannot build TSIG error response: {error}")))?;
    response.set_signature(signature);
    Ok(wire::encode(response)?)
}

/// The request MAC of a signed message, if any.
pub fn message_mac(message: &Message) -> Option<Vec<u8>> {
    message
        .signature()
        .map(|signature| signature.data.mac.clone())
}

/// The opcode carried by a decoded message (helper for transfer responses).
pub fn transfer_opcode(message: &Message) -> OpCode {
    message.metadata.op_code
}

#[cfg(test)]
mod tests {
    use tdns_proto::{
        dns::{Query, RecordType},
        record as rr,
    };

    use super::*;

    const SECRET: &str = "c29tZS1zdXBlci1zZWNyZXQtc2VjcmV0";

    fn soa() -> tdns_proto::dns::Record {
        rr::soa(
            Name::from_ascii("example.com.").unwrap(),
            300,
            Name::from_ascii("ns1.example.com.").unwrap(),
            Name::from_ascii("hostmaster.example.com.").unwrap(),
            1,
            3600,
            600,
            604800,
            300,
        )
    }

    fn key() -> TsigKey {
        TsigKey::from_config("test-key.", SECRET).unwrap()
    }

    fn question() -> Query {
        Query::query(Name::from_ascii("example.com.").unwrap(), RecordType::SOA)
    }

    #[test]
    fn request_roundtrip_and_tamper() {
        let key = key();
        let mut message = Message::query();
        message.metadata.id = 42;
        message.add_query(question());
        let bytes = sign_request(&mut message, &key).unwrap();
        let mac = verify_request(&bytes, &key).unwrap();
        assert_eq!(Some(mac), message_mac(&message));

        // Flip a byte inside the question section: the MAC must fail.
        let mut tampered = bytes.clone();
        tampered[13] ^= 0xff;
        assert!(verify_request(&tampered, &key).is_err());

        // Another key must not verify the signature.
        let other =
            TsigKey::from_config("other-key.", "YW5vdGhlci1zZWNyZXQtdmFsdWUtMTIzNA==").unwrap();
        assert!(verify_request(&bytes, &other).is_err());

        // An unsigned message is rejected.
        let unsigned = wire::encode(&Message::query()).unwrap();
        assert!(verify_request(&unsigned, &key).is_err());
    }

    #[test]
    fn chained_response_roundtrip() {
        let key = key();
        let mut request = Message::query();
        request.metadata.id = 7;
        request.add_query(question());
        let request_bytes = sign_request(&mut request, &key).unwrap();
        let request_mac = verify_request(&request_bytes, &key).unwrap();

        let mut first = Message::response(7, OpCode::Query);
        first.add_query(question());
        first.metadata.authoritative = true;
        first.add_answer(soa());
        let first_bytes = sign_response(&mut first, &key, &request_mac, true).unwrap();
        let first_mac = verify_response(&first_bytes, &key, Some(&request_mac), true).unwrap();

        let mut second = Message::response(7, OpCode::Query);
        second.add_query(question());
        second.metadata.authoritative = true;
        second.add_answer(soa());
        let second_bytes = sign_response(&mut second, &key, &first_mac, false).unwrap();
        verify_response(&second_bytes, &key, Some(&first_mac), false).unwrap();

        // Re-using the request MAC for the second message fails.
        assert!(verify_response(&second_bytes, &key, Some(&request_mac), false).is_err());
    }

    #[test]
    fn key_names_are_canonicalized() {
        let key = key();
        assert!(key.matches_name("TEST-KEY."));
        assert!(key.matches_name("test-key"));
        assert!(!key.matches_name("other-key."));
        assert!(TsigKey::from_config("short.", "c2hvcnQ=").is_err());
        assert!(TsigKey::from_config("bad.", "not base64!").is_err());
    }
}

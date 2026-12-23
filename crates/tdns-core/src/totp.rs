//! Time-based one-time passwords (RFC 6238) for API two-factor auth.
//!
//! Secrets are 160-bit random values encoded as base32 (the format every
//! authenticator app expects); codes are HMAC-SHA1, 6 digits, 30 s steps, with
//! one step of clock skew accepted in each direction.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use subtle::ConstantTimeEq;

/// Digits in a generated code.
pub const DIGITS: u32 = 6;
/// Length of one time step.
pub const PERIOD_SECS: u64 = 30;
/// Entropy of a generated secret.
pub const SECRET_BYTES: usize = 20;
/// Time steps accepted before and after the current one.
const SKEW_STEPS: u64 = 1;

type HmacSha1 = Hmac<Sha1>;

/// Current Unix time in seconds.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Generate a fresh base32 secret.
pub fn generate_secret() -> String {
    let mut bytes = [0u8; SECRET_BYTES];
    for chunk in bytes.chunks_mut(8) {
        let value = rand::random::<u64>().to_le_bytes();
        chunk.copy_from_slice(&value[..chunk.len()]);
    }
    data_encoding::BASE32_NOPAD.encode(&bytes)
}

/// Decode a user-supplied base32 secret: case-insensitive, spaces and `=`
/// padding ignored.
pub fn decode_secret(secret: &str) -> Option<Vec<u8>> {
    let cleaned: String = secret
        .chars()
        .filter(|character| !character.is_whitespace() && *character != '=')
        .map(|character| character.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    let bytes = data_encoding::BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .ok()?;
    (!bytes.is_empty()).then_some(bytes)
}

/// RFC 4226 HOTP value for `counter`.
pub fn hotp(secret: &[u8], counter: u64, digits: u32) -> u32 {
    let mut mac = HmacSha1::new_from_slice(secret).expect("HMAC accepts keys of any length");
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    let value = u32::from_be_bytes([
        digest[offset],
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]) & 0x7fff_ffff;
    value % 10u32.pow(digits)
}

/// RFC 6238 TOTP value at `unix_secs`.
pub fn totp_at(secret: &[u8], unix_secs: u64, digits: u32) -> u32 {
    hotp(secret, unix_secs / PERIOD_SECS, digits)
}

/// Format a code with leading zeros.
pub fn format_code(value: u32, digits: u32) -> String {
    format!("{value:0width$}", width = digits as usize)
}

/// Verify `code` against `secret` at `unix_secs`, accepting one step of skew.
///
/// Returns the matching time step on success so callers can reject a replay
/// of the same code.
pub fn verify_step(secret: &[u8], code: &str, unix_secs: u64) -> Option<u64> {
    let code = code.trim();
    if code.len() != DIGITS as usize || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let step = unix_secs / PERIOD_SECS;
    let start = step.saturating_sub(SKEW_STEPS);
    let end = step.saturating_add(SKEW_STEPS);
    let mut matched: Option<u64> = None;
    for candidate in start..=end {
        let expected = format_code(hotp(secret, candidate, DIGITS), DIGITS);
        let equal: bool = expected.as_bytes().ct_eq(code.as_bytes()).into();
        if equal {
            // Keep the newest step if two candidates somehow match.
            matched = Some(matched.map_or(candidate, |previous| previous.max(candidate)));
        }
    }
    matched
}

/// The `otpauth://` URI authenticator apps scan.
pub fn otpauth_uri(issuer: &str, account: &str, secret: &str) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={DIGITS}&period={PERIOD_SECS}",
        encode_label(issuer),
        encode_label(account),
        encode_label(secret),
        encode_label(issuer),
    )
}

/// Percent-encode everything outside the unreserved set (RFC 3986), which is
/// also enough for the query string components used above.
fn encode_label(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(byte as char);
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 appendix B: SHA-1 vectors use the ASCII secret below and 8
    /// digits.
    #[test]
    fn rfc6238_sha1_vectors() {
        let secret = b"12345678901234567890";
        let vectors: [(u64, u32); 6] = [
            (59, 94_287_082),
            (1_111_111_109, 7_081_804),
            (1_111_111_111, 14_050_471),
            (1_234_567_890, 89_005_924),
            (2_000_000_000, 69_279_037),
            (20_000_000_000, 65_353_130),
        ];
        for (time, expected) in vectors {
            assert_eq!(totp_at(secret, time, 8), expected, "at {time}");
        }
    }

    #[test]
    fn generated_secrets_roundtrip_and_verify() {
        let secret = generate_secret();
        let bytes = decode_secret(&secret).expect("decodable");
        assert_eq!(bytes.len(), SECRET_BYTES);

        let now = 1_700_000_000;
        let code = format_code(totp_at(&bytes, now, DIGITS), DIGITS);
        assert_eq!(verify_step(&bytes, &code, now), Some(now / PERIOD_SECS));
        // Skew: one step earlier and later are accepted, two are not.
        assert!(verify_step(&bytes, &code, now + PERIOD_SECS).is_some());
        assert!(verify_step(&bytes, &code, now - PERIOD_SECS).is_some());
        assert!(verify_step(&bytes, &code, now + 2 * PERIOD_SECS).is_none());
    }

    #[test]
    fn malformed_codes_are_rejected() {
        let bytes = decode_secret(&generate_secret()).unwrap();
        let now = 1_700_000_000;
        let code = format_code(totp_at(&bytes, now, DIGITS), DIGITS);
        for bad in [
            "",
            "12345",
            "1234567",
            "abcdef",
            "12 456",
            &format!("{code} "),
        ] {
            if bad.trim() == code {
                continue;
            }
            assert!(verify_step(&bytes, bad, now).is_none(), "{bad:?}");
        }
        assert!(
            verify_step(
                &bytes,
                &format!("{:06}", (code.parse::<u32>().unwrap() + 1) % 1_000_000),
                now
            )
            .is_none()
        );
    }

    #[test]
    fn secrets_accept_case_spaces_and_padding() {
        let secret = generate_secret();
        let bytes = decode_secret(&secret).unwrap();
        let messy = format!(" {}== ", secret.to_lowercase());
        assert_eq!(decode_secret(&messy).unwrap(), bytes);
        assert!(decode_secret("").is_none());
        assert!(decode_secret("!!!!").is_none());
    }

    #[test]
    fn otpauth_uri_encodes_the_label() {
        let uri = otpauth_uri("My DNS", "admin", "ABCD EF");
        assert!(uri.starts_with("otpauth://totp/My%20DNS:admin?secret=ABCD%20EF&issuer=My%20DNS"));
        assert!(uri.contains("digits=6"));
        assert!(uri.contains("period=30"));
    }
}

//! EDNS Client Cookies (RFC 7873, server cookies per RFC 9018 section 4).
//!
//! The server is stateless: a version-1 server cookie is
//! `Version(1) | Reserved(3) | Timestamp(4, BE) | Hash(8)`, where the hash
//! is SipHash-2-4 keyed with the server secret over
//! `ClientCookie || Version||Reserved||Timestamp || ClientIP`. Cookies are
//! only issued when the client sends a well-formed COOKIE option and the
//! feature is enabled (`server.edns_cookies_enabled`); upstream Technitium
//! never sends cookies, so this is off by default for parity.

use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::{ServerConfig, decode_cookie_secret};

/// Acceptable age skew for a presented server cookie (RFC 9018 section 4.4:
/// one hour in the past, five minutes in the future, serial arithmetic).
const MAX_AGE_SECS: i64 = 3600;
const MAX_FUTURE_SECS: i64 = 300;
/// Regenerate the timestamp when a valid cookie is older than this.
const RENEW_AFTER_SECS: i64 = 1800;

/// Current Unix time in seconds, truncated to the 32-bit cookie field.
pub fn now_unix() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as u32)
        .unwrap_or(0)
}

/// What the pipeline should do with a request's COOKIE option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CookieDecision {
    /// Length is neither 8 nor 16..=40: answer FORMERR (RFC 7873 5.2.2).
    Malformed,
    /// Send this complete cookie option (client || server) with the answer:
    /// either freshly issued or a valid cookie echoed/renewed.
    Send([u8; 24]),
}

/// Stateless issuer/verifier for version-1 server cookies.
pub struct CookieService {
    secret: [u8; 16],
}

impl std::fmt::Debug for CookieService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CookieService")
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl CookieService {
    /// Build from configuration: the configured hex secret, or a fresh
    /// random one (cookies then stop verifying across restarts, which
    /// RFC 9018 permits clients to relearn).
    pub fn from_config(server: &ServerConfig) -> Self {
        let secret = server
            .cookie_secret
            .as_deref()
            .and_then(decode_cookie_secret)
            .unwrap_or_else(rand::random::<[u8; 16]>);
        Self { secret }
    }

    /// Evaluate a request's COOKIE option bytes, if any.
    ///
    /// `None` (no COOKIE option) means: answer without one, exactly as a
    /// non-cookie server would (RFC 7873 5.2.1). A client-cookie-only or
    /// invalid-server-cookie request gets a freshly issued cookie with a
    /// normal answer (RFC 7873 5.2.3 option 3 / 5.2.4); this server never
    /// drops or BADCOOKIEs for cookie reasons. Only syntactically malformed
    /// lengths are FORMERR.
    pub fn evaluate(
        &self,
        option: Option<&[u8]>,
        peer: IpAddr,
        now: u32,
    ) -> Option<CookieDecision> {
        let option = option?;
        match option.len() {
            8 => Some(CookieDecision::Send(self.make(option, peer, now))),
            16..=40 => Some(CookieDecision::Send(self.respond(option, peer, now))),
            _ => Some(CookieDecision::Malformed),
        }
    }

    fn make(&self, client_cookie: &[u8], peer: IpAddr, now: u32) -> [u8; 24] {
        let mut cookie = [0u8; 24];
        cookie[0..8].copy_from_slice(&client_cookie[..8]);
        cookie[8] = 1;
        cookie[12..16].copy_from_slice(&now.to_be_bytes());
        let hash = self.hash(&cookie[0..16], peer);
        cookie[16..24].copy_from_slice(&hash.to_le_bytes());
        cookie
    }

    fn respond(&self, option: &[u8], peer: IpAddr, now: u32) -> [u8; 24] {
        let client_cookie = &option[..8];
        if option.len() == 24 && option[8] == 1 {
            let timestamp = u32::from_be_bytes([option[12], option[13], option[14], option[15]]);
            // Serial-number arithmetic (RFC 1982): negative means the
            // cookie timestamp is in the future.
            let age = now.wrapping_sub(timestamp) as i32 as i64;
            if (-MAX_FUTURE_SECS..=MAX_AGE_SECS).contains(&age) {
                let expected = self.hash(&option[0..16], peer);
                if constant_time_eq(&expected.to_le_bytes(), &option[16..24])
                    && age <= RENEW_AFTER_SECS
                {
                    // Still fresh: echo the presented cookie verbatim.
                    let mut cookie = [0u8; 24];
                    cookie.copy_from_slice(option);
                    return cookie;
                }
                // Valid but stale: renew below.
            }
        }
        // Invalid server cookie (or stale, or wrong length for version 1):
        // treat as client-cookie-only and issue a fresh one (RFC 7873 5.2.4).
        self.make(client_cookie, peer, now)
    }

    fn hash(&self, header: &[u8], peer: IpAddr) -> u64 {
        let mut input = Vec::with_capacity(header.len() + 16);
        input.extend_from_slice(header);
        match peer {
            IpAddr::V4(address) => input.extend_from_slice(&address.octets()),
            IpAddr::V6(address) => input.extend_from_slice(&address.octets()),
        }
        siphash24(&self.secret, &input)
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

/// SipHash-2-4 (Aumasson & Bernstein) with a 128-bit key, as used by
/// RFC 9018 server cookies.
fn siphash24(key: &[u8; 16], data: &[u8]) -> u64 {
    let k0 = u64::from_le_bytes(key[0..8].try_into().expect("key halves"));
    let k1 = u64::from_le_bytes(key[8..16].try_into().expect("key halves"));
    let mut v0 = 0x736f_6d65_7073_6575u64 ^ k0;
    let mut v1 = 0x646f_7261_6e64_6f6du64 ^ k1;
    let mut v2 = 0x6c79_6765_6e65_7261u64 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573u64 ^ k1;

    let (blocks, remainder) = data.as_chunks::<8>();
    for chunk in blocks {
        let m = u64::from_le_bytes(*chunk);
        v3 ^= m;
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }
    let mut last = (data.len() as u64) << 56;
    for (index, byte) in remainder.iter().enumerate() {
        last |= (*byte as u64) << (8 * index);
    }
    v3 ^= last;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= last;
    v2 ^= 0xff;
    for _ in 0..4 {
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^ v1 ^ v2 ^ v3
}

fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service() -> CookieService {
        // RFC 9018 Appendix A.1 secret.
        let secret = decode_cookie_secret("e5e973e5a6b2a43f48e7dc849e37bfcf").expect("secret");
        CookieService { secret }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn matches_rfc9018_appendix_a1_vector() {
        let service = service();
        let client_cookie: [u8; 8] = [0x24, 0x64, 0xc4, 0xab, 0xcf, 0x10, 0xc9, 0x57];
        let peer: IpAddr = "198.51.100.100".parse().unwrap();
        let cookie = service.make(&client_cookie, peer, 1_559_731_985);
        assert_eq!(
            hex(&cookie),
            "2464c4abcf10c957010000005cf79f111f8130c3eee29480"
        );
    }

    #[test]
    fn issues_for_client_only_and_echoes_fresh_cookies() {
        let service = service();
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        let client = [1u8; 8];
        let Some(CookieDecision::Send(cookie)) = service.evaluate(Some(&client), peer, 1_000_000)
        else {
            panic!("expected issuance");
        };
        assert_eq!(&cookie[..8], &client);
        assert_eq!(cookie[8], 1);
        // Replaying the fresh cookie (same timestamp) echoes it verbatim.
        let Some(CookieDecision::Send(replayed)) = service.evaluate(Some(&cookie), peer, 1_000_000)
        else {
            panic!("expected echo");
        };
        assert_eq!(replayed, cookie);
    }

    #[test]
    fn malformed_lengths_are_rejected() {
        let service = service();
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        for len in [0usize, 1, 7, 9, 15, 41, 100] {
            assert_eq!(
                service.evaluate(Some(&vec![0u8; len]), peer, 0),
                Some(CookieDecision::Malformed),
                "len {len}"
            );
        }
        assert_eq!(service.evaluate(None, peer, 0), None);
    }

    #[test]
    fn invalid_or_stale_server_cookies_get_fresh_ones() {
        let service = service();
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        let Some(CookieDecision::Send(cookie)) = service.evaluate(Some(&[9u8; 8]), peer, 1_000_000)
        else {
            panic!("issue");
        };
        // Tampered hash: fresh cookie with the same client cookie.
        let mut tampered = cookie;
        tampered[20] ^= 0xff;
        let Some(CookieDecision::Send(reissued)) =
            service.evaluate(Some(&tampered), peer, 1_000_000)
        else {
            panic!("reissue");
        };
        assert_eq!(&reissued[..8], &[9u8; 8]);
        assert_ne!(reissued, tampered);
        assert_eq!(
            reissued, cookie,
            "reissue reproduces the same-timestamp cookie"
        );

        // Wrong client IP: invalid.
        let other: IpAddr = "192.0.2.2".parse().unwrap();
        let Some(CookieDecision::Send(other_cookie)) =
            service.evaluate(Some(&cookie), other, 1_000_000)
        else {
            panic!("reissue");
        };
        assert_ne!(other_cookie, cookie);

        // Older than one hour: invalid; 40 minutes old: renewed timestamp.
        let Some(CookieDecision::Send(old)) =
            service.evaluate(Some(&cookie), peer, 1_000_000 + 3601)
        else {
            panic!("reissue");
        };
        assert_ne!(&old[12..16], &cookie[12..16]);
        let Some(CookieDecision::Send(renewed)) =
            service.evaluate(Some(&cookie), peer, 1_000_000 + 2400)
        else {
            panic!("renew");
        };
        assert_eq!(
            u32::from_be_bytes(renewed[12..16].try_into().unwrap()),
            1_000_000 + 2400
        );
    }
}

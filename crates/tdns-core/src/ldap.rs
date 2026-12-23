//! LDAP authentication backend (`[api.ldap]`).
//!
//! Mirrors upstream Technitium's `LdapAuthProvider`:
//!
//! 1. bind with the configured service account and search `search_base` for
//!    the user with `user_search_filter` (`{0}` is the RFC 4515-escaped user
//!    name), reading `distinguishedName`, `cn`, `displayName`,
//!    `userPrincipalName` and the configured group attribute;
//! 2. when the user entry carries no groups, search for group entries that
//!    list the user (`member`, `uniqueMember`, `memberUid`);
//! 3. bind again as the user (UPN when available, else the DN) to validate
//!    the password.
//!
//! Group names are the CN part of each group DN; mapping them to local groups
//! is done by [`crate::auth::AuthService`].

use std::time::Duration;

use ldap3::{
    DerefAliases, Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchEntry, SearchOptions,
};
use tracing::debug;

use crate::config::{LdapConfig, LdapSslMode};

/// Only the first entry of the user search is used, as upstream does.
const MAX_USER_ENTRIES: i32 = 1;
/// Upper bound on entries returned by the reverse group search.
const MAX_GROUP_ENTRIES: i32 = 32;
/// Upper bound on the number of group CNs kept for one user.
const MAX_GROUPS: usize = 32;

/// A user authenticated by the directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdapUser {
    /// `displayName`, falling back to `cn`, then the login name.
    pub display_name: String,
    /// Group CNs from the directory.
    pub groups: Vec<String>,
}

/// Why an LDAP authentication did not succeed.
#[derive(Debug, thiserror::Error)]
pub enum LdapError {
    /// The directory rejected the credentials (wrong password, unknown user).
    #[error("LDAP rejected the credentials: {0}")]
    InvalidCredentials(String),
    /// The directory could not be reached or the service bind failed.
    #[error("LDAP is unavailable: {0}")]
    Unavailable(String),
}

/// Client for one LDAP configuration. Cheap to build; every call opens its
/// own connection.
#[derive(Debug, Clone)]
pub struct LdapAuthenticator {
    config: LdapConfig,
}

impl LdapAuthenticator {
    pub fn new(config: &LdapConfig) -> crate::error::Result<Self> {
        config.validate()?;
        Ok(Self {
            config: config.clone(),
        })
    }

    pub fn config(&self) -> &LdapConfig {
        &self.config
    }

    /// Authenticate `username`/`password` against the directory.
    pub async fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<LdapUser, LdapError> {
        // An empty password would turn the user bind into an unauthenticated
        // ("unauthenticated bind") success on many servers.
        if password.is_empty() {
            return Err(LdapError::InvalidCredentials(
                "the password is empty".into(),
            ));
        }

        let mut ldap = self.connect().await?;
        self.service_bind(&mut ldap).await?;

        let filter = self
            .config
            .user_search_filter
            .replace("{0}", &escape_filter(username));
        let attributes = [
            "distinguishedName",
            "cn",
            "displayName",
            "userPrincipalName",
            self.config.group_attribute.as_str(),
        ];
        let entries = self
            .search(
                &mut ldap,
                &self.config.search_base,
                &filter,
                &attributes,
                MAX_USER_ENTRIES,
            )
            .await
            .map_err(|error| LdapError::Unavailable(format!("the user search failed: {error}")))?;
        let Some(entry) = entries.into_iter().next() else {
            let _ = ldap.unbind().await;
            return Err(LdapError::InvalidCredentials(
                "the user was not found".into(),
            ));
        };

        let dn = attribute(&entry, "distinguishedName")
            .and_then(|values| values.first())
            .filter(|dn| !dn.trim().is_empty())
            .cloned()
            .unwrap_or_else(|| entry.dn.clone());
        if dn.is_empty() {
            return Err(LdapError::InvalidCredentials(
                "the user entry has no distinguished name".into(),
            ));
        }
        let display_name = attribute(&entry, "displayName")
            .and_then(first_non_empty)
            .or_else(|| attribute(&entry, "cn").and_then(first_non_empty))
            .unwrap_or_else(|| username.to_owned());
        let upn = attribute(&entry, "userPrincipalName").and_then(first_non_empty);

        let mut groups =
            group_cns(attribute(&entry, &self.config.group_attribute).unwrap_or_default());
        if groups.is_empty() {
            groups = self.reverse_groups(&mut ldap, &dn, username).await;
        }

        let bind_name = upn.unwrap_or(dn);
        match self.bind(&mut ldap, &bind_name, password).await {
            Ok(()) => {}
            // The server answered: it rejected the credentials.
            Err(ldap3::LdapError::LdapResult { result }) => {
                return Err(LdapError::InvalidCredentials(format!(
                    "the user bind was rejected with result code {}",
                    result.rc
                )));
            }
            // Timeout, connection loss or malformed exchange.
            Err(error) => {
                return Err(LdapError::Unavailable(format!(
                    "the user bind failed: {error}"
                )));
            }
        }
        let _ = ldap.unbind().await;
        Ok(LdapUser {
            display_name,
            groups,
        })
    }

    /// Bind with the service account only, to validate the settings.
    pub async fn test_connection(&self) -> Result<(), LdapError> {
        let mut ldap = self.connect().await?;
        self.service_bind(&mut ldap).await?;
        let _ = ldap.unbind().await;
        Ok(())
    }

    /// Open a connection and spawn the task that drives it.
    async fn connect(&self) -> Result<Ldap, LdapError> {
        let url = ldap_url(&self.config)?;
        if self.config.ssl != LdapSslMode::None {
            // rustls needs one process-wide provider when the dependency graph
            // compiles several (see `crate::util::install_crypto_provider`).
            crate::util::install_crypto_provider();
        }
        // TLS: ldap3's rustls integration validates the server certificate
        // against the platform trust store by default. `set_no_tls_verify`
        // swaps the verifier for an accept-anything one and is only set when
        // the operator explicitly asks for it through
        // `api.ldap.ignore_certificate_errors`; validation is never skipped
        // silently. (ldap3 can also take a fully custom `rustls::ClientConfig`
        // via `set_config`, e.g. to pin a private CA, but no CA material is
        // part of the LDAP configuration.)
        let settings = LdapConnSettings::new()
            .set_conn_timeout(self.timeout())
            .set_starttls(self.config.ssl == LdapSslMode::StartTls)
            .set_no_tls_verify(self.config.ignore_certificate_errors);
        let (conn, ldap) = LdapConnAsync::with_settings(settings, &url)
            .await
            .map_err(|error| LdapError::Unavailable(format!("cannot connect to {url}: {error}")))?;
        tokio::spawn(async move {
            if let Err(error) = conn.drive().await {
                debug!(%error, "the LDAP connection ended with an error");
            }
        });
        Ok(ldap)
    }

    /// Simple bind under the configured timeout. Neither this crate nor
    /// ldap3 logs the password.
    async fn bind(
        &self,
        ldap: &mut Ldap,
        name: &str,
        password: &str,
    ) -> Result<(), ldap3::LdapError> {
        ldap.with_timeout(self.timeout())
            .simple_bind(name, password)
            .await?
            .success()
            .map(|_| ())
    }

    /// Bind as the configured service account. An empty bind name is an
    /// anonymous bind, matching upstream.
    async fn service_bind(&self, ldap: &mut Ldap) -> Result<(), LdapError> {
        self.bind(ldap, &self.config.bind_username, &self.config.bind_password)
            .await
            .map_err(|error| {
                LdapError::Unavailable(format!("the service account bind failed: {error}"))
            })
    }

    /// Subtree search under `base`, bounded in time and entries.
    ///
    /// Aliases are never dereferenced and referrals are never chased:
    /// `search()` only collects referral messages in its result.
    async fn search(
        &self,
        ldap: &mut Ldap,
        base: &str,
        filter: &str,
        attributes: &[&str],
        size_limit: i32,
    ) -> Result<Vec<SearchEntry>, ldap3::LdapError> {
        let options = SearchOptions::new()
            .deref(DerefAliases::Never)
            .sizelimit(size_limit);
        let (entries, _result) = ldap
            .with_timeout(self.timeout())
            .with_search_options(options)
            .search(base, Scope::Subtree, filter, attributes)
            .await?
            .success()?;
        Ok(entries.into_iter().map(SearchEntry::construct).collect())
    }

    /// Groups a user belongs to, found by searching for group entries that
    /// list the user. Best effort, like upstream: any error yields no groups
    /// instead of failing the login.
    async fn reverse_groups(&self, ldap: &mut Ldap, dn: &str, username: &str) -> Vec<String> {
        let filter = format!(
            "(|(member={0})(uniqueMember={0})(memberUid={1}))",
            escape_filter(dn),
            escape_filter(username)
        );
        let entries = match self
            .search(
                ldap,
                &self.config.search_base,
                &filter,
                &["cn"],
                MAX_GROUP_ENTRIES,
            )
            .await
        {
            Ok(entries) => entries,
            Err(error) => {
                debug!(%error, "the LDAP reverse group search failed");
                return Vec::new();
            }
        };
        let mut groups: Vec<String> = Vec::new();
        for entry in &entries {
            for name in attribute(entry, "cn").unwrap_or_default() {
                let name = name.trim();
                if name.is_empty() {
                    continue;
                }
                if groups.len() >= MAX_GROUPS {
                    return groups;
                }
                if !groups
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(name))
                {
                    groups.push(name.to_owned());
                }
            }
        }
        groups
    }

    fn timeout(&self) -> Duration {
        Duration::from_millis(self.config.timeout_ms.max(1))
    }
}

/// LDAP URL for the configured transport. Plain LDAP is used for both the
/// unencrypted mode and StartTLS, which upgrades an `ldap://` connection.
fn ldap_url(config: &LdapConfig) -> Result<String, LdapError> {
    let host = config.server.trim();
    if host.is_empty() {
        return Err(LdapError::Unavailable(
            "api.ldap.server is not configured".into(),
        ));
    }
    let scheme = match config.ssl {
        LdapSslMode::Ldaps => "ldaps",
        LdapSslMode::None | LdapSslMode::StartTls => "ldap",
    };
    // A bare IPv6 literal must be bracketed inside a URL.
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    Ok(format!("{scheme}://{host}:{}", config.port))
}

/// Case-insensitive attribute lookup: servers are free to change the case of
/// attribute descriptions in their responses.
fn attribute<'a>(entry: &'a SearchEntry, name: &str) -> Option<&'a [String]> {
    entry
        .attrs
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, values)| values.as_slice())
}

fn first_non_empty(values: &[String]) -> Option<String> {
    values
        .iter()
        .find(|value| !value.trim().is_empty())
        .map(|value| value.trim().to_owned())
}

/// CNs of group DNs, de-duplicated (case-insensitively) and capped.
fn group_cns(group_dns: &[String]) -> Vec<String> {
    let mut groups: Vec<String> = Vec::new();
    for dn in group_dns {
        if groups.len() >= MAX_GROUPS {
            break;
        }
        let Some(name) = cn_from_dn(dn) else {
            continue;
        };
        if !groups
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&name))
        {
            groups.push(name);
        }
    }
    groups
}

/// RFC 4515 escaping for a value interpolated into an LDAP filter.
pub fn escape_filter(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\\' => escaped.push_str("\\5c"),
            '*' => escaped.push_str("\\2a"),
            '(' => escaped.push_str("\\28"),
            ')' => escaped.push_str("\\29"),
            '\0' => escaped.push_str("\\00"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// CN of the first RDN of a DN (`CN=Admins,OU=x,DC=y` -> `Admins`).
pub fn cn_from_dn(dn: &str) -> Option<String> {
    let first = dn.split(',').next()?.trim();
    let (attribute, value) = first.split_once('=')?;
    if !attribute.trim().eq_ignore_ascii_case("cn") {
        return None;
    }
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        net::SocketAddr,
        sync::{Arc, Mutex},
        time::Duration,
    };

    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
        net::TcpListener,
        task::JoinHandle,
    };
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::config::LdapSslMode;

    #[test]
    fn filters_are_rfc4515_escaped() {
        assert_eq!(escape_filter("plain"), "plain");
        assert_eq!(escape_filter("a*b(c)d\\e"), "a\\2ab\\28c\\29d\\5ce");
        assert_eq!(escape_filter("nul\0"), "nul\\00");
    }

    #[test]
    fn cn_is_read_from_the_first_rdn() {
        assert_eq!(
            cn_from_dn("CN=Admins,OU=Groups,DC=x").as_deref(),
            Some("Admins")
        );
        assert_eq!(cn_from_dn("cn= users ,dc=x").as_deref(), Some("users"));
        assert_eq!(cn_from_dn("OU=Groups,DC=x"), None);
        assert_eq!(cn_from_dn(""), None);
    }

    // ------------------------------------------------------------------
    // Minimal in-process LDAP server (BER over TCP, optionally TLS).
    // ------------------------------------------------------------------

    const BASE_DN: &str = "dc=example,dc=com";
    const SERVICE_DN: &str = "cn=service,dc=example,dc=com";
    const SERVICE_PASSWORD: &str = "service-secret";
    const ALICE_DN: &str = "cn=Alice,ou=people,dc=example,dc=com";
    const BOB_DN: &str = "cn=Bob,ou=people,dc=example,dc=com";

    /// BER length octets (short form, then one or two long-form octets).
    fn ber_length(length: usize) -> Vec<u8> {
        if length < 0x80 {
            vec![length as u8]
        } else if length < 0x100 {
            vec![0x81, length as u8]
        } else {
            vec![0x82, (length >> 8) as u8, length as u8]
        }
    }

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut encoded = vec![tag];
        encoded.extend_from_slice(&ber_length(content.len()));
        encoded.extend_from_slice(content);
        encoded
    }

    fn concatenate(parts: &[Vec<u8>]) -> Vec<u8> {
        parts.iter().flat_map(|part| part.iter().copied()).collect()
    }

    fn integer_contents(value: i64) -> Vec<u8> {
        let bytes = value.to_be_bytes();
        let mut start = 0;
        while start < 7
            && ((bytes[start] == 0 && bytes[start + 1] & 0x80 == 0)
                || (bytes[start] == 0xff && bytes[start + 1] & 0x80 != 0))
        {
            start += 1;
        }
        bytes[start..].to_vec()
    }

    fn integer(value: i64) -> Vec<u8> {
        tlv(0x02, &integer_contents(value))
    }

    fn enumerated(value: i64) -> Vec<u8> {
        tlv(0x0a, &integer_contents(value))
    }

    fn octet_string(value: &[u8]) -> Vec<u8> {
        tlv(0x04, value)
    }

    fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
        tlv(0x30, &concatenate(parts))
    }

    fn application(id: u8, parts: &[Vec<u8>]) -> Vec<u8> {
        tlv(0x60 | id, &concatenate(parts))
    }

    fn ldap_message(id: i32, operation: Vec<u8>) -> Vec<u8> {
        sequence(&[integer(i64::from(id)), operation])
    }

    fn bind_response(id: i32, result_code: i64) -> Vec<u8> {
        ldap_message(
            id,
            application(
                1,
                &[
                    enumerated(result_code),
                    octet_string(b""),
                    octet_string(b""),
                ],
            ),
        )
    }

    fn search_done(id: i32, result_code: i64) -> Vec<u8> {
        ldap_message(
            id,
            application(
                5,
                &[
                    enumerated(result_code),
                    octet_string(b""),
                    octet_string(b""),
                ],
            ),
        )
    }

    fn search_result_entry(id: i32, entry: &MockEntry) -> Vec<u8> {
        let attributes = entry
            .attributes
            .iter()
            .map(|(name, values)| {
                let values = concatenate(
                    &values
                        .iter()
                        .map(|value| octet_string(value.as_bytes()))
                        .collect::<Vec<_>>(),
                );
                sequence(&[octet_string(name.as_bytes()), tlv(0x31, &values)])
            })
            .collect::<Vec<_>>();
        ldap_message(
            id,
            application(
                4,
                &[octet_string(entry.dn.as_bytes()), sequence(&attributes)],
            ),
        )
    }

    fn parse_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let (&tag, rest) = input.split_first()?;
        let (&first, rest) = rest.split_first()?;
        let (length, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 2 || rest.len() < count {
                return None;
            }
            let mut length = 0usize;
            for &byte in &rest[..count] {
                length = (length << 8) | usize::from(byte);
            }
            (length, &rest[count..])
        };
        if rest.len() < length {
            return None;
        }
        Some((tag, &rest[..length], &rest[length..]))
    }

    fn integer_value(content: &[u8]) -> i64 {
        content
            .iter()
            .fold(0i64, |value, byte| (value << 8) | i64::from(*byte))
    }

    /// Read one complete LDAPMessage (outer SEQUENCE) from the stream.
    async fn read_message<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Vec<u8>> {
        let mut message = vec![0u8; 2];
        stream.read_exact(&mut message).await.ok()?;
        let length = if message[1] < 0x80 {
            usize::from(message[1])
        } else {
            let count = usize::from(message[1] & 0x7f);
            let mut length_bytes = vec![0u8; count];
            stream.read_exact(&mut length_bytes).await.ok()?;
            message.extend_from_slice(&length_bytes);
            length_bytes
                .iter()
                .fold(0usize, |length, byte| (length << 8) | usize::from(*byte))
        };
        let mut body = vec![0u8; length];
        stream.read_exact(&mut body).await.ok()?;
        message.extend_from_slice(&body);
        Some(message)
    }

    async fn send<S: AsyncWrite + Unpin>(stream: &mut S, message: &[u8]) -> std::io::Result<()> {
        stream.write_all(message).await?;
        stream.flush().await
    }

    /// Split an LDAPMessage into (message id, protocol op tag, op content).
    fn parse_message(message: &[u8]) -> Option<(i32, u8, &[u8])> {
        let (tag, content, _) = parse_tlv(message)?;
        if tag != 0x30 {
            return None;
        }
        let (id_tag, id, rest) = parse_tlv(content)?;
        if id_tag != 0x02 {
            return None;
        }
        let id = integer_value(id) as i32;
        let (operation_tag, operation, _) = parse_tlv(rest)?;
        Some((id, operation_tag, operation))
    }

    fn parse_bind(content: &[u8]) -> Option<(String, String)> {
        let (version_tag, _version, rest) = parse_tlv(content)?;
        if version_tag != 0x02 {
            return None;
        }
        let (name_tag, name, rest) = parse_tlv(rest)?;
        if name_tag != 0x04 {
            return None;
        }
        let (password_tag, password, _) = parse_tlv(rest)?;
        if password_tag != 0x80 {
            return None;
        }
        Some((
            String::from_utf8_lossy(name).into_owned(),
            String::from_utf8_lossy(password).into_owned(),
        ))
    }

    struct SearchRequest {
        base: String,
        filter: Filter,
        size_limit: usize,
        attributes: Vec<String>,
    }

    fn parse_search(content: &[u8]) -> Option<SearchRequest> {
        let (_, base, rest) = parse_tlv(content)?;
        let (_, _scope, rest) = parse_tlv(rest)?;
        let (_, _deref, rest) = parse_tlv(rest)?;
        let (_, size_limit, rest) = parse_tlv(rest)?;
        let (_, _time_limit, rest) = parse_tlv(rest)?;
        let (_, _types_only, rest) = parse_tlv(rest)?;
        let (filter, rest) = parse_ber_filter(rest)?;
        let (_, attributes, _) = parse_tlv(rest)?;
        let mut names = Vec::new();
        let mut remaining = attributes;
        while !remaining.is_empty() {
            let (_, name, tail) = parse_tlv(remaining)?;
            names.push(String::from_utf8_lossy(name).into_owned());
            remaining = tail;
        }
        Some(SearchRequest {
            base: String::from_utf8_lossy(base).into_owned(),
            filter,
            size_limit: integer_value(size_limit).max(0) as usize,
            attributes: names,
        })
    }

    /// A parsed LDAP filter, enough to evaluate the filters this client sends.
    #[derive(Debug, Clone, PartialEq)]
    enum Filter {
        And(Vec<Filter>),
        Or(Vec<Filter>),
        Not(Box<Filter>),
        Item {
            attribute: String,
            pattern: Vec<PatternPart>,
        },
    }

    #[derive(Debug, Clone, PartialEq)]
    enum PatternPart {
        Literal(String),
        Any,
    }

    impl Filter {
        fn matches(&self, attributes: &[(&str, &str)]) -> bool {
            match self {
                Filter::And(filters) => filters.iter().all(|filter| filter.matches(attributes)),
                Filter::Or(filters) => filters.iter().any(|filter| filter.matches(attributes)),
                Filter::Not(filter) => !filter.matches(attributes),
                Filter::Item { attribute, pattern } => attributes.iter().any(|(name, value)| {
                    name.eq_ignore_ascii_case(attribute) && matches_pattern(pattern, value)
                }),
            }
        }
    }

    fn matches_pattern(pattern: &[PatternPart], value: &str) -> bool {
        match pattern {
            [] => value.is_empty(),
            [PatternPart::Any] => true,
            [PatternPart::Literal(literal)] => value == literal,
            [first, .., last] => {
                let mut rest = value;
                let mut parts = pattern;
                if let PatternPart::Literal(literal) = first {
                    let Some(tail) = rest.strip_prefix(literal.as_str()) else {
                        return false;
                    };
                    rest = tail;
                    parts = &parts[1..];
                }
                let anchored_end = matches!(last, PatternPart::Literal(_));
                let middle = if anchored_end {
                    &parts[..parts.len() - 1]
                } else {
                    parts
                };
                for part in middle {
                    if let PatternPart::Literal(literal) = part {
                        let Some(position) = rest.find(literal.as_str()) else {
                            return false;
                        };
                        rest = &rest[position + literal.len()..];
                    }
                }
                if let PatternPart::Literal(literal) = last {
                    rest.ends_with(literal.as_str())
                } else {
                    true
                }
            }
        }
    }

    /// Decode the BER filter of a SearchRequest into [`Filter`].
    fn parse_ber_filter(input: &[u8]) -> Option<(Filter, &[u8])> {
        let (tag, content, rest) = parse_tlv(input)?;
        let filter = match tag {
            // and / or
            0xa0 | 0xa1 => {
                let mut filters = Vec::new();
                let mut remaining = content;
                while !remaining.is_empty() {
                    let (filter, tail) = parse_ber_filter(remaining)?;
                    filters.push(filter);
                    remaining = tail;
                }
                if tag == 0xa0 {
                    Filter::And(filters)
                } else {
                    Filter::Or(filters)
                }
            }
            // not
            0xa2 => Filter::Not(Box::new(parse_ber_filter(content)?.0)),
            // equalityMatch
            0xa3 => {
                let (_, attribute, remaining) = parse_tlv(content)?;
                let (_, value, _) = parse_tlv(remaining)?;
                Filter::Item {
                    attribute: String::from_utf8_lossy(attribute).into_owned(),
                    pattern: vec![PatternPart::Literal(
                        String::from_utf8_lossy(value).into_owned(),
                    )],
                }
            }
            // substrings
            0xa4 => {
                let (_, attribute, remaining) = parse_tlv(content)?;
                let (_, values, _) = parse_tlv(remaining)?;
                let mut pattern = Vec::new();
                let mut remaining = values;
                while !remaining.is_empty() {
                    let (value_tag, value, tail) = parse_tlv(remaining)?;
                    let value = String::from_utf8_lossy(value).into_owned();
                    match value_tag {
                        // initial
                        0x80 => pattern.push(PatternPart::Literal(value)),
                        // any / final
                        0x81 | 0x82 => {
                            pattern.push(PatternPart::Any);
                            pattern.push(PatternPart::Literal(value));
                        }
                        _ => return None,
                    }
                    remaining = tail;
                }
                Filter::Item {
                    attribute: String::from_utf8_lossy(attribute).into_owned(),
                    pattern,
                }
            }
            // present
            0x87 => Filter::Item {
                attribute: String::from_utf8_lossy(content).into_owned(),
                pattern: vec![PatternPart::Any],
            },
            _ => return None,
        };
        Some((filter, rest))
    }

    /// One directory entry as the mock server stores it.
    #[derive(Debug, Clone)]
    struct MockEntry {
        dn: String,
        attributes: Vec<(&'static str, Vec<String>)>,
    }

    impl MockEntry {
        fn pairs(&self) -> Vec<(&str, &str)> {
            self.attributes
                .iter()
                .flat_map(|(name, values)| values.iter().map(move |value| (*name, value.as_str())))
                .collect()
        }

        /// The entry as returned to a search requesting `requested`: servers
        /// only send the attributes that were asked for.
        fn for_request(&self, requested: &[String]) -> MockEntry {
            if requested.is_empty() || requested.iter().any(|name| name == "*") {
                return self.clone();
            }
            MockEntry {
                dn: self.dn.clone(),
                attributes: self
                    .attributes
                    .iter()
                    .filter(|(name, _)| {
                        requested
                            .iter()
                            .any(|requested| requested.eq_ignore_ascii_case(name))
                    })
                    .cloned()
                    .collect(),
            }
        }
    }

    #[derive(Clone)]
    struct MockUser {
        uid: String,
        password: String,
        dn: String,
        cn: String,
        display_name: Option<String>,
        upn: Option<String>,
        member_of: Vec<String>,
        /// Whether the entry also carries `distinguishedName` as an attribute;
        /// some directories omit it, so the client must fall back to the DN
        /// of the entry itself.
        dn_attribute: bool,
    }

    impl MockUser {
        fn entry(&self) -> MockEntry {
            let mut attributes = vec![
                ("uid", vec![self.uid.clone()]),
                ("cn", vec![self.cn.clone()]),
                ("objectClass", vec!["person".to_owned()]),
            ];
            if self.dn_attribute {
                attributes.push(("distinguishedName", vec![self.dn.clone()]));
            }
            if let Some(display_name) = &self.display_name {
                attributes.push(("displayName", vec![display_name.clone()]));
            }
            if let Some(upn) = &self.upn {
                attributes.push(("userPrincipalName", vec![upn.clone()]));
            }
            if !self.member_of.is_empty() {
                attributes.push(("memberOf", self.member_of.clone()));
            }
            MockEntry {
                dn: self.dn.clone(),
                attributes,
            }
        }
    }

    #[derive(Clone)]
    struct MockGroup {
        dn: String,
        cn: String,
        member: Vec<String>,
        unique_member: Vec<String>,
        member_uid: Vec<String>,
    }

    impl MockGroup {
        fn entry(&self) -> MockEntry {
            let mut attributes = vec![
                ("cn", vec![self.cn.clone()]),
                ("objectClass", vec!["group".to_owned()]),
            ];
            if !self.member.is_empty() {
                attributes.push(("member", self.member.clone()));
            }
            if !self.unique_member.is_empty() {
                attributes.push(("uniqueMember", self.unique_member.clone()));
            }
            if !self.member_uid.is_empty() {
                attributes.push(("memberUid", self.member_uid.clone()));
            }
            MockEntry {
                dn: self.dn.clone(),
                attributes,
            }
        }
    }

    #[derive(Clone)]
    struct MockDirectory {
        service_dn: String,
        service_password: String,
        users: Vec<MockUser>,
        groups: Vec<MockGroup>,
        /// Every bind name the server was asked to authenticate.
        bound_names: Arc<Mutex<Vec<String>>>,
    }

    impl MockDirectory {
        fn sample() -> Self {
            Self {
                service_dn: SERVICE_DN.to_owned(),
                service_password: SERVICE_PASSWORD.to_owned(),
                users: vec![
                    MockUser {
                        uid: "alice".to_owned(),
                        password: "alice-secret".to_owned(),
                        dn: ALICE_DN.to_owned(),
                        cn: "Alice".to_owned(),
                        display_name: Some("Alice Example".to_owned()),
                        upn: Some("alice@example.com".to_owned()),
                        member_of: vec!["cn=Admins,ou=groups,dc=example,dc=com".to_owned()],
                        dn_attribute: true,
                    },
                    MockUser {
                        uid: "bob".to_owned(),
                        password: "bob-secret".to_owned(),
                        dn: BOB_DN.to_owned(),
                        cn: "Bob".to_owned(),
                        display_name: None,
                        upn: None,
                        member_of: Vec::new(),
                        dn_attribute: false,
                    },
                ],
                groups: vec![
                    MockGroup {
                        dn: "cn=Admins,ou=groups,dc=example,dc=com".to_owned(),
                        cn: "Admins".to_owned(),
                        member: vec![ALICE_DN.to_owned()],
                        unique_member: Vec::new(),
                        member_uid: Vec::new(),
                    },
                    MockGroup {
                        dn: "cn=Readers,ou=groups,dc=example,dc=com".to_owned(),
                        cn: "Readers".to_owned(),
                        member: vec![BOB_DN.to_owned()],
                        unique_member: Vec::new(),
                        member_uid: Vec::new(),
                    },
                    MockGroup {
                        dn: "cn=Operators,ou=groups,dc=example,dc=com".to_owned(),
                        cn: "Operators".to_owned(),
                        member: Vec::new(),
                        unique_member: vec![BOB_DN.to_owned()],
                        member_uid: vec!["bob".to_owned()],
                    },
                    MockGroup {
                        dn: "cn=Auditors,ou=groups,dc=example,dc=com".to_owned(),
                        cn: "Auditors".to_owned(),
                        member: Vec::new(),
                        unique_member: Vec::new(),
                        member_uid: vec!["bob".to_owned()],
                    },
                ],
                bound_names: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn entries(&self) -> Vec<MockEntry> {
            self.users
                .iter()
                .map(MockUser::entry)
                .chain(self.groups.iter().map(MockGroup::entry))
                .collect()
        }

        fn check_credentials(&self, name: &str, password: &str) -> bool {
            if let Ok(mut names) = self.bound_names.lock() {
                names.push(name.to_owned());
            }
            if name.eq_ignore_ascii_case(&self.service_dn) {
                return password == self.service_password;
            }
            self.users.iter().any(|user| {
                let named = name.eq_ignore_ascii_case(&user.dn)
                    || user
                        .upn
                        .as_deref()
                        .is_some_and(|upn| name.eq_ignore_ascii_case(upn));
                named && password == user.password
            })
        }

        fn search(&self, request: &SearchRequest) -> Vec<MockEntry> {
            self.entries()
                .into_iter()
                .filter(|entry| in_scope(&request.base, &entry.dn))
                .filter(|entry| request.filter.matches(&entry.pairs()))
                .map(|entry| entry.for_request(&request.attributes))
                .collect()
        }
    }

    fn in_scope(base: &str, dn: &str) -> bool {
        let base = base.trim().trim_end_matches(',').to_ascii_lowercase();
        let dn = dn.to_ascii_lowercase();
        dn == base || dn.ends_with(&format!(",{base}"))
    }

    /// Speak enough LDAP on one connection for the client under test.
    async fn serve_connection<S>(mut stream: S, directory: MockDirectory)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut bound = false;
        while let Some(message) = read_message(&mut stream).await {
            let Some((id, operation_tag, operation)) = parse_message(&message) else {
                break;
            };
            match operation_tag {
                // BindRequest
                0x60 => {
                    let Some((name, password)) = parse_bind(operation) else {
                        break;
                    };
                    // An empty name and password is an anonymous bind.
                    let accepted = (name.is_empty() && password.is_empty())
                        || directory.check_credentials(&name, &password);
                    bound = accepted;
                    let response = bind_response(id, if accepted { 0 } else { 49 });
                    if send(&mut stream, &response).await.is_err() {
                        break;
                    }
                }
                // SearchRequest
                0x63 => {
                    let Some(request) = parse_search(operation) else {
                        break;
                    };
                    if !bound {
                        if send(&mut stream, &search_done(id, 50)).await.is_err() {
                            break;
                        }
                        continue;
                    }
                    let limit = if request.size_limit == 0 {
                        usize::MAX
                    } else {
                        request.size_limit
                    };
                    let entries = directory.search(&request);
                    let mut failed = false;
                    for entry in entries.iter().take(limit) {
                        if send(&mut stream, &search_result_entry(id, entry))
                            .await
                            .is_err()
                        {
                            failed = true;
                            break;
                        }
                    }
                    if failed {
                        break;
                    }
                    if send(&mut stream, &search_done(id, 0)).await.is_err() {
                        break;
                    }
                }
                // UnbindRequest
                0x42 => break,
                _ => break,
            }
        }
    }

    struct MockServer {
        address: SocketAddr,
        task: JoinHandle<()>,
        bound_names: Arc<Mutex<Vec<String>>>,
    }

    impl MockServer {
        async fn start(directory: MockDirectory) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let bound_names = directory.bound_names.clone();
            let task = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let directory = directory.clone();
                    tokio::spawn(serve_connection(stream, directory));
                }
            });
            Self {
                address,
                task,
                bound_names,
            }
        }

        async fn start_tls(directory: MockDirectory, acceptor: TlsAcceptor) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let bound_names = directory.bound_names.clone();
            let task = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let directory = directory.clone();
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        if let Ok(stream) = acceptor.accept(stream).await {
                            serve_connection(stream, directory).await;
                        }
                    });
                }
            });
            Self {
                address,
                task,
                bound_names,
            }
        }

        fn binds(&self) -> Vec<String> {
            self.bound_names.lock().unwrap().clone()
        }
    }

    impl Drop for MockServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    // ------------------------------------------------------------------
    // Tests
    // ------------------------------------------------------------------

    fn config_for(server: &str, port: u16) -> LdapConfig {
        LdapConfig {
            enabled: true,
            server: server.to_owned(),
            port,
            ssl: LdapSslMode::None,
            ignore_certificate_errors: false,
            bind_username: SERVICE_DN.to_owned(),
            bind_password: SERVICE_PASSWORD.to_owned(),
            search_base: BASE_DN.to_owned(),
            user_search_filter: "(uid={0})".to_owned(),
            group_attribute: "memberOf".to_owned(),
            allow_signup: true,
            allow_signup_only_for_mapped_users: false,
            group_map: BTreeMap::new(),
            timeout_ms: 5_000,
        }
    }

    fn config(server: &MockServer) -> LdapConfig {
        config_for("127.0.0.1", server.address.port())
    }

    async fn authenticator(directory: MockDirectory) -> (MockServer, LdapAuthenticator) {
        let server = MockServer::start(directory).await;
        let authenticator = LdapAuthenticator::new(&config(&server)).unwrap();
        (server, authenticator)
    }

    fn tls_acceptor() -> TlsAcceptor {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let certificate = certified.cert.der().clone();
        let key =
            rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key.into())
            .unwrap();
        TlsAcceptor::from(Arc::new(config))
    }

    #[tokio::test]
    async fn authenticates_user_with_member_of_groups() {
        let (server, authenticator) = authenticator(MockDirectory::sample()).await;
        let user = authenticator
            .authenticate("alice", "alice-secret")
            .await
            .unwrap();
        assert_eq!(user.display_name, "Alice Example");
        assert_eq!(user.groups, ["Admins"]);
        // The user bind uses the UPN when the directory provides one.
        assert_eq!(server.binds().last().unwrap(), "alice@example.com");
    }

    #[tokio::test]
    async fn wrong_password_is_invalid_credentials() {
        let (_server, authenticator) = authenticator(MockDirectory::sample()).await;
        let error = authenticator
            .authenticate("alice", "wrong-password")
            .await
            .unwrap_err();
        assert!(
            matches!(error, LdapError::InvalidCredentials(_)),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn unknown_user_is_invalid_credentials() {
        let (_server, authenticator) = authenticator(MockDirectory::sample()).await;
        let error = authenticator
            .authenticate("carol", "carol-secret")
            .await
            .unwrap_err();
        assert!(
            matches!(error, LdapError::InvalidCredentials(_)),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn empty_password_is_invalid_credentials() {
        let (_server, authenticator) = authenticator(MockDirectory::sample()).await;
        let error = authenticator.authenticate("alice", "").await.unwrap_err();
        assert!(
            matches!(error, LdapError::InvalidCredentials(_)),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn reverse_group_search_finds_groups() {
        let (_server, authenticator) = authenticator(MockDirectory::sample()).await;
        // bob has no memberOf attribute: groups come from the reverse search
        // over member, uniqueMember and memberUid.
        let user = authenticator
            .authenticate("bob", "bob-secret")
            .await
            .unwrap();
        // displayName is absent for bob, so cn is the fallback.
        assert_eq!(user.display_name, "Bob");
        let mut groups = user.groups.clone();
        groups.sort();
        assert_eq!(groups, ["Auditors", "Operators", "Readers"]);
    }

    #[tokio::test]
    async fn filter_metacharacters_cannot_match_another_user() {
        let (_server, authenticator) = authenticator(MockDirectory::sample()).await;
        // Alice's real password: if the user name were interpolated into the
        // filter unescaped, `(uid=*)(uid=*)` would select alice and the user
        // bind would succeed.
        let error = authenticator
            .authenticate("*)(uid=*", "alice-secret")
            .await
            .unwrap_err();
        assert!(
            matches!(error, LdapError::InvalidCredentials(_)),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn service_bind_failure_is_unavailable() {
        let server = MockServer::start(MockDirectory::sample()).await;
        let mut settings = config(&server);
        settings.bind_password = "wrong-service-secret".to_owned();
        let authenticator = LdapAuthenticator::new(&settings).unwrap();
        let error = authenticator
            .authenticate("alice", "alice-secret")
            .await
            .unwrap_err();
        assert!(
            matches!(error, LdapError::Unavailable(_)),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn unreachable_server_is_unavailable() {
        // Nothing listens on port 1 of loopback: the connect is refused.
        let settings = config_for("127.0.0.1", 1);
        let authenticator = LdapAuthenticator::new(&settings).unwrap();
        let error = authenticator
            .authenticate("alice", "alice-secret")
            .await
            .unwrap_err();
        assert!(
            matches!(error, LdapError::Unavailable(_)),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn connect_timeout_is_unavailable() {
        // TEST-NET-1 is unroutable: the connect either times out after
        // timeout_ms or fails immediately; both map to Unavailable.
        let mut settings = config_for("192.0.2.1", 389);
        settings.timeout_ms = 1_000;
        let authenticator = LdapAuthenticator::new(&settings).unwrap();
        let error = authenticator
            .authenticate("alice", "alice-secret")
            .await
            .unwrap_err();
        assert!(
            matches!(error, LdapError::Unavailable(_)),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn test_connection_binds_the_service_account() {
        let (server, authenticator) = authenticator(MockDirectory::sample()).await;
        authenticator.test_connection().await.unwrap();
        assert_eq!(server.binds(), [SERVICE_DN]);
    }

    #[tokio::test]
    async fn ldaps_authenticates_when_certificate_errors_are_ignored() {
        let server = MockServer::start_tls(MockDirectory::sample(), tls_acceptor()).await;
        let mut settings = config(&server);
        settings.ssl = LdapSslMode::Ldaps;
        settings.ignore_certificate_errors = true;
        let authenticator = LdapAuthenticator::new(&settings).unwrap();
        let user = authenticator
            .authenticate("alice", "alice-secret")
            .await
            .unwrap();
        assert_eq!(user.groups, ["Admins"]);
    }

    #[tokio::test]
    async fn ldaps_rejects_an_untrusted_certificate() {
        let server = MockServer::start_tls(MockDirectory::sample(), tls_acceptor()).await;
        let mut settings = config(&server);
        settings.ssl = LdapSslMode::Ldaps;
        // ignore_certificate_errors stays false: the self-signed test
        // certificate is not in the trust store, so the handshake must fail.
        let authenticator = LdapAuthenticator::new(&settings).unwrap();
        let error = authenticator
            .authenticate("alice", "alice-secret")
            .await
            .unwrap_err();
        assert!(
            matches!(error, LdapError::Unavailable(_)),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn timeout_is_bounded_by_configuration() {
        // A server that accepts but never answers: every operation must give
        // up after timeout_ms instead of hanging.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let mut settings = config_for("127.0.0.1", address.port());
        settings.timeout_ms = 1_000;
        let authenticator = LdapAuthenticator::new(&settings).unwrap();
        let started = std::time::Instant::now();
        let error = authenticator
            .authenticate("alice", "alice-secret")
            .await
            .unwrap_err();
        assert!(
            matches!(error, LdapError::Unavailable(_)),
            "unexpected error: {error}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the operation was not bounded by timeout_ms"
        );
        task.abort();
    }
}

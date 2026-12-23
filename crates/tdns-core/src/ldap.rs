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

use crate::config::LdapConfig;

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
        _username: &str,
        _password: &str,
    ) -> Result<LdapUser, LdapError> {
        Err(LdapError::Unavailable(
            "LDAP client not implemented yet".into(),
        ))
    }

    /// Bind with the service account only, to validate the settings.
    pub async fn test_connection(&self) -> Result<(), LdapError> {
        Err(LdapError::Unavailable(
            "LDAP client not implemented yet".into(),
        ))
    }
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
    use super::*;

    #[test]
    fn filters_are_rfc4515_escaped() {
        assert_eq!(escape_filter("plain"), "plain");
        assert_eq!(escape_filter("a*b(c)d\\e"), "a\\2ab\\28c\\29d\\5ce");
        assert_eq!(escape_filter("nul\0"), "nul\\00");
    }

    #[test]
    fn cn_is_read_from_the_first_rdn() {
        assert_eq!(cn_from_dn("CN=Admins,OU=Groups,DC=x").as_deref(), Some("Admins"));
        assert_eq!(cn_from_dn("cn= users ,dc=x").as_deref(), Some("users"));
        assert_eq!(cn_from_dn("OU=Groups,DC=x"), None);
        assert_eq!(cn_from_dn(""), None);
    }
}

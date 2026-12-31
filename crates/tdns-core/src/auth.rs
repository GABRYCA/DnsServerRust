//! Authentication, sessions and role-based access control for the API.
//!
//! Passwords are hashed with Argon2id and only hashes are persisted. Session
//! tokens and the long-lived API token are random 256-bit values hashed with
//! SHA-256 before storage, so a leaked state file does not leak usable
//! credentials.
//!
//! Optional backends extend local accounts: LDAP (accounts authenticated by a
//! directory, see [`crate::ldap`]), OpenID Connect SSO (accounts provisioned
//! from an identity provider, see `tdns-api`), and per-user TOTP second
//! factors ([`crate::totp`]).
//!
//! The auth file is versioned. v1 stored a single admin password hash; v2
//! stores a user list with group-based permissions; v3 adds the account type,
//! TOTP state and SSO identity. Older files are migrated on load and the admin
//! becomes a member of the built-in `Administrators` group.

use std::{
    collections::HashMap,
    io::Write,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock, RwLock},
    time::{Duration, Instant},
};

use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tracing::warn;

use crate::{
    config::ApiConfig,
    error::{Error, Result},
    totp,
};

const TOKEN_BYTES: usize = 32;
const MAX_SESSIONS: usize = 1024;
const MAX_FAILURES: u32 = 5;
/// Upper bound on tracked `(client, username)` failure keys, so a flood of
/// random user names cannot grow the map without bound.
const MAX_FAILURE_KEYS: usize = 4096;
const FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);
const AUTH_FILE_VERSION: u32 = 4;
const DEFAULT_USER: &str = "admin";
const MAX_USERNAME_CHARS: usize = 64;
const MIN_PASSWORD_CHARS: usize = 8;
const MAX_GROUP_NAME_CHARS: usize = 255;
const MAX_GROUPS: usize = 255;

/// Built-in group names. They are defined in code and cannot be renamed.
pub const ADMINISTRATORS: &str = "Administrators";
pub const DNS_ADMINISTRATORS: &str = "DNS Administrators";
pub const DHCP_ADMINISTRATORS: &str = "DHCP Administrators";
pub const EVERYONE: &str = "Everyone";

/// Management sections that permissions apply to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Section {
    Dashboard,
    Zones,
    Cache,
    Allowed,
    Blocked,
    Apps,
    DnsClient,
    Settings,
    DhcpServer,
    Administration,
    Logs,
}

impl Section {
    pub const ALL: [Section; 11] = [
        Section::Dashboard,
        Section::Zones,
        Section::Cache,
        Section::Allowed,
        Section::Blocked,
        Section::Apps,
        Section::DnsClient,
        Section::Settings,
        Section::DhcpServer,
        Section::Administration,
        Section::Logs,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Section::Dashboard => "dashboard",
            Section::Zones => "zones",
            Section::Cache => "cache",
            Section::Allowed => "allowed",
            Section::Blocked => "blocked",
            Section::Apps => "apps",
            Section::DnsClient => "dnsclient",
            Section::Settings => "settings",
            Section::DhcpServer => "dhcpserver",
            Section::Administration => "administration",
            Section::Logs => "logs",
        }
    }

    /// Case-insensitive lookup, used when groups are configured by name.
    pub fn from_str_ci(value: &str) -> Option<Section> {
        Section::ALL
            .into_iter()
            .find(|section| section.as_str().eq_ignore_ascii_case(value))
    }
}

impl std::fmt::Display for Section {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A bit set of access flags. View=1, Modify=2, Delete=4.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Permissions(u8);

impl Permissions {
    pub const NONE: Self = Self(0);
    pub const VIEW: Self = Self(1);
    pub const MODIFY: Self = Self(2);
    pub const DELETE: Self = Self(4);
    pub const ALL: Self = Self(7);

    pub const fn from_bits(bits: u8) -> Self {
        Self(bits & 7)
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// True when every flag in `other` is present.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Human-readable flag list, used in authorization errors.
    pub fn label(self) -> String {
        let mut names = Vec::new();
        if self.contains(Self::VIEW) {
            names.push("view");
        }
        if self.contains(Self::MODIFY) {
            names.push("modify");
        }
        if self.contains(Self::DELETE) {
            names.push("delete");
        }
        if names.is_empty() {
            "none".to_owned()
        } else {
            names.join("+")
        }
    }
}

impl std::ops::BitOr for Permissions {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        self.union(other)
    }
}

impl std::ops::BitOrAssign for Permissions {
    fn bitor_assign(&mut self, other: Self) {
        *self = self.union(other);
    }
}

/// A built-in group and the permissions it grants.
#[derive(Debug, Clone, Copy)]
pub struct Group {
    pub name: &'static str,
    rules: &'static [(Section, Permissions)],
}

impl Group {
    pub fn permissions(&self, section: Section) -> Permissions {
        self.rules
            .iter()
            .find(|(candidate, _)| *candidate == section)
            .map(|(_, permissions)| *permissions)
            .unwrap_or_default()
    }
}

const ADMINISTRATOR_RULES: &[(Section, Permissions)] = &[
    (Section::Dashboard, Permissions::ALL),
    (Section::Zones, Permissions::ALL),
    (Section::Cache, Permissions::ALL),
    (Section::Allowed, Permissions::ALL),
    (Section::Blocked, Permissions::ALL),
    (Section::Apps, Permissions::ALL),
    (Section::DnsClient, Permissions::ALL),
    (Section::Settings, Permissions::ALL),
    (Section::DhcpServer, Permissions::ALL),
    (Section::Administration, Permissions::ALL),
    (Section::Logs, Permissions::ALL),
];

const DNS_ADMINISTRATOR_RULES: &[(Section, Permissions)] = &[
    (Section::Zones, Permissions::ALL),
    (Section::Cache, Permissions::ALL),
    (Section::Allowed, Permissions::ALL),
    (Section::Blocked, Permissions::ALL),
    (Section::Apps, Permissions::MODIFY),
    (Section::DnsClient, Permissions::VIEW),
    (Section::Settings, Permissions::MODIFY),
];

const DHCP_ADMINISTRATOR_RULES: &[(Section, Permissions)] =
    &[(Section::DhcpServer, Permissions::ALL)];

const EVERYONE_RULES: &[(Section, Permissions)] = &[
    (Section::Dashboard, Permissions::VIEW),
    (Section::Zones, Permissions::VIEW),
    (Section::Cache, Permissions::VIEW),
    (Section::Allowed, Permissions::VIEW),
    (Section::Blocked, Permissions::VIEW),
    (Section::Apps, Permissions::VIEW),
    (Section::DnsClient, Permissions::VIEW),
    (Section::DhcpServer, Permissions::VIEW),
    (Section::Logs, Permissions::VIEW),
];

/// The seeded groups, in display order.
pub static GROUPS: [Group; 4] = [
    Group {
        name: ADMINISTRATORS,
        rules: ADMINISTRATOR_RULES,
    },
    Group {
        name: DNS_ADMINISTRATORS,
        rules: DNS_ADMINISTRATOR_RULES,
    },
    Group {
        name: DHCP_ADMINISTRATORS,
        rules: DHCP_ADMINISTRATOR_RULES,
    },
    Group {
        name: EVERYONE,
        rules: EVERYONE_RULES,
    },
];

fn builtin_group(name: &str) -> Option<&'static Group> {
    GROUPS
        .iter()
        .find(|group| group.name.eq_ignore_ascii_case(name.trim()))
}

pub fn is_builtin_group(name: &str) -> bool {
    builtin_group(name).is_some()
}

/// A custom (operator-defined) group and the permissions it grants.
///
/// Built-in groups live in code; custom groups are persisted in the auth
/// file (version 4 and later) and can be created, renamed and deleted at
/// runtime. Built-in names are reserved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupRecord {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default)]
    pub permissions: HashMap<Section, Permissions>,
    #[serde(default)]
    pub zone_permissions: HashMap<String, Permissions>,
}

impl GroupRecord {
    fn new(name: &str, description: &str) -> Self {
        Self {
            name: name.to_owned(),
            description: description.to_owned(),
            permissions: HashMap::new(),
            zone_permissions: HashMap::new(),
        }
    }

    fn permissions(&self, section: Section) -> Permissions {
        self.permissions.get(&section).copied().unwrap_or_default()
    }
}

/// Public, resolved view of a group (built-in or custom).
#[derive(Debug, Clone, Serialize)]
pub struct GroupView {
    pub name: String,
    pub description: String,
    /// Built-in groups are defined in code and cannot be renamed or deleted.
    pub builtin: bool,
    pub permissions: HashMap<Section, Permissions>,
    pub zone_permissions: HashMap<String, Permissions>,
    /// Members that currently belong to this group.
    pub members: Vec<String>,
}

/// Grants of one group by name: built-in rules first, then a custom record.
fn group_grant(groups: &[GroupRecord], name: &str, section: Section) -> Permissions {
    if let Some(builtin) = builtin_group(name) {
        return builtin.permissions(section);
    }
    groups
        .iter()
        .find(|group| group.name.eq_ignore_ascii_case(name.trim()))
        .map(|group| group.permissions(section))
        .unwrap_or_default()
}

/// Union of a user's own overrides and every grant from their groups.
fn effective(
    groups: &[String],
    overrides: &HashMap<Section, Permissions>,
    custom: &[GroupRecord],
    section: Section,
) -> Permissions {
    let mut permissions = overrides.get(&section).copied().unwrap_or_default();
    for group in groups {
        permissions |= group_grant(custom, group, section);
    }
    permissions
}

/// A user as persisted in the auth file. The password hash never leaves this
/// crate through the API: [`UserView`] is the public representation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRecord {
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hash: Option<String>,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_ttl_secs: Option<u64>,
    #[serde(default)]
    pub permissions: HashMap<Section, Permissions>,
    #[serde(default)]
    pub zone_permissions: HashMap<String, Permissions>,
    /// Where the account authenticates.
    #[serde(default)]
    pub user_type: UserType,
    /// Friendly name learned from LDAP/SSO or set by an administrator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Stable subject identifier of an SSO account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sso_identifier: Option<String>,
    /// TOTP secret (base32): pending until `totp_enabled`, then active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_secret: Option<String>,
    #[serde(default)]
    pub totp_enabled: bool,
}

/// Where a user account authenticates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UserType {
    /// Local password stored in the auth file (the default).
    #[default]
    Local,
    /// Credentials validated by an LDAP directory.
    Ldap,
    /// Created through OpenID Connect single sign-on.
    Sso,
}

impl UserType {
    pub fn as_str(self) -> &'static str {
        match self {
            UserType::Local => "local",
            UserType::Ldap => "ldap",
            UserType::Sso => "sso",
        }
    }
}

impl std::fmt::Display for UserType {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl UserRecord {
    fn new(username: &str, password_hash: String, groups: Vec<String>) -> Self {
        Self {
            username: username.to_owned(),
            password_hash: Some(password_hash),
            disabled: false,
            groups,
            session_ttl_secs: None,
            permissions: HashMap::new(),
            zone_permissions: HashMap::new(),
            user_type: UserType::Local,
            display_name: None,
            sso_identifier: None,
            totp_secret: None,
            totp_enabled: false,
        }
    }

    /// An account without a local password (LDAP or SSO).
    fn external(username: &str, user_type: UserType, groups: Vec<String>) -> Self {
        Self {
            username: username.to_owned(),
            password_hash: None,
            disabled: false,
            groups,
            session_ttl_secs: None,
            permissions: HashMap::new(),
            zone_permissions: HashMap::new(),
            user_type,
            display_name: None,
            sso_identifier: None,
            totp_secret: None,
            totp_enabled: false,
        }
    }

    pub fn effective(&self, custom: &[GroupRecord], section: Section) -> Permissions {
        effective(&self.groups, &self.permissions, custom, section)
    }

    /// A user counts as an administrator when they can modify the
    /// Administration section.
    pub fn is_administrator(&self, custom: &[GroupRecord]) -> bool {
        self.effective(custom, Section::Administration)
            .contains(Permissions::MODIFY)
    }
}

/// Public, hash-free view of a user returned by the API.
#[derive(Debug, Clone, Serialize)]
pub struct UserView {
    pub username: String,
    pub disabled: bool,
    pub groups: Vec<String>,
    pub session_ttl_secs: Option<u64>,
    pub permissions: HashMap<Section, Permissions>,
    pub zone_permissions: HashMap<String, Permissions>,
    pub user_type: UserType,
    pub display_name: Option<String>,
    pub totp_enabled: bool,
}

impl From<&UserRecord> for UserView {
    fn from(user: &UserRecord) -> Self {
        Self {
            username: user.username.clone(),
            disabled: user.disabled,
            groups: user.groups.clone(),
            session_ttl_secs: user.session_ttl_secs,
            permissions: user.permissions.clone(),
            zone_permissions: user.zone_permissions.clone(),
            user_type: user.user_type,
            display_name: user.display_name.clone(),
            totp_enabled: user.totp_enabled,
        }
    }
}

/// The authenticated identity behind a request.
///
/// A session principal is a snapshot of its user at authentication time; the
/// API token principal has full access for backwards compatibility.
#[derive(Debug, Clone)]
pub struct Principal {
    username: String,
    via_api_token: bool,
    groups: Vec<String>,
    permissions: HashMap<Section, Permissions>,
    zone_permissions: HashMap<String, Permissions>,
    full_access: bool,
}

impl Principal {
    #[cfg(test)]
    fn from_user(user: &UserRecord) -> Self {
        Self::from_user_with_groups(user, &[])
    }

    /// Resolve the principal snapshot, unioning the user's own overrides with
    /// the grants of every group they belong to (built-in and custom), so a
    /// later group edit cannot silently widen an existing session.
    fn from_user_with_groups(user: &UserRecord, custom: &[GroupRecord]) -> Self {
        let permissions: HashMap<Section, Permissions> = Section::ALL
            .into_iter()
            .map(|section| (section, user.effective(custom, section)))
            .collect();
        // Zone-level grants from groups are unioned into the snapshot too, so
        // the zone-scoped branch below sees the same effective rights.
        let mut zone_permissions = user.zone_permissions.clone();
        for name in &user.groups {
            if let Some(group) = custom
                .iter()
                .find(|group| group.name.eq_ignore_ascii_case(name.trim()))
            {
                for (zone, granted) in &group.zone_permissions {
                    let key = normalize_zone(zone);
                    let merged = zone_permissions
                        .get(&key)
                        .copied()
                        .unwrap_or_default()
                        .union(*granted);
                    zone_permissions.insert(key, merged);
                }
            }
        }
        Self {
            username: user.username.clone(),
            via_api_token: false,
            groups: user.groups.clone(),
            permissions,
            zone_permissions,
            full_access: false,
        }
    }

    fn api_token() -> Self {
        Self {
            username: "api-token".to_owned(),
            via_api_token: true,
            groups: Vec::new(),
            permissions: HashMap::new(),
            zone_permissions: HashMap::new(),
            full_access: true,
        }
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn via_api_token(&self) -> bool {
        self.via_api_token
    }

    /// Group memberships of the authenticated user (empty for the API token).
    pub fn groups(&self) -> &[String] {
        &self.groups
    }

    /// True for the API token principal, which bypasses all checks.
    pub fn is_full_access(&self) -> bool {
        self.full_access
    }

    /// Whether this principal may perform `flag` on `section`.
    ///
    /// For zone-scoped operations (`section == Zones` and `zone` set), a user
    /// that has any zone-level overrides must be granted the flag on that
    /// specific zone; a missing entry denies the operation.
    pub fn can(&self, section: Section, flag: Permissions, zone: Option<&str>) -> bool {
        if self.full_access {
            return true;
        }
        if section == Section::Zones
            && let Some(zone) = zone
            && !self.zone_permissions.is_empty()
        {
            let wanted = normalize_zone(zone);
            return self
                .zone_permissions
                .iter()
                .find(|(name, _)| normalize_zone(name) == wanted)
                .is_some_and(|(_, permissions)| permissions.contains(flag));
        }
        self.permissions
            .get(&section)
            .copied()
            .unwrap_or_default()
            .contains(flag)
    }
}

#[derive(Debug, Clone)]
pub struct Session {
    pub username: String,
    pub created: Instant,
    pub expires: Instant,
}

/// A live session as shown in the administration view.
#[derive(Debug, Clone, Serialize)]
pub struct SessionSummary {
    /// Opaque identifier (hash prefix) used to revoke the session.
    pub id: String,
    pub username: String,
    pub expires_in_secs: u64,
    pub ttl_secs: u64,
}

#[derive(Debug, Clone)]
struct Failure {
    count: u32,
    last: Instant,
    locked_until: Option<Instant>,
}

/// Lockout key: attempts are tracked per client address and user name, so one
/// noisy client cannot lock everyone out and one account cannot be locked from
/// a different address.
type FailureKey = (IpAddr, String);

/// Result of loading the auth state.
#[derive(Debug)]
pub struct AuthInit {
    pub service: AuthService,
    /// Present only when no password was configured and one was generated.
    pub generated_password: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthFile {
    #[serde(default = "auth_file_version")]
    version: u32,
    /// Legacy v1 field, migrated into a user on load and never written back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    admin_password_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    api_token_hash: Option<String>,
    #[serde(default)]
    users: Vec<UserRecord>,
    /// Custom groups (version 4+). Built-in groups live in code.
    #[serde(default)]
    groups: Vec<GroupRecord>,
}

impl Default for AuthFile {
    fn default() -> Self {
        Self {
            version: AUTH_FILE_VERSION,
            admin_password_hash: None,
            api_token_hash: None,
            users: Vec::new(),
            groups: Vec::new(),
        }
    }
}

impl AuthFile {
    /// Look a group up by name, case-insensitively.
    fn group(&self, name: &str) -> Option<&GroupRecord> {
        let wanted = name.trim();
        self.groups
            .iter()
            .find(|group| group.name.eq_ignore_ascii_case(wanted))
    }

    /// Whether `name` is a known group (built-in or custom).
    fn has_group(&self, name: &str) -> bool {
        is_builtin_group(name) || self.group(name).is_some()
    }
}

fn auth_file_version() -> u32 {
    AUTH_FILE_VERSION
}

/// Authentication, sessions and user storage shared by the API.
#[derive(Debug)]
pub struct AuthService {
    path: PathBuf,
    file: RwLock<AuthFile>,
    sessions: RwLock<HashMap<String, Session>>,
    failures: Mutex<HashMap<FailureKey, Failure>>,
    session_ttl: Duration,
    ldap: crate::config::LdapConfig,
    sso: crate::config::SsoConfig,
    /// Last TOTP time step accepted per user, to refuse replayed codes.
    totp_steps: Mutex<HashMap<String, u64>>,
}

impl AuthService {
    /// Load (or initialize) auth state from `config.auth_file`.
    ///
    /// Older auth files are migrated in place. `TDNS_ADMIN_PASSWORD`, when
    /// set, overrides the stored admin password.
    pub fn load(config: &ApiConfig) -> Result<AuthInit> {
        let path = config.auth_file.clone();
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)?;
        }

        let mut file = match std::fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str::<AuthFile>(&text).map_err(|error| {
                Error::Auth(format!("invalid auth file {}: {error}", path.display()))
            })?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => AuthFile::default(),
            Err(error) => {
                return Err(Error::Auth(format!(
                    "cannot read auth file {}: {error}",
                    path.display()
                )));
            }
        };

        let mut dirty = migrate(&mut file);
        let mut generated_password = None;

        if let Ok(password) = std::env::var("TDNS_ADMIN_PASSWORD")
            && !password.is_empty()
        {
            validate_password(&password)?;
            let hash = hash_password(&password)?;
            match file
                .users
                .iter_mut()
                .find(|user| user.username == DEFAULT_USER)
            {
                Some(user) => {
                    user.password_hash = Some(hash);
                    user.disabled = false;
                }
                None => file.users.push(UserRecord::new(
                    DEFAULT_USER,
                    hash,
                    vec![ADMINISTRATORS.to_owned()],
                )),
            }
            dirty = true;
        } else if file.users.is_empty() {
            let password = random_token();
            file.users.push(UserRecord::new(
                DEFAULT_USER,
                hash_password(&password)?,
                vec![ADMINISTRATORS.to_owned()],
            ));
            generated_password = Some(password);
            dirty = true;
        }

        if dirty || !path.exists() {
            persist(&path, &file)?;
        }

        Ok(AuthInit {
            service: Self {
                path,
                file: RwLock::new(file),
                sessions: RwLock::new(HashMap::new()),
                failures: Mutex::new(HashMap::new()),
                session_ttl: Duration::from_secs(config.session_ttl_secs.max(1)),
                ldap: config.ldap.clone(),
                sso: config.sso.clone(),
                totp_steps: Mutex::new(HashMap::new()),
            },
            generated_password,
        })
    }

    /// LDAP settings this service was loaded with.
    pub fn ldap_config(&self) -> &crate::config::LdapConfig {
        &self.ldap
    }

    /// SSO settings this service was loaded with.
    pub fn sso_config(&self) -> &crate::config::SsoConfig {
        &self.sso
    }

    /// Verify the default admin password. Kept for callers that predate user
    /// accounts; prefer [`AuthService::verify_user_password`].
    pub fn verify_password(&self, password: &str) -> bool {
        self.verify_user_password(DEFAULT_USER, password)
    }

    pub fn verify_user_password(&self, username: &str, password: &str) -> bool {
        let username = username.trim().to_ascii_lowercase();
        let Some(user) = self.user(&username) else {
            return false;
        };
        match user.password_hash {
            Some(hash) => verify_password(password, &hash),
            None => false,
        }
    }

    /// Attempt a login. `username` defaults to `admin`; `totp` is required
    /// when the account has two-factor authentication enabled. Returns a
    /// session token on success.
    ///
    /// Local accounts check the stored Argon2id hash; LDAP accounts bind
    /// against the directory (and are provisioned on first login when
    /// `allow_signup` is set); SSO accounts cannot log in with a password.
    pub async fn login(
        &self,
        username: Option<&str>,
        password: &str,
        totp: Option<&str>,
        client: IpAddr,
    ) -> Result<String> {
        let username = username
            .map(|username| username.trim().to_ascii_lowercase())
            .unwrap_or_else(|| DEFAULT_USER.to_owned());
        let key = (client, username.clone());

        if let Some(retry_after) = self.retry_after(&key) {
            return Err(Error::Auth(format!(
                "too many failed attempts, retry in {} seconds",
                retry_after.as_secs().max(1)
            )));
        }

        let Some(user) = self.user(&username) else {
            // Spend the same Argon2 work as a real account so the response
            // time does not reveal whether the user name exists.
            dummy_password_check(password);
            return self.ldap_signup(&username, password, totp, &key).await;
        };
        if user.disabled {
            // Spend the same Argon2 work as an enabled account so the response
            // time does not reveal that the account exists but is disabled.
            match user.password_hash.as_deref() {
                Some(hash) if user.user_type == UserType::Local => {
                    let _ = verify_password(password, hash);
                }
                _ => dummy_password_check(password),
            }
            self.record_failure(&key);
            return Err(Error::Auth("invalid credentials".into()));
        }

        match user.user_type {
            UserType::Local => {
                let Some(hash) = user.password_hash.as_deref() else {
                    dummy_password_check(password);
                    self.record_failure(&key);
                    return Err(Error::Auth("invalid credentials".into()));
                };
                if !verify_password(password, hash) {
                    self.record_failure(&key);
                    return Err(Error::Auth("invalid credentials".into()));
                }
            }
            UserType::Ldap => {
                if let Err(error) = self.ldap_reauthenticate(&user, password).await {
                    // Wrong directory credentials must count toward the same
                    // lockout as local password failures.
                    self.record_failure(&key);
                    return Err(error);
                }
            }
            UserType::Sso => {
                // SSO accounts have no local credentials.
                dummy_password_check(password);
                self.record_failure(&key);
                return Err(Error::Auth(
                    "this account signs in through single sign-on".into(),
                ));
            }
        }

        self.check_totp(&user, totp, &key)?;
        self.clear_failures(&key);
        self.create_session(&username)
    }

    /// Validate a TOTP code for `username`, honouring replay protection.
    /// Returns `Ok(())` when the account has no TOTP enabled.
    pub fn verify_totp(&self, username: &str, code: &str) -> bool {
        let username = username.trim().to_ascii_lowercase();
        let Some(user) = self.user(&username) else {
            return false;
        };
        if !user.totp_enabled {
            return true;
        }
        let Some(secret) = user.totp_secret.as_deref().and_then(totp::decode_secret) else {
            return false;
        };
        let Some(step) = totp::verify_step(&secret, code, totp::unix_now()) else {
            return false;
        };
        let mut steps = match self.totp_steps.lock() {
            Ok(steps) => steps,
            Err(_) => return false,
        };
        if steps.get(&username).is_some_and(|last| step <= *last) {
            return false;
        }
        steps.insert(username, step);
        true
    }

    /// Verify a TOTP code for an already-authenticated action, applying the
    /// same per-client and per-user failure lockout as login so the second
    /// factor cannot be brute-forced through a stolen session.
    pub fn verify_totp_limited(&self, username: &str, code: &str, client: IpAddr) -> Result<()> {
        let username = username.trim().to_ascii_lowercase();
        let key = (client, username.clone());
        if let Some(retry_after) = self.retry_after(&key) {
            return Err(Error::Auth(format!(
                "too many failed attempts, retry in {} seconds",
                retry_after.as_secs().max(1)
            )));
        }
        if !self.verify_totp(&username, code) {
            self.record_failure(&key);
            return Err(Error::Auth("invalid two-factor authentication code".into()));
        }
        self.clear_failures(&key);
        Ok(())
    }

    /// Enforce TOTP at login: a missing code when one is required is
    /// reported as [`Error::TotpRequired`] so the client can prompt.
    fn check_totp(&self, user: &UserRecord, code: Option<&str>, key: &FailureKey) -> Result<()> {
        if !user.totp_enabled {
            return Ok(());
        }
        let Some(code) = code.map(str::trim).filter(|code| !code.is_empty()) else {
            return Err(Error::TotpRequired);
        };
        if !self.verify_totp(&user.username, code) {
            self.record_failure(key);
            return Err(Error::Auth("invalid two-factor authentication code".into()));
        }
        Ok(())
    }

    /// First login of an LDAP user: authenticate against the directory and
    /// create the local account when the policy allows it.
    async fn ldap_signup(
        &self,
        username: &str,
        password: &str,
        totp: Option<&str>,
        key: &FailureKey,
    ) -> Result<String> {
        if !self.ldap.enabled || !self.ldap.allow_signup {
            self.record_failure(key);
            return Err(Error::Auth("invalid credentials".into()));
        }
        let info = match self.ldap_authenticate(username, password).await {
            Ok(info) => info,
            Err(error) => {
                self.record_failure(key);
                return Err(error);
            }
        };
        let mapped = mapped_groups(&self.ldap.group_map, &info.groups);
        if self.ldap.allow_signup_only_for_mapped_users
            && !self.ldap.group_map.is_empty()
            && mapped.is_empty()
        {
            warn!(username, "LDAP signup rejected: no mapped group");
            self.record_failure(key);
            return Err(Error::Auth("invalid credentials".into()));
        }
        let groups = if self.ldap.group_map.is_empty() {
            vec![EVERYONE.to_owned()]
        } else {
            with_everyone(mapped)
        };

        let record = {
            let username = normalize_username(username)?;
            self.mutate(|file| {
                if file.users.iter().any(|user| user.username == username) {
                    return Err(Error::Auth("invalid credentials".into()));
                }
                let mut user = UserRecord::external(&username, UserType::Ldap, groups);
                user.display_name = Some(info.display_name.clone());
                let record = user.clone();
                file.users.push(user);
                Ok(record)
            })?
        };
        self.check_totp(&record, totp, key)?;
        self.clear_failures(key);
        self.create_session(&record.username)
    }

    /// Re-authenticate an existing LDAP account and refresh its groups.
    async fn ldap_reauthenticate(&self, user: &UserRecord, password: &str) -> Result<()> {
        if !self.ldap.enabled {
            return Err(Error::Auth("LDAP authentication is not configured".into()));
        }
        let info = self.ldap_authenticate(&user.username, password).await?;
        if !self.ldap.group_map.is_empty() {
            let groups = with_everyone(mapped_groups(&self.ldap.group_map, &info.groups));
            self.set_user_groups(&user.username, &groups)?;
        }
        if info.display_name != user.display_name.clone().unwrap_or_default() {
            self.mutate(|file| {
                if let Some(record) = file
                    .users
                    .iter_mut()
                    .find(|record| record.username == user.username)
                {
                    record.display_name = Some(info.display_name.clone());
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Run one LDAP authentication, hiding directory details from the caller.
    async fn ldap_authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<crate::ldap::LdapUser> {
        let authenticator = crate::ldap::LdapAuthenticator::new(&self.ldap)?;
        match authenticator.authenticate(username, password).await {
            Ok(info) => Ok(info),
            Err(crate::ldap::LdapError::InvalidCredentials(detail)) => {
                warn!(username, %detail, "LDAP authentication failed");
                Err(Error::Auth("invalid credentials".into()))
            }
            Err(crate::ldap::LdapError::Unavailable(detail)) => {
                warn!(username, %detail, "LDAP authentication unavailable");
                Err(Error::Auth(
                    "authentication service unavailable, contact your administrator".into(),
                ))
            }
        }
    }

    /// Create a session for an already-authenticated user (SSO, LDAP).
    pub fn create_session(&self, username: &str) -> Result<String> {
        let username = username.trim().to_ascii_lowercase();
        let user = self
            .user(&username)
            .ok_or_else(|| Error::Auth("invalid credentials".into()))?;
        if user.disabled {
            return Err(Error::Auth("user account is disabled".into()));
        }
        let ttl = user
            .session_ttl_secs
            .filter(|seconds| *seconds > 0)
            .map(Duration::from_secs)
            .unwrap_or(self.session_ttl);
        let token = random_token();
        let now = Instant::now();
        let session = Session {
            username,
            created: now,
            expires: now + ttl,
        };
        if let Ok(mut sessions) = self.sessions.write() {
            sessions.retain(|_, session| session.expires > now);
            if sessions.len() >= MAX_SESSIONS
                && let Some(oldest) = sessions
                    .iter()
                    .min_by_key(|(_, session)| session.created)
                    .map(|(token, _)| token.clone())
            {
                sessions.remove(&oldest);
            }
            sessions.insert(hash_token(&token), session);
        }
        Ok(token)
    }

    pub fn validate_session(&self, token: &str) -> Option<Session> {
        let now = Instant::now();
        let key = hash_token(token);
        let mut sessions = self.sessions.write().ok()?;
        sessions.retain(|_, session| session.expires > now);
        sessions.get(&key).cloned()
    }

    pub fn logout(&self, token: &str) {
        if let Ok(mut sessions) = self.sessions.write() {
            sessions.remove(&hash_token(token));
        }
    }

    /// Live sessions for the administration view, newest expiry last.
    pub fn list_sessions(&self) -> Vec<SessionSummary> {
        let now = Instant::now();
        let Ok(mut sessions) = self.sessions.write() else {
            return Vec::new();
        };
        sessions.retain(|_, session| session.expires > now);
        let mut out: Vec<SessionSummary> = sessions
            .iter()
            .map(|(key, session)| SessionSummary {
                id: key.chars().take(16).collect(),
                username: session.username.clone(),
                expires_in_secs: session.expires.saturating_duration_since(now).as_secs(),
                ttl_secs: session
                    .expires
                    .saturating_duration_since(session.created)
                    .as_secs(),
            })
            .collect();
        out.sort_by(|left, right| {
            left.username
                .cmp(&right.username)
                .then_with(|| left.id.cmp(&right.id))
        });
        out
    }

    /// Revoke sessions whose id starts with `id` (as returned by
    /// [`list_sessions`]). Returns the number of sessions removed.
    pub fn revoke_sessions(&self, id: &str) -> usize {
        if id.is_empty() {
            return 0;
        }
        let Ok(mut sessions) = self.sessions.write() else {
            return 0;
        };
        let before = sessions.len();
        sessions.retain(|key, _| !key.starts_with(id));
        before - sessions.len()
    }

    /// Resolve a bearer token into the identity behind the request.
    pub fn authenticate(&self, token: &str) -> Option<Principal> {
        if let Some(session) = self.validate_session(token) {
            let file = self.file.read().ok()?;
            let user = file
                .users
                .iter()
                .find(|user| user.username == session.username)?;
            if user.disabled {
                return None;
            }
            return Some(Principal::from_user_with_groups(user, &file.groups));
        }
        self.api_token_valid(token).then(Principal::api_token)
    }

    pub fn api_token_valid(&self, token: &str) -> bool {
        let stored = self
            .file
            .read()
            .ok()
            .and_then(|file| file.api_token_hash.clone());
        match stored {
            Some(stored) => constant_time_eq(&hash_token(token), &stored),
            None => false,
        }
    }

    /// Create (or replace) the API token and return it once.
    pub fn rotate_api_token(&self) -> Result<String> {
        let token = random_token();
        let mut file = self
            .file
            .write()
            .map_err(|_| Error::Auth("auth state lock poisoned".into()))?;
        file.api_token_hash = Some(hash_token(&token));
        persist(&self.path, &file)?;
        Ok(token)
    }

    pub fn revoke_api_token(&self) -> Result<()> {
        let mut file = self
            .file
            .write()
            .map_err(|_| Error::Auth("auth state lock poisoned".into()))?;
        file.api_token_hash = None;
        persist(&self.path, &file)?;
        Ok(())
    }

    pub fn has_api_token(&self) -> bool {
        self.file
            .read()
            .map(|file| file.api_token_hash.is_some())
            .unwrap_or(false)
    }

    /// Change the default admin password. Existing sessions stay valid.
    pub fn set_password(&self, password: &str) -> Result<()> {
        self.set_user_password(DEFAULT_USER, password)
    }

    pub fn set_user_password(&self, username: &str, password: &str) -> Result<()> {
        let username = normalize_username(username)?;
        validate_password(password)?;
        let hash = hash_password(password)?;
        self.mutate(|file| {
            let user = file
                .users
                .iter_mut()
                .find(|user| user.username == username)
                .ok_or_else(|| Error::Auth(format!("user {username} not found")))?;
            match user.user_type {
                UserType::Local => {}
                UserType::Ldap => {
                    return Err(Error::Auth(
                        "the password of an LDAP user is managed by the directory".into(),
                    ));
                }
                UserType::Sso => {
                    return Err(Error::Auth(
                        "the password of an SSO user is managed by the identity provider".into(),
                    ));
                }
            }
            user.password_hash = Some(hash);
            Ok(())
        })
    }

    /// Hash-free list of all users.
    pub fn users(&self) -> Vec<UserView> {
        self.file
            .read()
            .map(|file| file.users.iter().map(UserView::from).collect())
            .unwrap_or_default()
    }

    /// All groups: the four built-ins (with their code-defined rules) followed
    /// by custom groups, each listing its current members.
    pub fn groups(&self) -> Vec<GroupView> {
        let Ok(file) = self.file.read() else {
            return Vec::new();
        };
        let members_of = |name: &str| -> Vec<String> {
            file.users
                .iter()
                .filter(|user| user.groups.iter().any(|group| group == name))
                .map(|user| user.username.clone())
                .collect()
        };
        let mut views: Vec<GroupView> = GROUPS
            .iter()
            .map(|group| GroupView {
                name: group.name.to_owned(),
                description: builtin_description(group.name).to_owned(),
                builtin: true,
                permissions: Section::ALL
                    .into_iter()
                    .filter_map(|section| {
                        let granted = group.permissions(section);
                        (!granted.is_empty()).then_some((section, granted))
                    })
                    .collect(),
                zone_permissions: HashMap::new(),
                members: members_of(group.name),
            })
            .collect();
        for group in &file.groups {
            views.push(GroupView {
                name: group.name.clone(),
                description: group.description.clone(),
                builtin: false,
                permissions: group.permissions.clone(),
                zone_permissions: group.zone_permissions.clone(),
                members: members_of(&group.name),
            });
        }
        views
    }

    /// One group by name (case-insensitive).
    pub fn group_view(&self, name: &str) -> Option<GroupView> {
        self.groups()
            .into_iter()
            .find(|group| group.name.eq_ignore_ascii_case(name.trim()))
    }

    /// Create a custom group. Built-in names are reserved.
    pub fn create_group(
        &self,
        name: &str,
        description: &str,
        permissions: &HashMap<Section, Permissions>,
        zone_permissions: &HashMap<String, Permissions>,
    ) -> Result<GroupView> {
        let name = normalize_group_name(name)?;
        self.mutate(|file| {
            if file.has_group(&name) {
                return Err(Error::Auth(format!("group {name} already exists")));
            }
            if file.groups.len() >= MAX_GROUPS {
                return Err(Error::Auth(format!(
                    "at most {MAX_GROUPS} custom groups are supported"
                )));
            }
            let mut record = GroupRecord::new(&name, description.trim());
            record.permissions = permissions.clone();
            record.zone_permissions = normalize_zone_permissions(zone_permissions);
            file.groups.push(record);
            Ok(())
        })?;
        self.group_view(&name)
            .ok_or_else(|| Error::Auth("group disappeared after creation".into()))
    }

    /// Rename a custom group and rewrite every membership. Built-in groups
    /// cannot be renamed.
    pub fn rename_group(&self, name: &str, new_name: &str) -> Result<GroupView> {
        let new_name = normalize_group_name(new_name)?;
        self.mutate(|file| {
            if is_builtin_group(name) {
                return Err(Error::Auth("built-in groups cannot be renamed".into()));
            }
            if is_builtin_group(&new_name) || file.has_group(&new_name) {
                return Err(Error::Auth(format!("group {new_name} already exists")));
            }
            let record = file
                .groups
                .iter_mut()
                .find(|group| group.name.eq_ignore_ascii_case(name.trim()))
                .ok_or_else(|| Error::Auth(format!("group {name:?} not found")))?;
            let previous = std::mem::replace(&mut record.name, new_name.clone());
            for user in &mut file.users {
                for group in &mut user.groups {
                    if group.eq_ignore_ascii_case(&previous) {
                        *group = new_name.clone();
                    }
                }
            }
            Ok(())
        })?;
        self.group_view(&new_name)
            .ok_or_else(|| Error::Auth("group disappeared after rename".into()))
    }

    /// Delete a custom group and strip it from every user. Built-in groups
    /// cannot be deleted, and the last administrator is protected.
    pub fn delete_group(&self, name: &str) -> Result<()> {
        self.mutate(|file| {
            if is_builtin_group(name) {
                return Err(Error::Auth("built-in groups cannot be deleted".into()));
            }
            let index = file
                .groups
                .iter()
                .position(|group| group.name.eq_ignore_ascii_case(name.trim()))
                .ok_or_else(|| Error::Auth(format!("group {name:?} not found")))?;
            let removed = file.groups.remove(index);
            for user in &mut file.users {
                user.groups
                    .retain(|group| !group.eq_ignore_ascii_case(&removed.name));
            }
            if !file
                .users
                .iter()
                .any(|user| !user.disabled && user.is_administrator(&file.groups))
            {
                return Err(Error::Auth(
                    "cannot delete a group that is the last source of administrator rights".into(),
                ));
            }
            Ok(())
        })
    }

    /// Replace a custom group's permissions (section and per-zone grants).
    pub fn set_group_permissions(
        &self,
        name: &str,
        permissions: &HashMap<Section, Permissions>,
        zone_permissions: &HashMap<String, Permissions>,
    ) -> Result<GroupView> {
        self.mutate(|file| {
            if is_builtin_group(name) {
                return Err(Error::Auth("built-in groups have fixed permissions".into()));
            }
            let record = file
                .groups
                .iter_mut()
                .find(|group| group.name.eq_ignore_ascii_case(name.trim()))
                .ok_or_else(|| Error::Auth(format!("group {name:?} not found")))?;
            record.permissions = permissions
                .iter()
                .filter(|(_, granted)| !granted.is_empty())
                .map(|(section, granted)| (*section, *granted))
                .collect();
            record.zone_permissions = normalize_zone_permissions(zone_permissions);
            if !file
                .users
                .iter()
                .any(|user| !user.disabled && user.is_administrator(&file.groups))
            {
                return Err(Error::Auth(
                    "cannot remove the last source of administrator rights".into(),
                ));
            }
            Ok(())
        })?;
        self.group_view(name)
            .ok_or_else(|| Error::Auth("group disappeared after update".into()))
    }

    /// Set a custom group's description.
    pub fn set_group_description(&self, name: &str, description: &str) -> Result<GroupView> {
        self.mutate(|file| {
            if is_builtin_group(name) {
                return Err(Error::Auth(
                    "built-in groups have fixed descriptions".into(),
                ));
            }
            let record = file
                .groups
                .iter_mut()
                .find(|group| group.name.eq_ignore_ascii_case(name.trim()))
                .ok_or_else(|| Error::Auth(format!("group {name:?} not found")))?;
            record.description = description.trim().to_owned();
            Ok(())
        })?;
        self.group_view(name)
            .ok_or_else(|| Error::Auth("group disappeared after update".into()))
    }

    /// Replace a custom group's member list, syncing it into every user
    /// record. The last administrator is protected.
    pub fn set_group_members(&self, name: &str, members: &[String]) -> Result<GroupView> {
        let canonical = self
            .group_view(name)
            .ok_or_else(|| Error::Auth(format!("group {name:?} not found")))?;
        let wanted: Vec<String> = {
            let mut names = Vec::new();
            for member in members {
                let username = normalize_username(member)?;
                if !names.contains(&username) {
                    names.push(username);
                }
            }
            names
        };
        self.mutate(|file| {
            if canonical.builtin {
                return Err(Error::Auth(
                    "built-in group membership is derived from user records; use the user API"
                        .into(),
                ));
            }
            for user in &mut file.users {
                let should_member = wanted.contains(&user.username);
                let is_member = user
                    .groups
                    .iter()
                    .any(|group| group.eq_ignore_ascii_case(&canonical.name));
                match (should_member, is_member) {
                    (true, false) => user.groups.push(canonical.name.clone()),
                    (false, true) => user
                        .groups
                        .retain(|group| !group.eq_ignore_ascii_case(&canonical.name)),
                    _ => {}
                }
            }
            if !file
                .users
                .iter()
                .any(|user| !user.disabled && user.is_administrator(&file.groups))
            {
                return Err(Error::Auth(
                    "cannot remove the last source of administrator rights".into(),
                ));
            }
            Ok(())
        })?;
        self.group_view(&canonical.name)
            .ok_or_else(|| Error::Auth("group disappeared after update".into()))
    }

    pub fn user_view(&self, username: &str) -> Option<UserView> {
        let username = username.trim().to_ascii_lowercase();
        self.file
            .read()
            .ok()?
            .users
            .iter()
            .find(|user| user.username == username)
            .map(UserView::from)
    }

    pub fn has_user(&self, username: &str) -> bool {
        self.user_view(username).is_some()
    }

    pub fn create_user(
        &self,
        username: &str,
        password: &str,
        groups: &[String],
        disabled: bool,
    ) -> Result<UserView> {
        let username = normalize_username(username)?;
        validate_password(password)?;
        let hash = hash_password(password)?;
        self.mutate(|file| {
            let groups = normalize_groups_with(groups, |name| file.has_group(name))?;
            if file.users.iter().any(|user| user.username == username) {
                return Err(Error::Auth(format!("user {username} already exists")));
            }
            let mut user = UserRecord::new(&username, hash, groups);
            user.disabled = disabled;
            let view = UserView::from(&user);
            file.users.push(user);
            Ok(view)
        })
    }

    /// Delete a user. Refuses to delete the acting user or the last enabled
    /// administrator.
    pub fn delete_user(&self, username: &str, actor: &str) -> Result<()> {
        let username = normalize_username(username)?;
        let actor = actor.trim().to_ascii_lowercase();
        self.mutate(|file| {
            if username == actor {
                return Err(Error::Auth("cannot delete your own account".into()));
            }
            let index = file
                .users
                .iter()
                .position(|user| user.username == username)
                .ok_or_else(|| Error::Auth(format!("user {username} not found")))?;
            let target = &file.users[index];
            let other_admins = file
                .users
                .iter()
                .enumerate()
                .filter(|(candidate, user)| {
                    *candidate != index && !user.disabled && user.is_administrator(&file.groups)
                })
                .count();
            if !target.disabled && target.is_administrator(&file.groups) && other_admins == 0 {
                return Err(Error::Auth("cannot delete the last administrator".into()));
            }
            file.users.remove(index);
            Ok(())
        })
    }

    pub fn set_user_groups(&self, username: &str, groups: &[String]) -> Result<UserView> {
        let username = normalize_username(username)?;
        self.mutate(|file| {
            let groups = normalize_groups_with(groups, |name| file.has_group(name))?;
            let index = file
                .users
                .iter()
                .position(|user| user.username == username)
                .ok_or_else(|| Error::Auth(format!("user {username} not found")))?;
            let user = &file.users[index];
            let still_admin = !user.disabled
                && effective(
                    &groups,
                    &user.permissions,
                    &file.groups,
                    Section::Administration,
                )
                .contains(Permissions::MODIFY);
            let other_admins = file
                .users
                .iter()
                .enumerate()
                .filter(|(candidate, user)| {
                    *candidate != index && !user.disabled && user.is_administrator(&file.groups)
                })
                .count();
            if !user.disabled
                && user.is_administrator(&file.groups)
                && !still_admin
                && other_admins == 0
            {
                return Err(Error::Auth("cannot remove the last administrator".into()));
            }
            file.users[index].groups = groups;
            Ok(UserView::from(&file.users[index]))
        })
    }

    /// Enable or disable an account. Disabling the last enabled administrator
    /// is refused, so the server can never be locked out of its own API.
    pub fn set_user_disabled(&self, username: &str, disabled: bool) -> Result<UserView> {
        let username = normalize_username(username)?;
        self.mutate(|file| {
            let index = file
                .users
                .iter()
                .position(|user| user.username == username)
                .ok_or_else(|| Error::Auth(format!("user {username} not found")))?;
            let target = &file.users[index];
            if disabled && !target.disabled && target.is_administrator(&file.groups) {
                let other_admins = file
                    .users
                    .iter()
                    .enumerate()
                    .filter(|(candidate, user)| {
                        *candidate != index && !user.disabled && user.is_administrator(&file.groups)
                    })
                    .count();
                if other_admins == 0 {
                    return Err(Error::Auth("cannot disable the last administrator".into()));
                }
            }
            file.users[index].disabled = disabled;
            Ok(UserView::from(&file.users[index]))
        })
    }

    /// Whether TOTP is enabled for `username` (`None` when the user is
    /// unknown).
    pub fn totp_status(&self, username: &str) -> Option<bool> {
        let username = username.trim().to_ascii_lowercase();
        self.user(&username).map(|user| user.totp_enabled)
    }

    /// Start TOTP enrollment: generate a secret and store it as pending.
    /// Nothing changes for login until the user confirms a code with
    /// [`enable_totp`](Self::enable_totp).
    pub fn initialize_totp(&self, username: &str, issuer: &str) -> Result<TotpSetup> {
        let username = normalize_username(username)?;
        let secret = totp::generate_secret();
        let stored = secret.clone();
        self.mutate(|file| {
            let user = file
                .users
                .iter_mut()
                .find(|user| user.username == username)
                .ok_or_else(|| Error::Auth(format!("user {username} not found")))?;
            if user.user_type == UserType::Sso {
                return Err(Error::Auth(
                    "two-factor authentication is managed by the SSO provider".into(),
                ));
            }
            if user.totp_enabled {
                return Err(Error::Auth(
                    "two-factor authentication is already enabled".into(),
                ));
            }
            user.totp_secret = Some(stored);
            Ok(())
        })?;
        Ok(TotpSetup {
            otpauth_uri: totp::otpauth_uri(issuer, &username, &secret),
            secret,
        })
    }

    /// Confirm the pending TOTP secret with a code and enable it.
    pub fn enable_totp(&self, username: &str, code: &str) -> Result<()> {
        let username = normalize_username(username)?;
        let user = self
            .user(&username)
            .ok_or_else(|| Error::Auth(format!("user {username} not found")))?;
        if user.totp_enabled {
            return Err(Error::Auth(
                "two-factor authentication is already enabled".into(),
            ));
        }
        let secret = user
            .totp_secret
            .as_deref()
            .and_then(totp::decode_secret)
            .ok_or_else(|| Error::Auth("two-factor authentication was not initialized".into()))?;
        let step = totp::verify_step(&secret, code, totp::unix_now())
            .ok_or_else(|| Error::Auth("invalid two-factor authentication code".into()))?;
        self.mutate(|file| {
            let user = file
                .users
                .iter_mut()
                .find(|user| user.username == username)
                .ok_or_else(|| Error::Auth(format!("user {username} not found")))?;
            user.totp_enabled = true;
            Ok(())
        })?;
        // The code just used must not be usable again to log in.
        if let Ok(mut steps) = self.totp_steps.lock() {
            steps.insert(username, step);
        }
        Ok(())
    }

    /// Remove the TOTP secret and disable two-factor authentication.
    /// Authorization (self with proof, or an administrator) is the caller's
    /// responsibility.
    pub fn disable_totp(&self, username: &str) -> Result<()> {
        let username = normalize_username(username)?;
        self.mutate(|file| {
            let user = file
                .users
                .iter_mut()
                .find(|user| user.username == username)
                .ok_or_else(|| Error::Auth(format!("user {username} not found")))?;
            if !user.totp_enabled && user.totp_secret.is_none() {
                return Err(Error::Auth(
                    "two-factor authentication is not enabled".into(),
                ));
            }
            user.totp_enabled = false;
            user.totp_secret = None;
            Ok(())
        })?;
        if let Ok(mut steps) = self.totp_steps.lock() {
            steps.remove(&username);
        }
        Ok(())
    }

    /// Full user records (including password hashes and TOTP secrets), for
    /// cluster configuration snapshots. Never expose this through the API.
    pub fn export_users(&self) -> Vec<UserRecord> {
        self.file
            .read()
            .map(|file| file.users.clone())
            .unwrap_or_default()
    }

    /// Replace the whole user table (cluster configuration sync). The API
    /// token is kept, sessions are left alone (they re-resolve against the
    /// new table on each request), and a set without an enabled administrator
    /// is refused so a bad snapshot cannot lock the node out.
    pub fn replace_users(&self, users: Vec<UserRecord>) -> Result<usize> {
        let custom = self
            .file
            .read()
            .map(|file| file.groups.clone())
            .unwrap_or_default();
        let mut normalized: Vec<UserRecord> = Vec::with_capacity(users.len());
        for mut user in users {
            user.username = normalize_username(&user.username)?;
            // Local memberships must exist: built-in groups or a custom group
            // that is already defined on this node.
            let known = |name: &str| {
                is_builtin_group(name) || custom.iter().any(|group| group.name == name)
            };
            user.groups = normalize_groups_with(&user.groups, known)?;
            if normalized
                .iter()
                .any(|existing| existing.username == user.username)
            {
                return Err(Error::Auth(format!(
                    "duplicate user {:?} in synced users",
                    user.username
                )));
            }
            normalized.push(user);
        }
        if !normalized
            .iter()
            .any(|user| !user.disabled && user.is_administrator(&custom))
        {
            return Err(Error::Auth(
                "refusing to apply a user table without an enabled administrator".into(),
            ));
        }
        let count = normalized.len();
        self.mutate(|file| {
            file.users = normalized;
            Ok(())
        })?;
        Ok(count)
    }

    /// Identity claims handed over by the SSO callback.
    pub fn sso_provision(&self, identity: &SsoIdentity) -> Result<String> {
        let mapped = mapped_groups(&self.sso.group_map, &identity.groups);
        let existing = self.file.read().ok().and_then(|file| {
            file.users
                .iter()
                .find(|user| {
                    user.user_type == UserType::Sso
                        && user.sso_identifier.as_deref() == Some(identity.subject.as_str())
                })
                .cloned()
        });
        if let Some(user) = existing {
            if user.disabled {
                return Err(Error::Auth("user account is disabled".into()));
            }
            let managed = self.sso.managed_groups && !self.sso.group_map.is_empty();
            self.mutate(|file| {
                let record = file
                    .users
                    .iter_mut()
                    .find(|record| record.username == user.username)
                    .ok_or_else(|| Error::Auth("user not found".into()))?;
                if identity.display_name.is_some() {
                    record.display_name = identity.display_name.clone();
                }
                if managed {
                    record.groups = with_everyone(mapped.clone());
                }
                Ok(())
            })?;
            return Ok(user.username);
        }

        if !self.sso.allow_signup {
            return Err(Error::Auth(
                "single sign-on succeeded but new user sign up is disabled".into(),
            ));
        }
        if self.sso.allow_signup_only_for_mapped_users
            && !self.sso.group_map.is_empty()
            && mapped.is_empty()
        {
            return Err(Error::Auth(
                "single sign-on succeeded but sign up is restricted to members of mapped groups"
                    .into(),
            ));
        }
        let username = self
            .pick_sso_username(identity)
            .ok_or_else(|| Error::Auth("no available local username for the SSO user".into()))?;
        let groups = if self.sso.group_map.is_empty() {
            vec![EVERYONE.to_owned()]
        } else {
            with_everyone(mapped)
        };
        let mut record = UserRecord::external(&username, UserType::Sso, groups);
        record.display_name = identity.display_name.clone();
        record.sso_identifier = Some(identity.subject.clone());
        self.mutate(|file| {
            if file.users.iter().any(|user| user.username == username) {
                return Err(Error::Auth(
                    "no available local username for the SSO user".into(),
                ));
            }
            file.users.push(record);
            Ok(())
        })?;
        Ok(username)
    }

    /// First candidate that is a valid local username and not taken: the
    /// provider's username hint, then the email local part.
    fn pick_sso_username(&self, identity: &SsoIdentity) -> Option<String> {
        let mut candidates = Vec::new();
        if let Some(hint) = identity.username.as_deref() {
            candidates.push(hint.to_owned());
        }
        if let Some(email) = identity.email.as_deref()
            && let Some((local, _)) = email.split_once('@')
        {
            candidates.push(local.to_owned());
        }
        for candidate in candidates {
            let Ok(candidate) = normalize_username(&candidate) else {
                continue;
            };
            if !self.has_user(&candidate) {
                return Some(candidate);
            }
        }
        None
    }

    fn user(&self, username: &str) -> Option<UserRecord> {
        self.file
            .read()
            .ok()?
            .users
            .iter()
            .find(|user| user.username == username)
            .cloned()
    }

    /// Apply `change` under the write lock and persist the result.
    ///
    /// The change is transactional: when the closure or the write fails the
    /// in-memory state is rolled back to the pre-call snapshot, so a rejected
    /// edit (for example one that would remove the last administrator) never
    /// leaves a half-applied change behind.
    fn mutate<T>(&self, change: impl FnOnce(&mut AuthFile) -> Result<T>) -> Result<T> {
        let mut file = self
            .file
            .write()
            .map_err(|_| Error::Auth("auth state lock poisoned".into()))?;
        let snapshot = file.clone();
        let value = match change(&mut file) {
            Ok(value) => value,
            Err(error) => {
                *file = snapshot;
                return Err(error);
            }
        };
        if let Err(error) = persist(&self.path, &file) {
            *file = snapshot;
            return Err(error);
        }
        Ok(value)
    }

    fn retry_after(&self, key: &FailureKey) -> Option<Duration> {
        let failures = self.failures.lock().ok()?;
        let failure = failures.get(key)?;
        let now = Instant::now();
        if let Some(until) = failure.locked_until
            && until > now
        {
            return Some(until - now);
        }
        if failure.last.elapsed() > FAILURE_WINDOW {
            return None;
        }
        None
    }

    fn record_failure(&self, key: &FailureKey) {
        let Ok(mut failures) = self.failures.lock() else {
            return;
        };
        let now = Instant::now();
        failures.retain(|_, failure| now.duration_since(failure.last) < FAILURE_WINDOW);
        if !failures.contains_key(key) && failures.len() >= MAX_FAILURE_KEYS {
            // Evict the least recently active key instead of clearing the map,
            // so active lockouts stay in force.
            if let Some(oldest) = failures
                .iter()
                .min_by_key(|(_, failure)| failure.last)
                .map(|(candidate, _)| candidate.clone())
            {
                failures.remove(&oldest);
            }
        }
        let failure = failures.entry(key.clone()).or_insert(Failure {
            count: 0,
            last: now,
            locked_until: None,
        });
        failure.count = failure.count.saturating_add(1);
        failure.last = now;
        if failure.count >= MAX_FAILURES {
            let exponent = failure.count - MAX_FAILURES;
            let seconds = 30u64.saturating_mul(1u64 << exponent.min(5)).min(900);
            failure.locked_until = Some(now + Duration::from_secs(seconds));
            warn!(
                client = %key.0,
                username = %key.1,
                failures = failure.count,
                "login temporarily locked"
            );
        }
    }

    fn clear_failures(&self, key: &FailureKey) {
        if let Ok(mut failures) = self.failures.lock() {
            failures.remove(key);
        }
    }
}

/// Secret and provisioning URI returned when TOTP enrollment starts.
#[derive(Debug, Clone, Serialize)]
pub struct TotpSetup {
    pub secret: String,
    pub otpauth_uri: String,
}

/// Identity claims handed over by the SSO callback.
#[derive(Debug, Clone, Default)]
pub struct SsoIdentity {
    /// Stable provider subject (`sub`).
    pub subject: String,
    /// Provider's preferred user name, if any.
    pub username: Option<String>,
    pub email: Option<String>,
    pub display_name: Option<String>,
    /// Provider groups or roles.
    pub groups: Vec<String>,
}

/// Map provider group names to local group names, preserving order and
/// dropping duplicates and unknown targets.
fn mapped_groups(
    map: &std::collections::BTreeMap<String, String>,
    remote: &[String],
) -> Vec<String> {
    let mut groups: Vec<String> = Vec::new();
    for remote_group in remote {
        let Some(local) = map.get(remote_group) else {
            continue;
        };
        let Some(local) = builtin_group(local) else {
            continue;
        };
        if !groups.iter().any(|existing| existing == local.name) {
            groups.push(local.name.to_owned());
        }
    }
    groups
}

/// Add the implicit `Everyone` membership.
fn with_everyone(mut groups: Vec<String>) -> Vec<String> {
    if !groups.iter().any(|group| group == EVERYONE) {
        groups.push(EVERYONE.to_owned());
    }
    groups
}

/// Validate and canonicalize a user name: 1..=64 characters of `[a-z0-9._-]`,
/// case-insensitive, stored lowercase.
pub fn normalize_username(raw: &str) -> Result<String> {
    let username = raw.trim().to_ascii_lowercase();
    let valid = !username.is_empty()
        && username.chars().count() <= MAX_USERNAME_CHARS
        && username.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-')
        });
    if valid {
        Ok(username)
    } else {
        Err(Error::Auth(format!(
            "invalid username {raw:?}: use 1-{MAX_USERNAME_CHARS} characters of a-z, 0-9, '.', '_' or '-'"
        )))
    }
}

fn validate_password(password: &str) -> Result<()> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(Error::Auth(format!(
            "password must be at least {MIN_PASSWORD_CHARS} characters"
        )));
    }
    Ok(())
}

/// Canonicalize group names and reject unknown ones.
/// Validate and canonicalize a group name: 1..=255 characters, no control
/// characters, whitespace trimmed. Built-in names keep their code spelling and
/// custom names are stored as given (lookup is case-insensitive).
pub fn normalize_group_name(raw: &str) -> Result<String> {
    let name = raw.trim();
    let valid = !name.is_empty()
        && name.chars().count() <= MAX_GROUP_NAME_CHARS
        && !name.chars().any(|character| character.is_control());
    if !valid {
        return Err(Error::Auth(format!("invalid group name {raw:?}")));
    }
    if let Some(builtin) = builtin_group(name) {
        return Ok(builtin.name.to_owned());
    }
    Ok(name.to_owned())
}

/// Validate and canonicalize group memberships against the groups that exist
/// (`known` decides). Built-in spellings are normalized; custom names are
/// deduplicated case-insensitively while keeping the first spelling seen.
fn normalize_groups_with(groups: &[String], known: impl Fn(&str) -> bool) -> Result<Vec<String>> {
    let mut normalized: Vec<String> = Vec::new();
    for group in groups {
        let name = normalize_group_name(group)?;
        if !known(&name) {
            return Err(Error::Auth(format!("unknown group {group:?}")));
        }
        if !normalized
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&name))
        {
            normalized.push(name);
        }
    }
    Ok(normalized)
}

/// Memberships validated against the built-in groups only (used where no
/// auth file is available, e.g. provider group maps).
#[cfg(test)]
fn normalize_groups(groups: &[String]) -> Result<Vec<String>> {
    normalize_groups_with(groups, is_builtin_group)
}

/// Lowercase a zone name and drop the trailing dot so `example.com` and
/// `Example.COM.` match.
fn normalize_zone(zone: &str) -> String {
    zone.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Canonicalize a per-zone grant map: zone names lowercased without the
/// trailing dot, duplicate spellings merged, empty grants dropped.
fn normalize_zone_permissions(
    zones: &HashMap<String, Permissions>,
) -> HashMap<String, Permissions> {
    let mut normalized: HashMap<String, Permissions> = HashMap::new();
    for (zone, granted) in zones {
        if granted.is_empty() {
            continue;
        }
        let key = normalize_zone(zone);
        if key.is_empty() {
            continue;
        }
        let merged = normalized
            .get(&key)
            .copied()
            .unwrap_or_default()
            .union(*granted);
        normalized.insert(key, merged);
    }
    normalized
}

/// Human description of a built-in group, shown next to its fixed rules.
fn builtin_description(name: &str) -> &'static str {
    if name.eq_ignore_ascii_case(ADMINISTRATORS) {
        "Built-in: full access to every section."
    } else if name.eq_ignore_ascii_case(DNS_ADMINISTRATORS) {
        "Built-in: manages zones, cache, allowed/blocked lists and apps."
    } else if name.eq_ignore_ascii_case(DHCP_ADMINISTRATORS) {
        "Built-in: manages the DHCP server."
    } else {
        "Built-in: read-only access to dashboards and lists."
    }
}

/// Upgrade an auth file to the current layout. Returns whether it changed.
fn migrate(file: &mut AuthFile) -> bool {
    let mut changed = file.version != AUTH_FILE_VERSION;

    if let Some(hash) = file.admin_password_hash.take() {
        changed = true;
        if !file.users.iter().any(|user| user.username == DEFAULT_USER) {
            file.users.insert(
                0,
                UserRecord::new(DEFAULT_USER, hash, vec![ADMINISTRATORS.to_owned()]),
            );
        }
    }

    // Custom groups (v4): canonicalize names, refuse built-in collisions and
    // merge case-insensitive duplicates. Zone names inside a group are
    // normalized like user zone permissions.
    let mut groups: Vec<GroupRecord> = Vec::new();
    for mut group in std::mem::take(&mut file.groups) {
        group.name = group.name.trim().to_owned();
        if group.name.is_empty() {
            changed = true;
            continue;
        }
        if builtin_group(&group.name).is_some() {
            // A persisted copy of a built-in group is redundant.
            changed = true;
            continue;
        }
        let mut zones: HashMap<String, Permissions> = HashMap::new();
        for (zone, permissions) in &group.zone_permissions {
            let key = normalize_zone(zone);
            let merged = zones
                .get(&key)
                .copied()
                .unwrap_or_default()
                .union(*permissions);
            zones.insert(key, merged);
        }
        if zones != group.zone_permissions {
            group.zone_permissions = zones;
            changed = true;
        }
        if let Some(existing) = groups
            .iter_mut()
            .find(|existing| existing.name.eq_ignore_ascii_case(&group.name))
        {
            for (section, permissions) in group.permissions {
                let merged = existing
                    .permissions
                    .get(&section)
                    .copied()
                    .unwrap_or_default()
                    .union(permissions);
                existing.permissions.insert(section, merged);
            }
            for (zone, permissions) in group.zone_permissions {
                let merged = existing
                    .zone_permissions
                    .get(&zone)
                    .copied()
                    .unwrap_or_default()
                    .union(permissions);
                existing.zone_permissions.insert(zone, merged);
            }
            changed = true;
        } else {
            groups.push(group);
        }
    }
    if groups.len() > MAX_GROUPS {
        groups.truncate(MAX_GROUPS);
        changed = true;
    }
    file.groups = groups;

    let known: Vec<String> = file.groups.iter().map(|group| group.name.clone()).collect();
    let exists = |name: &str| is_builtin_group(name) || known.iter().any(|known| known == name);

    for user in &mut file.users {
        let username = user.username.trim().to_ascii_lowercase();
        if user.username != username {
            user.username = username;
            changed = true;
        }

        // A TOTP flag without its secret can never verify: clear it.
        if user.totp_enabled && user.totp_secret.is_none() {
            user.totp_enabled = false;
            changed = true;
        }

        let mut groups: Vec<String> = Vec::new();
        for group in &user.groups {
            // Unknown memberships (a group deleted outside the server) are
            // dropped rather than silently granting nothing forever.
            let name = match builtin_group(group) {
                Some(builtin) => builtin.name.to_owned(),
                None => group.trim().to_owned(),
            };
            if name.is_empty() || !exists(&name) {
                changed = true;
                continue;
            }
            if !groups
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&name))
            {
                groups.push(name);
            }
        }
        if groups != user.groups {
            user.groups = groups;
            changed = true;
        }

        let mut zones: HashMap<String, Permissions> = HashMap::new();
        for (zone, permissions) in &user.zone_permissions {
            let key = normalize_zone(zone);
            let merged = zones
                .get(&key)
                .copied()
                .unwrap_or_default()
                .union(*permissions);
            zones.insert(key, merged);
        }
        if zones != user.zone_permissions {
            user.zone_permissions = zones;
            changed = true;
        }
    }

    file.version = AUTH_FILE_VERSION;
    changed
}

fn hash_password(password: &str) -> Result<String> {
    let hash = Argon2::default()
        .hash_password(password.as_bytes())
        .map_err(|error| Error::Auth(format!("cannot hash password: {error}")))?;
    Ok(hash.to_string())
}

fn verify_password(password: &str, hash: &str) -> bool {
    let Ok(parsed) = hash.parse::<PasswordHash>() else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Run one Argon2 verification against a throwaway hash so an unknown
/// account costs the same time as a wrong password.
fn dummy_password_check(password: &str) {
    static DUMMY_HASH: OnceLock<String> = OnceLock::new();
    let hash = DUMMY_HASH.get_or_init(|| hash_password(&random_token()).unwrap_or_default());
    if !hash.is_empty() {
        let _ = verify_password(password, hash);
    }
}

fn random_token() -> String {
    let mut bytes = [0u8; TOKEN_BYTES];
    for chunk in bytes.chunks_mut(8) {
        let value = rand::random::<u64>().to_le_bytes();
        chunk.copy_from_slice(&value[..chunk.len()]);
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let (Ok(a), Ok(b)) = (hex::decode(a), hex::decode(b)) else {
        return false;
    };
    a.len() == b.len() && a.ct_eq(&b).into()
}

fn persist(path: &Path, file: &AuthFile) -> Result<()> {
    let json = serde_json::to_vec_pretty(file)
        .map_err(|error| Error::Auth(format!("cannot serialize auth state: {error}")))?;
    let temp = path.with_extension(format!("tmp-{}", std::process::id()));

    #[cfg(unix)]
    let mut handle = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temp)?
    };
    #[cfg(not(unix))]
    let mut handle = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&temp)?;

    handle.write_all(&json)?;
    handle.sync_all()?;
    drop(handle);

    std::fs::rename(&temp, path).map_err(|error| {
        let _ = std::fs::remove_file(&temp);
        Error::Auth(format!(
            "cannot write auth file {}: {error}",
            path.display()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(dir: &Path) -> ApiConfig {
        ApiConfig {
            auth_file: dir.join("auth.json"),
            session_ttl_secs: 3600,
            ..ApiConfig::default()
        }
    }

    /// Build the principal a logged-in user would get, without a session.
    fn principal_for(service: &AuthService, username: &str) -> Principal {
        let file = service.file.read().unwrap();
        let user = file
            .users
            .iter()
            .find(|user| user.username == username)
            .expect("user exists");
        Principal::from_user_with_groups(user, &file.groups)
    }

    async fn login(service: &AuthService, password: &str) -> Result<String> {
        service
            .login(None, password, None, "127.0.0.1".parse().unwrap())
            .await
    }

    #[tokio::test]
    async fn generated_password_can_log_in() {
        let dir = tempfile::tempdir().unwrap();
        let init = AuthService::load(&config(dir.path())).unwrap();
        let password = init.generated_password.expect("generated password");
        let service = init.service;
        assert!(service.verify_password(&password));
        assert!(!service.verify_password("wrong"));

        let token = login(&service, &password).await.unwrap();
        assert!(service.validate_session(&token).is_some());
        service.logout(&token);
        assert!(service.validate_session(&token).is_none());
    }

    #[test]
    fn password_persists_across_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let init = AuthService::load(&config(dir.path())).unwrap();
        init.service.set_password("correct horse battery").unwrap();
        drop(init);

        let init = AuthService::load(&config(dir.path())).unwrap();
        assert!(init.generated_password.is_none());
        assert!(init.service.verify_password("correct horse battery"));
        assert!(!init.service.verify_password("other"));
    }

    #[test]
    fn api_token_roundtrip_and_revocation() {
        let dir = tempfile::tempdir().unwrap();
        let service = AuthService::load(&config(dir.path())).unwrap().service;
        assert!(!service.has_api_token());
        let token = service.rotate_api_token().unwrap();
        assert!(service.api_token_valid(&token));
        let principal = service.authenticate(&token).expect("api token principal");
        assert!(principal.via_api_token());
        assert!(principal.can(Section::Administration, Permissions::DELETE, None));
        assert!(!service.api_token_valid("nope"));

        let reloaded = AuthService::load(&config(dir.path())).unwrap().service;
        assert!(reloaded.api_token_valid(&token));

        service.revoke_api_token().unwrap();
        assert!(!service.api_token_valid(&token));
    }

    #[tokio::test]
    async fn ldap_login_failures_count_toward_lockout() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path());
        // Seed an LDAP account while LDAP is disabled, so every directory bind
        // fails with a credential error.
        let file = serde_json::json!({
            "version": AUTH_FILE_VERSION,
            "users": [{
                "username": "ldapuser",
                "disabled": false,
                "groups": [EVERYONE],
                "user_type": "ldap"
            }]
        });
        std::fs::write(&config.auth_file, file.to_string()).unwrap();
        let service = AuthService::load(&config).unwrap().service;
        let client: IpAddr = "192.0.2.5".parse().unwrap();
        for _ in 0..MAX_FAILURES {
            assert!(
                service
                    .login(Some("ldapuser"), "wrong", None, client)
                    .await
                    .is_err()
            );
        }
        let error = service
            .login(Some("ldapuser"), "wrong", None, client)
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("too many failed attempts"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn repeated_failures_lock_the_client_out() {
        let dir = tempfile::tempdir().unwrap();
        let init = AuthService::load(&config(dir.path())).unwrap();
        let service = init.service;
        let password = init.generated_password.unwrap();
        let client: IpAddr = "192.0.2.1".parse().unwrap();
        for _ in 0..MAX_FAILURES {
            assert!(service.login(None, "wrong", None, client).await.is_err());
        }
        let error = service
            .login(None, &password, None, client)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("too many failed attempts"));
        // Other clients are unaffected.
        assert!(
            service
                .login(None, &password, None, "192.0.2.2".parse().unwrap())
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn lockout_is_per_address_and_user() {
        let dir = tempfile::tempdir().unwrap();
        let init = AuthService::load(&config(dir.path())).unwrap();
        let service = init.service;
        let admin_password = init.generated_password.unwrap();
        service
            .create_user("second", "second password", &[EVERYONE.to_owned()], false)
            .unwrap();

        let client: IpAddr = "192.0.2.1".parse().unwrap();
        for _ in 0..MAX_FAILURES {
            assert!(service.login(None, "wrong", None, client).await.is_err());
        }
        assert!(
            service
                .login(None, &admin_password, None, client)
                .await
                .is_err()
        );
        // Same account from another address is not locked.
        assert!(
            service
                .login(None, &admin_password, None, "192.0.2.2".parse().unwrap())
                .await
                .is_ok()
        );
        // Another account from the locked address is not locked.
        assert!(
            service
                .login(Some("second"), "second password", None, client)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn sessions_expire() {
        let dir = tempfile::tempdir().unwrap();
        let init = AuthService::load(&config(dir.path())).unwrap();
        let mut service = init.service;
        let password = init.generated_password.unwrap();
        service.session_ttl = Duration::from_millis(20);
        let token = login(&service, &password).await.unwrap();
        std::thread::sleep(Duration::from_millis(40));
        assert!(service.validate_session(&token).is_none());
    }

    #[test]
    fn weak_passwords_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let service = AuthService::load(&config(dir.path())).unwrap().service;
        assert!(service.set_password("short").is_err());
        assert!(service.set_password("long enough").is_ok());
    }

    #[tokio::test]
    async fn v1_auth_file_is_migrated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.json");
        let legacy_hash = hash_password("legacy password").unwrap();
        let api_hash = hash_token("legacy-api-token");
        let legacy = serde_json::json!({
            "version": 1,
            "admin_password_hash": legacy_hash,
            "api_token_hash": api_hash,
        });
        std::fs::write(&path, serde_json::to_vec_pretty(&legacy).unwrap()).unwrap();

        let init = AuthService::load(&config(dir.path())).unwrap();
        assert!(init.generated_password.is_none());
        let service = init.service;

        let admin = service.user_view("admin").expect("admin user");
        assert_eq!(admin.username, "admin");
        assert!(admin.groups.contains(&ADMINISTRATORS.to_owned()));
        assert!(!admin.groups.contains(&EVERYONE.to_owned()));
        assert!(service.verify_user_password("admin", "legacy password"));
        assert!(service.api_token_valid("legacy-api-token"));
        assert!(
            service
                .login(None, "legacy password", None, "127.0.0.1".parse().unwrap())
                .await
                .is_ok()
        );

        let stored: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(stored["version"], 4);
        assert!(stored.get("admin_password_hash").is_none());
        assert_eq!(stored["api_token_hash"], api_hash);
        assert!(
            stored["users"]
                .as_array()
                .is_some_and(|users| !users.is_empty())
        );
    }

    #[test]
    fn seeded_groups_have_expected_grants() {
        let administrators = GROUPS
            .iter()
            .find(|group| group.name == ADMINISTRATORS)
            .unwrap();
        for section in Section::ALL {
            assert_eq!(administrators.permissions(section), Permissions::ALL);
        }

        let everyone = GROUPS.iter().find(|group| group.name == EVERYONE).unwrap();
        assert_eq!(everyone.permissions(Section::Dashboard), Permissions::VIEW);
        assert_eq!(everyone.permissions(Section::Zones), Permissions::VIEW);
        assert_eq!(everyone.permissions(Section::Logs), Permissions::VIEW);
        assert_eq!(everyone.permissions(Section::Settings), Permissions::NONE);
        assert_eq!(
            everyone.permissions(Section::Administration),
            Permissions::NONE
        );

        let dns = GROUPS
            .iter()
            .find(|group| group.name == DNS_ADMINISTRATORS)
            .unwrap();
        assert_eq!(dns.permissions(Section::Zones), Permissions::ALL);
        assert_eq!(dns.permissions(Section::Apps), Permissions::MODIFY);
        assert_eq!(dns.permissions(Section::DnsClient), Permissions::VIEW);
        assert_eq!(dns.permissions(Section::DhcpServer), Permissions::NONE);

        let dhcp = GROUPS
            .iter()
            .find(|group| group.name == DHCP_ADMINISTRATORS)
            .unwrap();
        assert_eq!(dhcp.permissions(Section::DhcpServer), Permissions::ALL);
        assert_eq!(dhcp.permissions(Section::Zones), Permissions::NONE);
    }

    #[test]
    fn normalize_groups_accepts_builtin_spellings_and_rejects_unknown() {
        let groups = normalize_groups(&[
            "administrators".to_owned(),
            "ADMINISTRATORS".to_owned(),
            "everyone".to_owned(),
        ])
        .unwrap();
        assert_eq!(groups, vec![ADMINISTRATORS.to_owned(), EVERYONE.to_owned()]);
        assert!(normalize_groups(&["not-a-group".to_owned()]).is_err());
        assert!(normalize_groups(&["  ".to_owned()]).is_err());
    }

    #[test]
    fn custom_groups_crud_and_membership_sync() {
        let dir = tempfile::tempdir().unwrap();
        let service = AuthService::load(&config(dir.path())).unwrap().service;

        // Create with permissions.
        let mut permissions = HashMap::new();
        permissions.insert(Section::Cache, Permissions::VIEW);
        let mut zones = HashMap::new();
        zones.insert("Example.COM.".to_owned(), Permissions::MODIFY);
        let group = service
            .create_group("Cache Readers", " read only cache ", &permissions, &zones)
            .unwrap();
        assert_eq!(group.name, "Cache Readers");
        assert_eq!(group.description, "read only cache");
        assert!(!group.builtin);
        // Zone names are canonicalized on the way in.
        assert_eq!(
            group.zone_permissions.get("example.com"),
            Some(&Permissions::MODIFY)
        );

        // Duplicate names are rejected case-insensitively, as are built-ins.
        assert!(
            service
                .create_group("cache readers", "", &parse_perms(), &parse_zones())
                .is_err()
        );
        assert!(
            service
                .create_group(ADMINISTRATORS, "", &parse_perms(), &parse_zones())
                .is_err()
        );
        // Invalid names are rejected.
        assert!(
            service
                .create_group("   ", "", &parse_perms(), &parse_zones())
                .is_err()
        );

        // A member of the custom group gains its grants.
        service
            .create_user(
                "reader",
                "password123",
                &["Cache Readers".to_owned()],
                false,
            )
            .unwrap();
        let user = service.user_view("reader").unwrap();
        assert_eq!(user.groups, vec!["Cache Readers".to_owned()]);
        let principal = principal_for(&service, "reader");
        assert!(principal.can(Section::Cache, Permissions::VIEW, None));
        assert!(!principal.can(Section::Cache, Permissions::MODIFY, None));

        // Member sync both adds and removes.
        service
            .set_group_members("Cache Readers", &["admin".to_owned()])
            .unwrap();
        let group = service.group_view("Cache Readers").unwrap();
        let mut members = group.members.clone();
        members.sort();
        assert_eq!(members, vec!["admin".to_owned()]);
        assert!(service.user_view("reader").unwrap().groups.is_empty());

        // Rename rewrites every membership; built-in memberships are untouched.
        let group = service
            .rename_group("Cache Readers", "Cache Admins")
            .unwrap();
        assert_eq!(group.name, "Cache Admins");
        let mut admin_groups = service.user_view("admin").unwrap().groups;
        admin_groups.sort();
        assert_eq!(
            admin_groups,
            vec!["Administrators".to_owned(), "Cache Admins".to_owned()]
        );
        // Built-ins cannot be renamed or deleted.
        assert!(service.rename_group(ADMINISTRATORS, "Root").is_err());
        assert!(service.delete_group(EVERYONE).is_err());
        // Renaming onto an existing name is refused.
        assert!(service.rename_group("Cache Admins", EVERYONE).is_err());

        // Permission edits apply immediately to new principals.
        let mut view_only = HashMap::new();
        view_only.insert(Section::Cache, Permissions::VIEW);
        let group = service
            .set_group_permissions("Cache Admins", &view_only, &HashMap::new())
            .unwrap();
        assert_eq!(
            group.permissions.get(&Section::Cache),
            Some(&Permissions::VIEW)
        );
        assert!(group.zone_permissions.is_empty());

        // Delete strips the membership from every user; built-in groups stay.
        service.delete_group("Cache Admins").unwrap();
        assert!(service.group_view("Cache Admins").is_none());
        assert_eq!(
            service.user_view("admin").unwrap().groups,
            vec![ADMINISTRATORS.to_owned()]
        );

        // The built-in groups are always listed.
        let names: Vec<String> = service.groups().into_iter().map(|g| g.name).collect();
        for builtin in [
            ADMINISTRATORS,
            DNS_ADMINISTRATORS,
            DHCP_ADMINISTRATORS,
            EVERYONE,
        ] {
            assert!(
                names.iter().any(|name| name == builtin),
                "missing {builtin}"
            );
        }
    }

    #[test]
    fn deleting_the_last_administrator_group_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let service = AuthService::load(&config(dir.path())).unwrap().service;
        let mut permissions = HashMap::new();
        permissions.insert(Section::Administration, Permissions::MODIFY);
        service
            .create_group("Operators", "", &permissions, &HashMap::new())
            .unwrap();
        // Move the only administrator into the custom group.
        service
            .set_user_groups(DEFAULT_USER, &["Operators".to_owned()])
            .unwrap();
        // Deleting it would leave nobody able to administer the server.
        assert!(service.delete_group("Operators").is_err());
        // Removing the grant is refused for the same reason.
        assert!(
            service
                .set_group_permissions("Operators", &HashMap::new(), &HashMap::new())
                .is_err()
        );
        // Dropping the last member is refused too.
        assert!(service.set_group_members("Operators", &[]).is_err());
        // The group and the administrator still work.
        assert!(service.group_view("Operators").is_some());
        assert!(
            service
                .user_view(DEFAULT_USER)
                .unwrap()
                .groups
                .contains(&"Operators".to_owned())
        );
    }

    #[test]
    fn custom_group_memberships_persist_across_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let service = AuthService::load(&config(dir.path())).unwrap().service;
        let mut permissions = HashMap::new();
        permissions.insert(Section::Logs, Permissions::VIEW);
        service
            .create_group("Auditors", "sees logs", &permissions, &HashMap::new())
            .unwrap();
        service
            .create_user("auditor", "password123", &["Auditors".to_owned()], false)
            .unwrap();
        drop(service);

        let reloaded = AuthService::load(&config(dir.path())).unwrap().service;
        let group = reloaded.group_view("Auditors").expect("group persisted");
        assert_eq!(group.description, "sees logs");
        assert_eq!(group.members, vec!["auditor".to_owned()]);
        assert_eq!(
            group.permissions.get(&Section::Logs),
            Some(&Permissions::VIEW)
        );
        let principal = principal_for(&reloaded, "auditor");
        assert!(principal.can(Section::Logs, Permissions::VIEW, None));
    }

    /// Empty permission/zone maps, for tests that only care about names.
    fn parse_perms() -> HashMap<Section, Permissions> {
        HashMap::new()
    }

    fn parse_zones() -> HashMap<String, Permissions> {
        HashMap::new()
    }

    #[test]
    fn user_overrides_are_or_ed_with_group_grants() {
        let mut user = UserRecord::new("alice", "hash".into(), vec![EVERYONE.to_owned()]);
        // Everyone grants View on the cache; an override adds Modify.
        user.permissions.insert(Section::Cache, Permissions::MODIFY);
        assert_eq!(
            user.effective(&[], Section::Cache),
            Permissions::VIEW.union(Permissions::MODIFY)
        );
        assert!(
            user.effective(&[], Section::Cache)
                .contains(Permissions::VIEW)
        );
        assert!(
            user.effective(&[], Section::Cache)
                .contains(Permissions::MODIFY)
        );
        // No override and no group grant.
        assert_eq!(user.effective(&[], Section::Settings), Permissions::NONE);
    }

    #[test]
    fn zone_permissions_deny_unlisted_zones() {
        let mut user = UserRecord::new("alice", "hash".into(), vec![EVERYONE.to_owned()]);
        user.zone_permissions
            .insert("example.com".into(), Permissions::VIEW);
        let principal = Principal::from_user(&user);

        assert!(principal.can(Section::Zones, Permissions::VIEW, Some("example.com")));
        assert!(principal.can(Section::Zones, Permissions::VIEW, Some("Example.COM.")));
        assert!(!principal.can(Section::Zones, Permissions::DELETE, Some("example.com")));
        // Any zone override denies zones that have no entry.
        assert!(!principal.can(Section::Zones, Permissions::VIEW, Some("other.com")));
        // Unscoped checks still use the group grants.
        assert!(principal.can(Section::Zones, Permissions::VIEW, None));

        let plain = Principal::from_user(&UserRecord::new(
            "bob",
            "hash".into(),
            vec![EVERYONE.to_owned()],
        ));
        assert!(plain.can(Section::Zones, Permissions::VIEW, Some("other.com")));
        assert!(!plain.can(Section::Zones, Permissions::MODIFY, Some("other.com")));
    }

    #[tokio::test]
    async fn disabled_user_cannot_log_in() {
        let dir = tempfile::tempdir().unwrap();
        let service = AuthService::load(&config(dir.path())).unwrap().service;
        service
            .create_user(
                "disabled",
                "disabled password",
                &[EVERYONE.to_owned()],
                true,
            )
            .unwrap();
        let error = service
            .login(
                Some("disabled"),
                "disabled password",
                None,
                "127.0.0.1".parse().unwrap(),
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("invalid credentials"));
    }

    #[test]
    fn usernames_are_validated_and_lowercased() {
        let dir = tempfile::tempdir().unwrap();
        let service = AuthService::load(&config(dir.path())).unwrap().service;
        let user = service
            .create_user("Alice.Admin", "password123", &[EVERYONE.to_owned()], false)
            .unwrap();
        assert_eq!(user.username, "alice.admin");
        assert!(service.has_user("ALICE.ADMIN"));

        for invalid in ["", " ", "has space", "sla/sh", "ünicode", &"x".repeat(65)] {
            assert!(
                service
                    .create_user(invalid, "password123", &[], false)
                    .is_err(),
                "{invalid:?} should be rejected"
            );
        }
        assert!(
            service
                .create_user("unknown-group", "password123", &["Nope".into()], false)
                .is_err()
        );
    }

    #[test]
    fn last_administrator_cannot_be_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let service = AuthService::load(&config(dir.path())).unwrap().service;
        assert!(service.delete_user("admin", "admin").is_err());
        assert!(service.delete_user("admin", "api-token").is_err());
        assert!(service.has_user("admin"));

        service
            .create_user("admin2", "password123", &[ADMINISTRATORS.to_owned()], false)
            .unwrap();
        service.delete_user("admin2", "admin").unwrap();
        assert!(!service.has_user("admin2"));
    }

    /// Code for `secret` at `offset` steps from now.
    fn code_at(secret: &str, offset: i64) -> String {
        let bytes = crate::totp::decode_secret(secret).unwrap();
        let now = crate::totp::unix_now() as i64 + offset * crate::totp::PERIOD_SECS as i64;
        let value = crate::totp::totp_at(&bytes, now.max(0) as u64, crate::totp::DIGITS);
        crate::totp::format_code(value, crate::totp::DIGITS)
    }

    #[tokio::test]
    async fn totp_enrollment_and_login() {
        let dir = tempfile::tempdir().unwrap();
        let init = AuthService::load(&config(dir.path())).unwrap();
        let service = init.service;
        let password = init.generated_password.unwrap();
        let client: IpAddr = "192.0.2.1".parse().unwrap();

        let setup = service.initialize_totp("admin", "dns-server").unwrap();
        assert!(
            setup
                .otpauth_uri
                .starts_with("otpauth://totp/dns-server:admin?")
        );
        // Not enabled until a code is confirmed.
        assert_eq!(service.totp_status("admin"), Some(false));
        assert!(service.enable_totp("admin", "000000").is_err());
        let code = code_at(&setup.secret, 0);
        service.enable_totp("admin", &code).unwrap();
        assert_eq!(service.totp_status("admin"), Some(true));

        // The enrollment code cannot be replayed for a login.
        let error = service
            .login(None, &password, Some(&code), client)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("two-factor"));
        // A missing code asks for one.
        let error = service
            .login(None, &password, None, client)
            .await
            .unwrap_err();
        assert!(matches!(error, Error::TotpRequired));
        // The next step's code works.
        let token = service
            .login(None, &password, Some(&code_at(&setup.secret, 1)), client)
            .await
            .unwrap();
        assert!(service.validate_session(&token).is_some());

        service.disable_totp("admin").unwrap();
        assert_eq!(service.totp_status("admin"), Some(false));
        assert!(service.login(None, &password, None, client).await.is_ok());
    }

    #[tokio::test]
    async fn authenticated_totp_checks_lock_out_after_failures() {
        let dir = tempfile::tempdir().unwrap();
        let service = AuthService::load(&config(dir.path())).unwrap().service;
        let setup = service.initialize_totp("admin", "dns-server").unwrap();
        let code = code_at(&setup.secret, 0);
        service.enable_totp("admin", &code).unwrap();
        let client: IpAddr = "192.0.2.9".parse().unwrap();
        for _ in 0..MAX_FAILURES {
            let error = service
                .verify_totp_limited("admin", "000000", client)
                .unwrap_err();
            assert!(error.to_string().contains("two-factor"));
        }
        let error = service
            .verify_totp_limited("admin", &code_at(&setup.secret, 1), client)
            .unwrap_err();
        assert!(
            error.to_string().contains("too many failed attempts"),
            "{error}"
        );
        // Other clients are not locked out.
        assert!(
            service
                .verify_totp_limited(
                    "admin",
                    &code_at(&setup.secret, 1),
                    "192.0.2.10".parse().unwrap()
                )
                .is_ok()
        );
    }

    #[test]
    fn totp_is_persisted_and_sso_users_are_excluded() {
        let dir = tempfile::tempdir().unwrap();
        let service = AuthService::load(&config(dir.path())).unwrap().service;
        let setup = service.initialize_totp("admin", "dns-server").unwrap();
        let code = code_at(&setup.secret, 0);
        service.enable_totp("admin", &code).unwrap();
        drop(service);

        let reloaded = AuthService::load(&config(dir.path())).unwrap().service;
        assert_eq!(reloaded.totp_status("admin"), Some(true));

        let mut record = UserRecord::external("sso-user", UserType::Sso, vec![]);
        record.sso_identifier = Some("subject-1".into());
        reloaded
            .replace_users(vec![reloaded.export_users()[0].clone(), record])
            .unwrap();
        assert!(reloaded.initialize_totp("sso-user", "dns-server").is_err());
    }

    #[test]
    fn replace_users_requires_an_administrator_and_is_atomic() {
        let dir = tempfile::tempdir().unwrap();
        let service = AuthService::load(&config(dir.path())).unwrap().service;
        let original = service.export_users();

        let mut no_admin = original.clone();
        for user in &mut no_admin {
            user.groups = vec![EVERYONE.to_owned()];
        }
        assert!(service.replace_users(no_admin).is_err());
        assert_eq!(service.users().len(), original.len());

        let mut duplicate = original.clone();
        duplicate.push(original[0].clone());
        assert!(service.replace_users(duplicate).is_err());

        let mut renamed = original.clone();
        renamed[0].username = "Primary.Admin".into();
        let count = service.replace_users(renamed).unwrap();
        assert_eq!(count, original.len());
        assert!(service.has_user("primary.admin"));
    }

    #[test]
    fn sso_provisioning_creates_updates_and_maps_groups() {
        let dir = tempfile::tempdir().unwrap();
        let mut api = config(dir.path());
        api.sso.enabled = true;
        api.sso.group_map = [
            ("Admins".to_owned(), ADMINISTRATORS.to_owned()),
            ("Staff".to_owned(), DNS_ADMINISTRATORS.to_owned()),
        ]
        .into();
        let service = AuthService::load(&api).unwrap().service;

        let identity = SsoIdentity {
            subject: "subject-1".into(),
            username: Some("Alice".into()),
            email: Some("alice@example.com".into()),
            display_name: Some("Alice A.".into()),
            groups: vec!["Admins".into()],
        };
        let username = service.sso_provision(&identity).unwrap();
        assert_eq!(username, "alice");
        let user = service.user_view("alice").unwrap();
        assert_eq!(user.user_type, UserType::Sso);
        assert_eq!(user.display_name.as_deref(), Some("Alice A."));
        assert!(user.groups.contains(&ADMINISTRATORS.to_owned()));
        assert!(user.groups.contains(&EVERYONE.to_owned()));

        // A second callback updates groups instead of duplicating the user.
        let identity = SsoIdentity {
            groups: vec!["Staff".into()],
            ..identity
        };
        assert_eq!(service.sso_provision(&identity).unwrap(), "alice");
        assert_eq!(service.users().len(), 2);
        let user = service.user_view("alice").unwrap();
        assert!(user.groups.contains(&DNS_ADMINISTRATORS.to_owned()));
        assert!(!user.groups.contains(&ADMINISTRATORS.to_owned()));

        // Unmapped groups are refused at signup when the policy requires one.
        let identity = SsoIdentity {
            subject: "subject-2".into(),
            username: Some("bob".into()),
            groups: vec!["Nobody".into()],
            ..SsoIdentity::default()
        };
        assert!(service.sso_provision(&identity).is_err());

        // A disabled account cannot log in through SSO.
        service.set_user_disabled("alice", true).unwrap();
        let identity = SsoIdentity {
            subject: "subject-1".into(),
            username: Some("alice".into()),
            groups: vec!["Staff".into()],
            ..SsoIdentity::default()
        };
        assert!(service.sso_provision(&identity).is_err());
    }

    #[test]
    fn disabling_the_last_administrator_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let service = AuthService::load(&config(dir.path())).unwrap().service;
        assert!(service.set_user_disabled("admin", true).is_err());
        assert!(!service.user_view("admin").unwrap().disabled);

        service
            .create_user("admin2", "password123", &[ADMINISTRATORS.to_owned()], false)
            .unwrap();
        // Disabling one of two administrators is fine; the last one is not.
        service.set_user_disabled("admin2", true).unwrap();
        assert!(service.set_user_disabled("admin", true).is_err());
        assert!(!service.user_view("admin").unwrap().disabled);
    }

    #[test]
    fn failure_map_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let service = AuthService::load(&config(dir.path())).unwrap().service;
        let client: IpAddr = "192.0.2.10".parse().unwrap();
        for index in 0..MAX_FAILURE_KEYS + 128 {
            service.record_failure(&(client, format!("user{index}")));
        }
        let tracked = service.failures.lock().unwrap().len();
        assert!(tracked <= MAX_FAILURE_KEYS, "tracked {tracked} keys");
    }
}

//! Authentication, sessions and role-based access control for the API.
//!
//! Passwords are hashed with Argon2id and only hashes are persisted. Session
//! tokens and the long-lived API token are random 256-bit values hashed with
//! SHA-256 before storage, so a leaked state file does not leak usable
//! credentials.
//!
//! The auth file is versioned. v1 stored a single admin password hash; v2
//! stores a user list with group-based permissions. v1 files are migrated on
//! load and the admin becomes a member of the built-in `Administrators` group.

use std::{
    collections::HashMap,
    io::Write,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Mutex, RwLock},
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
};

const TOKEN_BYTES: usize = 32;
const MAX_SESSIONS: usize = 1024;
const MAX_FAILURES: u32 = 5;
const FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);
const AUTH_FILE_VERSION: u32 = 2;
const DEFAULT_USER: &str = "admin";
const MAX_USERNAME_CHARS: usize = 64;
const MIN_PASSWORD_CHARS: usize = 8;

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

/// Union of a user's own overrides and every grant from their groups.
fn effective(
    groups: &[String],
    overrides: &HashMap<Section, Permissions>,
    section: Section,
) -> Permissions {
    let mut permissions = overrides.get(&section).copied().unwrap_or_default();
    for group in groups {
        if let Some(group) = builtin_group(group) {
            permissions |= group.permissions(section);
        }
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
        }
    }

    pub fn effective(&self, section: Section) -> Permissions {
        effective(&self.groups, &self.permissions, section)
    }

    /// A user counts as an administrator when they can modify the
    /// Administration section.
    pub fn is_administrator(&self) -> bool {
        self.effective(Section::Administration)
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
    fn from_user(user: &UserRecord) -> Self {
        Self {
            username: user.username.clone(),
            via_api_token: false,
            groups: user.groups.clone(),
            permissions: user.permissions.clone(),
            zone_permissions: user.zone_permissions.clone(),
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
        effective(&self.groups, &self.permissions, section).contains(flag)
    }
}

#[derive(Debug, Clone)]
pub struct Session {
    pub username: String,
    pub created: Instant,
    pub expires: Instant,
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
}

impl Default for AuthFile {
    fn default() -> Self {
        Self {
            version: AUTH_FILE_VERSION,
            admin_password_hash: None,
            api_token_hash: None,
            users: Vec::new(),
        }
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
            },
            generated_password,
        })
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

    /// Attempt a login. `username` defaults to `admin`. Returns a session
    /// token on success.
    pub fn login(&self, username: Option<&str>, password: &str, client: IpAddr) -> Result<String> {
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
            self.record_failure(&key);
            return Err(Error::Auth("invalid credentials".into()));
        };
        let Some(hash) = user.password_hash.as_deref() else {
            self.record_failure(&key);
            return Err(Error::Auth("invalid credentials".into()));
        };
        if user.disabled || !verify_password(password, hash) {
            self.record_failure(&key);
            return Err(Error::Auth("invalid credentials".into()));
        }
        self.clear_failures(&key);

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
            return Some(Principal::from_user(user));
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
        let groups = normalize_groups(groups)?;
        let hash = hash_password(password)?;
        self.mutate(|file| {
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
                    *candidate != index && !user.disabled && user.is_administrator()
                })
                .count();
            if !target.disabled && target.is_administrator() && other_admins == 0 {
                return Err(Error::Auth("cannot delete the last administrator".into()));
            }
            file.users.remove(index);
            Ok(())
        })
    }

    pub fn set_user_groups(&self, username: &str, groups: &[String]) -> Result<UserView> {
        let username = normalize_username(username)?;
        let groups = normalize_groups(groups)?;
        self.mutate(|file| {
            let index = file
                .users
                .iter()
                .position(|user| user.username == username)
                .ok_or_else(|| Error::Auth(format!("user {username} not found")))?;
            let user = &file.users[index];
            let still_admin = !user.disabled
                && effective(&groups, &user.permissions, Section::Administration)
                    .contains(Permissions::MODIFY);
            let other_admins = file
                .users
                .iter()
                .enumerate()
                .filter(|(candidate, user)| {
                    *candidate != index && !user.disabled && user.is_administrator()
                })
                .count();
            if !user.disabled && user.is_administrator() && !still_admin && other_admins == 0 {
                return Err(Error::Auth("cannot remove the last administrator".into()));
            }
            file.users[index].groups = groups;
            Ok(UserView::from(&file.users[index]))
        })
    }

    pub fn set_user_disabled(&self, username: &str, disabled: bool) -> Result<UserView> {
        let username = normalize_username(username)?;
        self.mutate(|file| {
            let user = file
                .users
                .iter_mut()
                .find(|user| user.username == username)
                .ok_or_else(|| Error::Auth(format!("user {username} not found")))?;
            user.disabled = disabled;
            Ok(UserView::from(&*user))
        })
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

    /// Apply `change` under the write lock and persist the result. Nothing is
    /// written when the closure returns an error.
    fn mutate<T>(&self, change: impl FnOnce(&mut AuthFile) -> Result<T>) -> Result<T> {
        let mut file = self
            .file
            .write()
            .map_err(|_| Error::Auth("auth state lock poisoned".into()))?;
        let value = change(&mut file)?;
        persist(&self.path, &file)?;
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
fn normalize_groups(groups: &[String]) -> Result<Vec<String>> {
    let mut normalized = Vec::new();
    for group in groups {
        let builtin =
            builtin_group(group).ok_or_else(|| Error::Auth(format!("unknown group {group:?}")))?;
        if !normalized.iter().any(|existing| existing == builtin.name) {
            normalized.push(builtin.name.to_owned());
        }
    }
    Ok(normalized)
}

/// Lowercase a zone name and drop the trailing dot so `example.com` and
/// `Example.COM.` match.
fn normalize_zone(zone: &str) -> String {
    zone.trim().trim_end_matches('.').to_ascii_lowercase()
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

    for user in &mut file.users {
        let username = user.username.trim().to_ascii_lowercase();
        if user.username != username {
            user.username = username;
            changed = true;
        }

        let mut groups: Vec<String> = Vec::new();
        for group in &user.groups {
            let name = builtin_group(group)
                .map(|group| group.name.to_owned())
                .unwrap_or_else(|| group.clone());
            if !groups.contains(&name) {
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

    fn login(service: &AuthService, password: &str) -> Result<String> {
        service.login(None, password, "127.0.0.1".parse().unwrap())
    }

    #[test]
    fn generated_password_can_log_in() {
        let dir = tempfile::tempdir().unwrap();
        let init = AuthService::load(&config(dir.path())).unwrap();
        let password = init.generated_password.expect("generated password");
        let service = init.service;
        assert!(service.verify_password(&password));
        assert!(!service.verify_password("wrong"));

        let token = login(&service, &password).unwrap();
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

    #[test]
    fn repeated_failures_lock_the_client_out() {
        let dir = tempfile::tempdir().unwrap();
        let init = AuthService::load(&config(dir.path())).unwrap();
        let service = init.service;
        let password = init.generated_password.unwrap();
        let client: IpAddr = "192.0.2.1".parse().unwrap();
        for _ in 0..MAX_FAILURES {
            assert!(service.login(None, "wrong", client).is_err());
        }
        let error = service.login(None, &password, client).unwrap_err();
        assert!(error.to_string().contains("too many failed attempts"));
        // Other clients are unaffected.
        assert!(
            service
                .login(None, &password, "192.0.2.2".parse().unwrap())
                .is_ok()
        );
    }

    #[test]
    fn lockout_is_per_address_and_user() {
        let dir = tempfile::tempdir().unwrap();
        let init = AuthService::load(&config(dir.path())).unwrap();
        let service = init.service;
        let admin_password = init.generated_password.unwrap();
        service
            .create_user("second", "second password", &[EVERYONE.to_owned()], false)
            .unwrap();

        let client: IpAddr = "192.0.2.1".parse().unwrap();
        for _ in 0..MAX_FAILURES {
            assert!(service.login(None, "wrong", client).is_err());
        }
        assert!(service.login(None, &admin_password, client).is_err());
        // Same account from another address is not locked.
        assert!(
            service
                .login(None, &admin_password, "192.0.2.2".parse().unwrap())
                .is_ok()
        );
        // Another account from the locked address is not locked.
        assert!(
            service
                .login(Some("second"), "second password", client)
                .is_ok()
        );
    }

    #[test]
    fn sessions_expire() {
        let dir = tempfile::tempdir().unwrap();
        let init = AuthService::load(&config(dir.path())).unwrap();
        let mut service = init.service;
        let password = init.generated_password.unwrap();
        service.session_ttl = Duration::from_millis(20);
        let token = login(&service, &password).unwrap();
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

    #[test]
    fn v1_auth_file_is_migrated() {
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
                .login(None, "legacy password", "127.0.0.1".parse().unwrap())
                .is_ok()
        );

        let stored: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(stored["version"], 2);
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
    fn user_overrides_are_or_ed_with_group_grants() {
        let mut user = UserRecord::new("alice", "hash".into(), vec![EVERYONE.to_owned()]);
        // Everyone grants View on the cache; an override adds Modify.
        user.permissions.insert(Section::Cache, Permissions::MODIFY);
        assert_eq!(
            user.effective(Section::Cache),
            Permissions::VIEW.union(Permissions::MODIFY)
        );
        assert!(user.effective(Section::Cache).contains(Permissions::VIEW));
        assert!(user.effective(Section::Cache).contains(Permissions::MODIFY));
        // No override and no group grant.
        assert_eq!(user.effective(Section::Settings), Permissions::NONE);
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

    #[test]
    fn disabled_user_cannot_log_in() {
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
                "127.0.0.1".parse().unwrap(),
            )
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
}

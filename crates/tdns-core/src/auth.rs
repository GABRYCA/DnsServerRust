//! Admin authentication: Argon2id password hashing, session tokens and a
//! long-lived API token.
//!
//! Only hashes are persisted. Tokens are random 256-bit values and are hashed
//! with SHA-256 before storage, so a leaked state file does not leak usable
//! credentials.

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

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct AuthFile {
    #[serde(default = "auth_file_version")]
    version: u32,
    admin_password_hash: Option<String>,
    api_token_hash: Option<String>,
}

fn auth_file_version() -> u32 {
    1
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

/// Result of loading the auth state.
#[derive(Debug)]
pub struct AuthInit {
    pub service: AuthService,
    /// Present only when no password was configured and one was generated.
    pub generated_password: Option<String>,
}

/// Authentication and session state shared by the API.
#[derive(Debug)]
pub struct AuthService {
    path: PathBuf,
    file: RwLock<AuthFile>,
    sessions: RwLock<HashMap<String, Session>>,
    failures: Mutex<HashMap<IpAddr, Failure>>,
    session_ttl: Duration,
}

impl AuthService {
    /// Load (or initialize) auth state from `config.auth_file`.
    ///
    /// `TDNS_ADMIN_PASSWORD`, when set, overrides the stored password.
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
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => AuthFile {
                version: auth_file_version(),
                ..AuthFile::default()
            },
            Err(error) => {
                return Err(Error::Auth(format!(
                    "cannot read auth file {}: {error}",
                    path.display()
                )));
            }
        };
        file.version = auth_file_version();

        let mut generated_password = None;
        if let Ok(password) = std::env::var("TDNS_ADMIN_PASSWORD")
            && !password.is_empty()
        {
            file.admin_password_hash = Some(hash_password(&password)?);
            persist(&path, &file)?;
        } else if file.admin_password_hash.is_none() {
            let password = random_token();
            file.admin_password_hash = Some(hash_password(&password)?);
            persist(&path, &file)?;
            generated_password = Some(password);
        }

        // Make sure the file exists with restrictive permissions even when
        // nothing changed.
        if !path.exists() {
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

    /// Verify the admin password.
    pub fn verify_password(&self, password: &str) -> bool {
        let hash = self
            .file
            .read()
            .ok()
            .and_then(|file| file.admin_password_hash.clone());
        match hash {
            Some(hash) => verify_password(password, &hash),
            None => false,
        }
    }

    /// Attempt a login. Returns a session token on success.
    pub fn login(&self, password: &str, client: IpAddr) -> Result<String> {
        if let Some(retry_after) = self.retry_after(client) {
            return Err(Error::Auth(format!(
                "too many failed attempts, retry in {} seconds",
                retry_after.as_secs().max(1)
            )));
        }
        if !self.verify_password(password) {
            self.record_failure(client);
            return Err(Error::Auth("invalid credentials".into()));
        }
        self.clear_failures(client);

        let token = random_token();
        let now = Instant::now();
        let session = Session {
            username: "admin".into(),
            created: now,
            expires: now + self.session_ttl,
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
            sessions.insert(token.clone(), session);
        }
        Ok(token)
    }

    pub fn validate_session(&self, token: &str) -> Option<Session> {
        let now = Instant::now();
        let mut sessions = self.sessions.write().ok()?;
        sessions.retain(|_, session| session.expires > now);
        sessions.get(token).cloned()
    }

    pub fn logout(&self, token: &str) {
        if let Ok(mut sessions) = self.sessions.write() {
            sessions.remove(token);
        }
    }

    /// True when `token` is a valid session or the API token.
    pub fn authenticate(&self, token: &str) -> bool {
        self.validate_session(token).is_some() || self.api_token_valid(token)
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

    /// Change the admin password. Existing sessions stay valid.
    pub fn set_password(&self, password: &str) -> Result<()> {
        if password.len() < 8 {
            return Err(Error::Auth("password must be at least 8 characters".into()));
        }
        let hash = hash_password(password)?;
        let mut file = self
            .file
            .write()
            .map_err(|_| Error::Auth("auth state lock poisoned".into()))?;
        file.admin_password_hash = Some(hash);
        persist(&self.path, &file)?;
        Ok(())
    }

    fn retry_after(&self, client: IpAddr) -> Option<Duration> {
        let failures = self.failures.lock().ok()?;
        let failure = failures.get(&client)?;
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

    fn record_failure(&self, client: IpAddr) {
        let Ok(mut failures) = self.failures.lock() else {
            return;
        };
        let now = Instant::now();
        failures.retain(|_, failure| now.duration_since(failure.last) < FAILURE_WINDOW);
        let failure = failures.entry(client).or_insert(Failure {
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
            warn!(%client, failures = failure.count, "admin login temporarily locked");
        }
    }

    fn clear_failures(&self, client: IpAddr) {
        if let Ok(mut failures) = self.failures.lock() {
            failures.remove(&client);
        }
    }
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

    #[cfg(windows)]
    if path.exists() {
        std::fs::remove_file(path)?;
    }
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

    #[test]
    fn generated_password_can_log_in() {
        let dir = tempfile::tempdir().unwrap();
        let init = AuthService::load(&config(dir.path())).unwrap();
        let password = init.generated_password.expect("generated password");
        let service = init.service;
        assert!(service.verify_password(&password));
        assert!(!service.verify_password("wrong"));

        let token = service
            .login(&password, "127.0.0.1".parse().unwrap())
            .unwrap();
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
        assert!(service.authenticate(&token));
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
            assert!(service.login("wrong", client).is_err());
        }
        let error = service.login(&password, client).unwrap_err();
        assert!(error.to_string().contains("too many failed attempts"));
        // Other clients are unaffected.
        assert!(
            service
                .login(&password, "192.0.2.2".parse().unwrap())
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
        let token = service
            .login(&password, "127.0.0.1".parse().unwrap())
            .unwrap();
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
}
